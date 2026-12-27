#![forbid(unsafe_code)]

//! Experimental: used by no command and not by the runtime. Open defects:
//! `asupersync-bi2462.189`.
//!
//! Live ATP transport adapter providers for TCP/TLS, WebTransport over HTTP/3,
//! and MASQUE CONNECT-UDP proxies.
//!
//! Unlike the deterministic in-memory models in [`super::tcptls`],
//! [`super::webtransport`], and [`super::masque`] (which always carry
//! [`ExecutionProvenance::SimulatedModel`]), every live provider in this module:
//! - Negotiates a real session over real OS sockets with a live peer or proxy,
//!   or fails closed without allocating a live session, receipt, or throughput
//!   sample.
//! - Applies the caller-bounded memory/queue/concurrency controls from #99 and
//!   the joint authenticated encryption + verified commit receipt rules from
//!   #100 ([`JointTransportSession`],
//!   [`ProtectedDualTransportReceiver`](crate::net::atp::crypto::ProtectedDualTransportReceiver)).
//! - Strictly separates `queued_bytes`, `accepted_bytes`, `written_bytes`,
//!   `acknowledged_bytes`, and `verified_bytes`, and reports actual measured
//!   wire overhead separately from deterministic model estimates.
//!
//! The servers and the proxy that the tests of these clients talk to (`Controlled…`) exist only
//! with the feature `test-internals`.

use super::{
    AdapterByteAccounting, AdapterType, ExecutionProvenance, ObservedProviderCapabilities,
    OverheadComparison, RouteAvailability,
};
use crate::net::atp::crypto::{
    ATP_JOINT_CRYPTO_VERSION_V1, JointTransportSession, SessionRole, SessionRootKey,
    TransportCipherSuite, TransportCryptoError, TransportProtectionPolicy,
};
#[cfg(feature = "tls")]
use crate::net::atp::crypto::{
    ProtectedPayloadKind, ProtectedTransferManifest, ProtectedTransferReceipt, ProtectedWirePacket,
    TransportChannel, encode_symbol_chunk,
};
use crate::net::atp::embedded::CallerTransferBudget;
use serde::{Deserialize, Serialize};
#[cfg(feature = "tls")]
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::Duration;

#[cfg(feature = "tls")]
use {
    crate::cx::Cx,
    crate::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    crate::net::TcpStream,
    crate::tls::{TlsConnector, TlsStream},
    std::collections::VecDeque,
    std::future::{Future, poll_fn},
    std::io,
    std::net::SocketAddr,
    std::pin::{Pin, pin},
    std::sync::Arc,
    std::sync::atomic::{AtomicU64, Ordering},
    std::task::{Context, Poll},
    std::time::Instant,
};

#[cfg(all(feature = "http3", feature = "tls"))]
use crate::http::h3::{
    NativeH3Client, NativeH3ClientConfig, NativeH3Tunnel, NativeH3TunnelError, NativeH3TunnelEvent,
};
#[cfg(all(feature = "http3", feature = "tls"))]
use crate::http::h3_native::{H3PseudoHeaders, H3RequestHead};
#[cfg(all(feature = "http3", feature = "tls"))]
use crate::net::quic_core::{ConnectionId, TransportParameters};
#[cfg(all(feature = "http3", feature = "tls"))]
use crate::net::quic_native::handshake_driver::{QuicHandshakeDriver, client_config};
#[cfg(all(feature = "http3", feature = "tls"))]
use crate::net::quic_native::{
    NativeQuicConnectionConfig, NativeQuicUdpConnection, QuicUdpEndpoint, QuicUdpEndpointConfig,
};

#[cfg(all(feature = "http3", feature = "tls"))]
use rustls::pki_types::ServerName;
#[cfg(feature = "tls")]
use rustls::pki_types::{CertificateDer, pem::PemObject};
#[cfg(all(feature = "http3", feature = "tls"))]
use std::net::{Ipv4Addr, Ipv6Addr};

// What only the test peers use.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
use {
    crate::http::h3::NativeH3ResponseBodyWriter,
    crate::http::h3_native::{H3ResponseHead, H3Settings},
    crate::http::h3_quic::{NativeH3Event, NativeH3Session},
    crate::net::quic_native::handshake_driver::server_config,
    crate::net::quic_native::{ManagedEndpointConfig, ManagedEndpointError},
    std::net::UdpSocket,
    std::task::Waker,
};
#[cfg(all(feature = "tls", feature = "test-internals"))]
use {
    crate::net::atp::crypto::ProtectedDualTransportReceiver,
    rustls::pki_types::PrivateKeyDer,
    std::io::{Read, Write},
    std::net::TcpListener,
    std::sync::atomic::{AtomicBool, AtomicU32},
    std::sync::{Condvar, Mutex},
    std::thread::{self, JoinHandle},
};

#[cfg(feature = "tls")]
const MANIFEST_ACK_MAGIC: &[u8; 4] = b"MACK";
#[cfg(feature = "tls")]
const CHUNK_ACK_MAGIC: &[u8; 4] = b"CACK";
const MAX_CONTROL_WIRE_FRAME_BYTES: usize = 256 * 1024;
#[cfg(all(feature = "http3", feature = "tls"))]
const QUIC_H3_ALPN: &[u8] = b"h3";

/// Caller-bounded memory, queue, chunk, and timeout budget for live ATP
/// compatibility adapter sessions (applies #99 bounded-transfer discipline).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAdapterBudget {
    /// Maximum payload bytes permitted in local outbound/in-flight queues at once.
    pub max_queued_bytes: usize,
    /// Maximum payload bytes per ATP data symbol chunk.
    pub max_chunk_bytes: usize,
    /// Maximum simultaneous unacknowledged chunks in flight.
    pub max_inflight_frames: usize,
    /// Per-handshake and per-I/O timeout.
    pub io_timeout: Duration,
    /// Maximum authenticated records per #100 crypto epoch.
    pub max_records_per_epoch: u64,
}

impl Default for LiveAdapterBudget {
    fn default() -> Self {
        Self {
            max_queued_bytes: 64 * 1024,
            max_chunk_bytes: 1024,
            max_inflight_frames: 16,
            io_timeout: Duration::from_secs(5),
            max_records_per_epoch: 4096,
        }
    }
}

impl LiveAdapterBudget {
    /// Construct a live adapter budget directly from a #99 [`CallerTransferBudget`].
    #[must_use]
    pub fn from_caller_budget(budget: &CallerTransferBudget, io_timeout: Duration) -> Self {
        let max_chunk_bytes = budget.max_chunk_payload_bytes.max(64);
        let max_queued_bytes = budget
            .max_accepted_transfer_bytes()
            .min(budget.total_memory_budget_bytes)
            .max(max_chunk_bytes);
        Self {
            max_queued_bytes,
            max_chunk_bytes,
            max_inflight_frames: budget.max_send_queue_depth.max(1),
            io_timeout,
            max_records_per_epoch: 4096,
        }
    }

    /// Validate that budget bounds are non-zero and self-consistent.
    pub fn validate(&self) -> Result<(), LiveAdapterError> {
        if self.max_chunk_bytes == 0 {
            return Err(LiveAdapterError::BudgetExceeded {
                reason: "max_chunk_bytes must be greater than zero".to_string(),
            });
        }
        if self.max_queued_bytes < self.max_chunk_bytes {
            return Err(LiveAdapterError::BudgetExceeded {
                reason: format!(
                    "max_queued_bytes ({}) must be >= max_chunk_bytes ({})",
                    self.max_queued_bytes, self.max_chunk_bytes
                ),
            });
        }
        if self.max_inflight_frames == 0 {
            return Err(LiveAdapterError::BudgetExceeded {
                reason: "max_inflight_frames must be greater than zero".to_string(),
            });
        }
        if self.io_timeout.is_zero() {
            return Err(LiveAdapterError::BudgetExceeded {
                reason: "io_timeout must be non-zero".to_string(),
            });
        }
        Ok(())
    }

    /// Refuse a payload that the keys of one session cannot carry, before anything is connected.
    ///
    /// The peer seals the most records: one answer to each chunk, one to the manifest, and the
    /// receipt.
    #[cfg(feature = "tls")]
    fn admit(&self, payload_len: usize) -> Result<(), LiveAdapterError> {
        self.validate()?;
        let chunks = payload_len.div_ceil(self.max_chunk_bytes).max(1) as u64;
        let allowed = self.records_per_epoch();
        if chunks.saturating_add(2) > allowed {
            return Err(LiveAdapterError::BudgetExceeded {
                reason: format!(
                    "{payload_len} bytes make {chunks} chunks, and a session of {allowed} records \
                     carries {} at most",
                    allowed.saturating_sub(2)
                ),
            });
        }
        Ok(())
    }

    /// Records that one key epoch of a session with this budget may seal in each direction.
    fn records_per_epoch(&self) -> u64 {
        self.max_records_per_epoch.max(64)
    }
}

/// Authenticated session parameters applying #100 joint control+data AEAD.
#[derive(Clone)]
pub struct LiveSessionSecurity {
    /// Shared 32-byte session root key (redacted in `Debug`).
    root_secret: [u8; 32],
    /// Unique 16-byte session identifier.
    pub session_id: [u8; 16],
    /// Human-readable transfer identifier bound into AEAD AAD.
    pub transfer_id: String,
    /// Required AEAD cipher suite (`Aes256Gcm` or `ChaCha20Poly1305`).
    pub cipher_suite: TransportCipherSuite,
}

impl fmt::Debug for LiveSessionSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSessionSecurity")
            .field("root_secret", &"[REDACTED]")
            .field("session_id", &hex_bytes(&self.session_id))
            .field("transfer_id", &self.transfer_id)
            .field("cipher_suite", &self.cipher_suite)
            .finish()
    }
}

impl LiveSessionSecurity {
    /// Construct authenticated session security parameters.
    #[must_use]
    pub fn new(
        root_secret: [u8; 32],
        session_id: [u8; 16],
        transfer_id: impl Into<String>,
        cipher_suite: TransportCipherSuite,
    ) -> Self {
        Self {
            root_secret,
            session_id,
            transfer_id: transfer_id.into(),
            cipher_suite,
        }
    }

    /// Establish a #100 [`JointTransportSession`] bound to this live session
    /// identity and caller budget.
    pub fn build_session(
        &self,
        role: SessionRole,
        budget: &LiveAdapterBudget,
    ) -> Result<JointTransportSession, LiveAdapterError> {
        let root_key = SessionRootKey::new(self.root_secret)
            .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
        let policy = TransportProtectionPolicy {
            required_suite: self.cipher_suite,
            min_version: ATP_JOINT_CRYPTO_VERSION_V1,
            max_version: ATP_JOINT_CRYPTO_VERSION_V1,
            max_records_per_epoch: budget.records_per_epoch(),
            max_packet_payload_bytes: budget.max_chunk_bytes.saturating_add(512).max(4096),
        };
        JointTransportSession::establish(
            role,
            self.session_id,
            &self.transfer_id,
            ATP_JOINT_CRYPTO_VERSION_V1,
            Some(self.cipher_suite),
            policy,
            &root_key,
        )
        .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))
    }
}

/// Metrics ledger for a live adapter client.
///
/// Failed connects, rejected handshakes, rejected proxy requests, path drops,
/// and cancellations never increment `receipts_issued` or record a throughput
/// sample.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LiveClientLedger {
    /// Currently open live negotiated sessions (0 after drain/close).
    pub active_live_sessions: usize,
    /// Total live connection attempts started.
    pub attempted_connections: u64,
    /// Total live connections that completed real wire negotiation.
    pub negotiated_connections: u64,
    /// Total rejected or failed connection attempts.
    pub failed_connections: u64,
    /// Total verified commit receipts issued after independent digest checks.
    pub receipts_issued: u64,
    /// Observed end-to-end throughput samples (bytes/sec), recorded ONLY on
    /// independently verified commits.
    pub throughput_samples_bps: Vec<u64>,
}

/// Independently verified commit receipt returned ONLY after live wire
/// negotiation, peer-observed transfer, authenticated #100 receipt exchange,
/// and exact SHA-256 verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTransferReceipt {
    /// Always [`ExecutionProvenance::LiveProvider`].
    pub provenance: ExecutionProvenance,
    /// Adapter route that carried the transfer.
    pub adapter_type: AdapterType,
    /// Authenticated session identifier hex.
    pub session_id_hex: String,
    /// Transfer identifier.
    pub transfer_id: String,
    /// Observed capabilities negotiated from the live provider.
    pub capabilities: ObservedProviderCapabilities,
    /// Separated 5-stage byte accounting.
    pub accounting: AdapterByteAccounting,
    /// Independently verified object SHA-256 digest.
    pub payload_sha256: [u8; 32],
    /// Wire bytes actually observed by the live remote peer.
    pub peer_observed_wire_bytes: u64,
    /// Number of authenticated chunks verified by the remote peer.
    pub peer_verified_chunks: u32,
    /// Always `true` on a returned receipt.
    pub committed: bool,
    /// Peak local outbound queue bytes held during transfer (`<= max_queued_bytes`).
    pub peak_queued_bytes: u64,
    /// Wall-clock transfer duration from negotiated session to verified commit.
    pub elapsed: Duration,
    /// Measured verified throughput (bytes/sec).
    pub throughput_bps: u64,
    /// Actual measured per-route overhead compared separately from model estimate.
    pub overhead_comparison: OverheadComparison,
}

/// Reconciled partial progress returned when a live transfer stops due to
/// backpressure cancellation, caller cancellation, or a mid-transfer path drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivePartialProgress {
    /// Always [`ExecutionProvenance::LiveProvider`].
    pub provenance: ExecutionProvenance,
    /// Adapter route interrupted.
    pub adapter_type: AdapterType,
    /// Separated byte counters reconciled at termination (`verified_bytes == 0`,
    /// `queued_bytes == 0` after drain).
    pub accounting: AdapterByteAccounting,
    /// Peak queued bytes observed while backpressured (`<= budget.max_queued_bytes`).
    pub peak_queued_bytes: u64,
    /// Local queued bytes remaining after cleanup drain (must be `0`).
    pub queued_bytes_after_drain: u64,
    /// Whether the underlying provider transport/worker was drained cleanly.
    pub provider_drained: bool,
    /// Always `false` for interrupted transfers.
    pub committed: bool,
    /// Authenticated chunks observed by the remote peer prior to interruption.
    pub peer_observed_chunks: u32,
    /// Wire bytes observed by the remote peer prior to interruption.
    pub peer_observed_wire_bytes: u64,
    /// Human-readable termination reason.
    pub termination_reason: String,
}

/// Errors produced by live ATP compatibility adapter providers.
#[derive(Debug, Clone)]
pub enum LiveAdapterError {
    /// The requested live route has no compiled/available provider.
    RouteUnavailable {
        /// Route that is unavailable.
        adapter_type: AdapterType,
        /// Explanation of why the route is unavailable.
        reason: String,
    },
    /// Transport socket connect failed or no listener accepted the connection.
    ConnectionRefused {
        /// Target endpoint address.
        endpoint: String,
        /// Underlying failure detail.
        reason: String,
    },
    /// TLS handshake or certificate/ALPN verification failed.
    TlsHandshakeRejected {
        /// Handshake failure detail.
        reason: String,
    },
    /// HTTP/3 or WebTransport extended CONNECT negotiation was rejected.
    ProtocolNegotiationRejected {
        /// HTTP status code if a final response was received.
        status: Option<u16>,
        /// Rejection reason.
        reason: String,
    },
    /// MASQUE CONNECT-UDP proxy rejected authentication, framing, or target.
    ProxyRejected {
        /// HTTP status code returned by the proxy, if any.
        status: Option<u16>,
        /// Rejection reason.
        reason: String,
    },
    /// Caller-supplied budget validation failed.
    BudgetExceeded {
        /// Validation message.
        reason: String,
    },
    /// Transfer was cancelled by caller while data was queued or in flight.
    Cancelled {
        /// Reconciled partial progress after bounded drain.
        partial: Box<LivePartialProgress>,
    },
    /// Active transport path dropped before commit receipt verification.
    PathDropped {
        /// Reconciled partial progress after bounded drain.
        partial: Box<LivePartialProgress>,
    },
    /// #100 session crypto or authentication failure.
    CryptoError(String),
    /// Peer receipt digest/length did not match expected source object.
    IntegrityMismatch {
        /// Mismatch diagnostic.
        reason: String,
    },
    /// Underlying socket or framing I/O error.
    Io(String),
}

impl fmt::Display for LiveAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RouteUnavailable {
                adapter_type,
                reason,
            } => write!(f, "live route {adapter_type} unavailable: {reason}"),
            Self::ConnectionRefused { endpoint, reason } => {
                write!(f, "connection refused to {endpoint}: {reason}")
            }
            Self::TlsHandshakeRejected { reason } => {
                write!(f, "TLS handshake rejected: {reason}")
            }
            Self::ProtocolNegotiationRejected { status, reason } => {
                write!(
                    f,
                    "protocol negotiation rejected (status={status:?}): {reason}"
                )
            }
            Self::ProxyRejected { status, reason } => {
                write!(f, "CONNECT-UDP proxy rejected (status={status:?}): {reason}")
            }
            Self::BudgetExceeded { reason } => write!(f, "live adapter budget error: {reason}"),
            Self::Cancelled { partial } => write!(
                f,
                "live transfer cancelled on {}: {} (acknowledged={}B, verified={}B)",
                partial.adapter_type,
                partial.termination_reason,
                partial.accounting.acknowledged_bytes,
                partial.accounting.verified_bytes
            ),
            Self::PathDropped { partial } => write!(
                f,
                "live path dropped on {}: {} (acknowledged={}B, verified={}B)",
                partial.adapter_type,
                partial.termination_reason,
                partial.accounting.acknowledged_bytes,
                partial.accounting.verified_bytes
            ),
            Self::CryptoError(detail) => write!(f, "ATP transport crypto error: {detail}"),
            Self::IntegrityMismatch { reason } => write!(f, "object integrity mismatch: {reason}"),
            Self::Io(detail) => write!(f, "live adapter I/O error: {detail}"),
        }
    }
}

impl std::error::Error for LiveAdapterError {}

/// Probe compiled provider availability for each ATP adapter route without
/// fabricating capabilities when a provider feature is absent.
pub struct AdapterRouteProbe;

impl AdapterRouteProbe {
    /// Inspect compile-time provider availability for `adapter_type`.
    #[must_use]
    pub fn probe_compiled_capabilities(adapter_type: AdapterType) -> ObservedProviderCapabilities {
        match adapter_type {
            AdapterType::TcpTlsFallback => {
                #[cfg(feature = "tls")]
                {
                    let provider_ready = crate::tls::resolve_crypto_provider(None).is_ok();
                    if provider_ready {
                        ObservedProviderCapabilities {
                            adapter_type,
                            provenance: ExecutionProvenance::LiveProvider,
                            availability: RouteAvailability::Available,
                            provider_name: "rustls-tcp".to_string(),
                            local_endpoint: None,
                            remote_endpoint: None,
                            negotiated_protocol: None,
                            negotiated_cipher_suite: None,
                            negotiated_alpn: None,
                            peer_cert_sha256: None,
                            supports_streams: true,
                            supports_datagrams: false,
                            observed_max_frame_bytes: Some(16 * 1024),
                            diagnostics: vec!["provider=rustls-tcp".to_string()],
                        }
                    } else {
                        ObservedProviderCapabilities {
                            adapter_type,
                            provenance: ExecutionProvenance::LiveProvider,
                            availability: RouteAvailability::Unavailable {
                                reason: "no rustls CryptoProvider installed for tls-core"
                                    .to_string(),
                            },
                            provider_name: "rustls-tcp".to_string(),
                            local_endpoint: None,
                            remote_endpoint: None,
                            negotiated_protocol: None,
                            negotiated_cipher_suite: None,
                            negotiated_alpn: None,
                            peer_cert_sha256: None,
                            supports_streams: false,
                            supports_datagrams: false,
                            observed_max_frame_bytes: None,
                            diagnostics: vec!["missing_rustls_crypto_provider".to_string()],
                        }
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    ObservedProviderCapabilities {
                        adapter_type,
                        provenance: ExecutionProvenance::LiveProvider,
                        availability: RouteAvailability::Unavailable {
                            reason: "feature 'tls' is not enabled in this build".to_string(),
                        },
                        provider_name: "rustls-tcp".to_string(),
                        local_endpoint: None,
                        remote_endpoint: None,
                        negotiated_protocol: None,
                        negotiated_cipher_suite: None,
                        negotiated_alpn: None,
                        peer_cert_sha256: None,
                        supports_streams: false,
                        supports_datagrams: false,
                        observed_max_frame_bytes: None,
                        diagnostics: vec!["feature_tls_disabled".to_string()],
                    }
                }
            }
            AdapterType::WebTransport => {
                #[cfg(all(feature = "http3", feature = "tls"))]
                {
                    ObservedProviderCapabilities {
                        adapter_type,
                        provenance: ExecutionProvenance::LiveProvider,
                        availability: RouteAvailability::Available,
                        provider_name: "asupersync-h3-webtransport".to_string(),
                        local_endpoint: None,
                        remote_endpoint: None,
                        negotiated_protocol: None,
                        negotiated_cipher_suite: None,
                        negotiated_alpn: None,
                        peer_cert_sha256: None,
                        supports_streams: true,
                        supports_datagrams: true,
                        observed_max_frame_bytes: Some(16 * 1024),
                        diagnostics: vec!["provider=asupersync-h3-webtransport".to_string()],
                    }
                }
                #[cfg(not(all(feature = "http3", feature = "tls")))]
                {
                    ObservedProviderCapabilities {
                        adapter_type,
                        provenance: ExecutionProvenance::LiveProvider,
                        availability: RouteAvailability::Unavailable {
                            reason: "features 'http3' and 'tls' are required for live WebTransport"
                                .to_string(),
                        },
                        provider_name: "asupersync-h3-webtransport".to_string(),
                        local_endpoint: None,
                        remote_endpoint: None,
                        negotiated_protocol: None,
                        negotiated_cipher_suite: None,
                        negotiated_alpn: None,
                        peer_cert_sha256: None,
                        supports_streams: false,
                        supports_datagrams: false,
                        observed_max_frame_bytes: None,
                        diagnostics: vec!["feature_http3_or_tls_disabled".to_string()],
                    }
                }
            }
            AdapterType::MasqueConnectUdp => {
                #[cfg(all(feature = "http3", feature = "tls"))]
                {
                    ObservedProviderCapabilities {
                        adapter_type,
                        provenance: ExecutionProvenance::LiveProvider,
                        availability: RouteAvailability::Available,
                        provider_name: "asupersync-h3-connect-udp".to_string(),
                        local_endpoint: None,
                        remote_endpoint: None,
                        negotiated_protocol: None,
                        negotiated_cipher_suite: None,
                        negotiated_alpn: None,
                        peer_cert_sha256: None,
                        supports_streams: true,
                        supports_datagrams: true,
                        observed_max_frame_bytes: Some(1350),
                        diagnostics: vec!["provider=asupersync-h3-connect-udp".to_string()],
                    }
                }
                #[cfg(not(all(feature = "http3", feature = "tls")))]
                {
                    ObservedProviderCapabilities {
                        adapter_type,
                        provenance: ExecutionProvenance::LiveProvider,
                        availability: RouteAvailability::Unavailable {
                            reason:
                                "features 'http3' and 'tls' are required for live MASQUE CONNECT-UDP"
                                    .to_string(),
                        },
                        provider_name: "asupersync-h3-connect-udp".to_string(),
                        local_endpoint: None,
                        remote_endpoint: None,
                        negotiated_protocol: None,
                        negotiated_cipher_suite: None,
                        negotiated_alpn: None,
                        peer_cert_sha256: None,
                        supports_streams: false,
                        supports_datagrams: false,
                        observed_max_frame_bytes: None,
                        diagnostics: vec!["feature_http3_or_tls_disabled".to_string()],
                    }
                }
            }
            AdapterType::NativeQuic => ObservedProviderCapabilities {
                adapter_type,
                provenance: ExecutionProvenance::LiveProvider,
                availability: RouteAvailability::Available,
                provider_name: "asupersync-native-quic".to_string(),
                local_endpoint: None,
                remote_endpoint: None,
                negotiated_protocol: Some("quic-v1".to_string()),
                negotiated_cipher_suite: None,
                negotiated_alpn: None,
                peer_cert_sha256: None,
                supports_streams: true,
                supports_datagrams: true,
                observed_max_frame_bytes: Some(16 * 1024),
                diagnostics: vec!["provider=asupersync-native-quic".to_string()],
            },
        }
    }
}

/// Snapshot of what a live controlled endpoint actually observed on the wire.
#[cfg(all(feature = "tls", feature = "test-internals"))]
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PeerObservationSnapshot {
    /// Total raw wire bytes read from the live peer transport.
    pub observed_wire_bytes_in: u64,
    /// Total raw wire bytes written back to the live peer transport.
    pub observed_wire_bytes_out: u64,
    /// Authenticated ATP chunks accepted by the remote peer.
    pub verified_chunks: u32,
    /// SHA-256 digest of the independently verified committed payload, if committed.
    pub committed_sha256: Option<[u8; 32]>,
    /// Verified committed byte length, if committed.
    pub committed_bytes: u64,
    /// Negotiated protocol string observed on the server/proxy side.
    pub negotiated_protocol: Option<String>,
    /// Negotiated ALPN observed on the server/proxy side.
    pub negotiated_alpn: Option<String>,
    /// Whether the client ended the session in order after its receipt: with TLS `close_notify`,
    /// or with the FIN of its HTTP/3 stream.
    pub orderly_end: bool,
    /// Number of currently active handler workers (must be `0` after drain).
    pub active_workers: u32,
}

/// Cancellation / clean-stop handle for controlled live H3 servers/proxies so
/// callers can wake and retire `serve_one` promptly once a client finishes.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
#[derive(Debug, Default)]
pub struct LiveServerStop {
    stopped: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
impl LiveServerStop {
    /// Create a fresh stop signal.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Record the server's current task waker.
    pub fn register_waker(&self, waker: &Waker) {
        if let Ok(mut guard) = self.waker.lock() {
            *guard = Some(waker.clone());
        }
    }

    /// Signal stop and immediately wake the server event loop.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.waker.lock() {
            if let Some(w) = guard.take() {
                w.wake();
            }
        }
    }

    /// Whether stop has been signaled.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
}

/// Gate allowing tests to deterministically hold a live server/proxy after `N`
/// chunks to create real wire backpressure, then release or cancel.
#[cfg(all(feature = "tls", feature = "test-internals"))]
#[derive(Debug, Default)]
pub struct BackpressureGate {
    state: Mutex<BackpressureGateState>,
    cv: Condvar,
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
#[derive(Debug, Default)]
struct BackpressureGateState {
    paused_reached: bool,
    released: bool,
    wakers: Vec<std::task::Waker>,
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
impl BackpressureGate {
    /// Create a closed gate that will pause once triggered until [`Self::release`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register an async task waker to be notified when [`Self::release`] runs.
    pub fn register_waker(&self, waker: &std::task::Waker) {
        if let Ok(mut guard) = self.state.lock() {
            if !guard.released {
                guard.wakers.push(waker.clone());
            }
        }
    }

    /// Signal that the server/proxy has entered the paused backpressure state.
    pub fn mark_paused(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.paused_reached = true;
            self.cv.notify_all();
        }
    }

    /// Block until the server/proxy has reached the pause point or `timeout` elapses.
    pub fn wait_until_paused(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        while !guard.paused_reached {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = deadline.saturating_duration_since(now);
            match self.cv.wait_timeout(guard, wait) {
                Ok((g, _)) => guard = g,
                Err(_) => return false,
            }
        }
        true
    }

    /// Release the paused server/proxy.
    pub fn release(&self) {
        let wakers = if let Ok(mut guard) = self.state.lock() {
            guard.released = true;
            self.cv.notify_all();
            std::mem::take(&mut guard.wakers)
        } else {
            Vec::new()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns whether [`Self::release`] has been called.
    pub fn is_released(&self) -> bool {
        self.state.lock().map(|g| g.released).unwrap_or(true)
    }

    /// Wait until released or until `stop` becomes `true` (bounded by `timeout`).
    pub fn wait_for_release_or_stop(&self, stop: &AtomicBool, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        while !guard.released && !stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(15));
            match self.cv.wait_timeout(guard, slice) {
                Ok((g, _)) => guard = g,
                Err(_) => return,
            }
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
fn encode_chunk_ack(chunk_idx: u32, payload_len: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(CHUNK_ACK_MAGIC);
    out[4..8].copy_from_slice(&chunk_idx.to_be_bytes());
    out[8..12].copy_from_slice(&payload_len.to_be_bytes());
    out
}

#[cfg(feature = "tls")]
fn decode_chunk_ack(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() != 12 || &bytes[0..4] != CHUNK_ACK_MAGIC {
        return None;
    }
    let idx = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Some((idx, len))
}

#[cfg(feature = "tls")]
fn encode_len_prefixed_packet(packet: &ProtectedWirePacket) -> Vec<u8> {
    let raw = packet.to_bytes();
    let mut out = Vec::with_capacity(4 + raw.len());
    let len = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&raw);
    out
}

#[cfg(all(feature = "http3", feature = "tls"))]
fn try_pop_len_prefixed_packet(
    buf: &mut Vec<u8>,
) -> Result<Option<ProtectedWirePacket>, LiveAdapterError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_CONTROL_WIRE_FRAME_BYTES {
        return Err(LiveAdapterError::Io(format!(
            "invalid framed ATP packet length: {len}"
        )));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let payload = buf[4..4 + len].to_vec();
    buf.drain(0..4 + len);
    let pkt = ProtectedWirePacket::from_bytes(&payload)
        .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
    Ok(Some(pkt))
}

/// Encode an RFC 9298 CONNECT-UDP HTTP `DATAGRAM` capsule (`type = 0x00`,
/// varint length, `context_id = 0x00`, raw UDP payload).
#[must_use]
pub fn encode_connect_udp_capsule(udp_payload: &[u8]) -> Vec<u8> {
    let value_len = 1 + udp_payload.len();
    let mut out = Vec::with_capacity(1 + 8 + value_len);
    encode_quic_varint(0x00, &mut out); // RFC 9297 DATAGRAM capsule type = 0x00
    encode_quic_varint(value_len as u64, &mut out);
    encode_quic_varint(0x00, &mut out); // RFC 9298 UDP payload context ID = 0
    out.extend_from_slice(udp_payload);
    out
}

/// Attempt to pop one RFC 9298 CONNECT-UDP HTTP `DATAGRAM` capsule from `buf`.
///
/// `None` means that `buf` holds no complete UDP payload yet. Complete capsules of another type
/// (RFC 9297 section 3.2) or with a context ID that nobody registered (RFC 9298 section 5) are
/// dropped on the way to it.
pub fn try_pop_connect_udp_capsule(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, LiveAdapterError> {
    loop {
        let mut cursor = 0usize;
        let Some(capsule_type) = decode_quic_varint(buf, &mut cursor) else {
            return Ok(None);
        };
        let Some(capsule_len) = decode_quic_varint(buf, &mut cursor) else {
            return Ok(None);
        };
        let capsule_len_usize = usize::try_from(capsule_len)
            .map_err(|_| LiveAdapterError::Io("capsule length overflow".to_string()))?;
        if capsule_len_usize > MAX_CONTROL_WIRE_FRAME_BYTES {
            return Err(LiveAdapterError::Io(format!(
                "CONNECT-UDP capsule exceeds limit: {capsule_len_usize}"
            )));
        }
        let end = cursor + capsule_len_usize;
        if buf.len() < end {
            return Ok(None);
        }
        let udp_payload = if capsule_type == 0x00 {
            let body = &buf[cursor..end];
            let mut body_cursor = 0usize;
            let Some(context_id) = decode_quic_varint(body, &mut body_cursor) else {
                return Err(LiveAdapterError::Io(
                    "CONNECT-UDP DATAGRAM capsule missing context_id".to_string(),
                ));
            };
            (context_id == 0).then(|| body[body_cursor..].to_vec())
        } else {
            None
        };
        buf.drain(..end);
        if udp_payload.is_some() {
            return Ok(udp_payload);
        }
    }
}

fn encode_quic_varint(value: u64, out: &mut Vec<u8>) {
    if value < (1 << 6) {
        out.push(value as u8);
    } else if value < (1 << 14) {
        let v = (value as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 30) {
        let v = (value as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = value | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn decode_quic_varint(input: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *input.get(*cursor)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if input.len() < *cursor + len {
        return None;
    }
    let value = match len {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, input[*cursor + 1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3F,
            input[*cursor + 1],
            input[*cursor + 2],
            input[*cursor + 3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3F,
            input[*cursor + 1],
            input[*cursor + 2],
            input[*cursor + 3],
            input[*cursor + 4],
            input[*cursor + 5],
            input[*cursor + 6],
            input[*cursor + 7],
        ]),
        _ => return None,
    };
    *cursor += len;
    Some(value)
}

#[cfg(feature = "tls")]
fn compute_throughput_bps(verified_bytes: u64, elapsed: Duration) -> u64 {
    let nanos = elapsed.as_nanos().max(1);
    let scaled = u128::from(verified_bytes).saturating_mul(1_000_000_000) / nanos;
    u64::try_from(scaled).unwrap_or(u64::MAX).max(1)
}

/// Counting wrapper around a live socket, so that actual ciphertext wire bytes
/// (including TLS record headers and AEAD tags) are measured directly.
#[cfg(feature = "tls")]
struct CountingStream<S> {
    inner: S,
    bytes_read: Arc<AtomicU64>,
    bytes_written: Arc<AtomicU64>,
}

#[cfg(feature = "tls")]
impl<S> CountingStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            bytes_read: Arc::new(AtomicU64::new(0)),
            bytes_written: Arc::new(AtomicU64::new(0)),
        }
    }
}

#[cfg(feature = "tls")]
impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(task, buf);
        let read = buf.filled().len().saturating_sub(before);
        self.bytes_read.fetch_add(read as u64, Ordering::Relaxed);
        polled
    }
}

#[cfg(feature = "tls")]
impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(task, buf);
        if let Poll::Ready(Ok(written)) = &polled {
            self.bytes_written
                .fetch_add(*written as u64, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(task)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(task)
    }
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
impl<S: Read> Read for CountingStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
impl<S: Write> Write for CountingStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ============================================================================
// One transfer over one live wire, the same for every route (`#[cfg(feature = "tls")]`)
// ============================================================================

/// Why a step on a live wire gave no result.
#[cfg(feature = "tls")]
enum WireError {
    /// The caller's context was cancelled.
    Cancelled,
    /// The step did not end within the I/O timeout of the budget.
    TimedOut,
    /// The path is gone, or the peer sent something that is no ATP packet.
    Failed(String),
}

#[cfg(feature = "tls")]
impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("cancelled"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

/// Drive one step until it ends, until `limit` has passed, or until `cx` is cancelled.
///
/// The cancellation has a registration of its own, so it also wakes a step that waits for a
/// silent peer. A step that has succeeded counts, even if the cancellation arrives with it.
#[cfg(feature = "tls")]
async fn wire_step<T, E: fmt::Display>(
    cx: &Cx,
    limit: Duration,
    step: impl Future<Output = Result<T, E>>,
) -> Result<T, WireError> {
    let mut step = pin!(crate::time::timeout(cx.now(), limit, step));
    let mut cancelled = pin!(cx.cancelled());
    let ended = poll_fn(|task| {
        if let Poll::Ready(ended) = step.as_mut().poll(task) {
            return Poll::Ready(Some(ended));
        }
        // The first poll registers; the checkpoint keeps the caller's masks in force.
        if cancelled.as_mut().poll(task).is_ready() && cx.checkpoint().is_err() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await;
    match ended {
        Some(Ok(Ok(value))) => Ok(value),
        // A socket refuses its work under a cancelled context: that is no lost path.
        _ if cx.checkpoint().is_err() => Err(WireError::Cancelled),
        Some(Ok(Err(error))) => Err(WireError::Failed(error.to_string())),
        Some(Err(_)) | None => Err(WireError::TimedOut),
    }
}

/// How long the orderly end of a session may take after its receipt is verified.
#[cfg(feature = "tls")]
const FINISH_GRACE: Duration = Duration::from_millis(250);

/// The wire of one negotiated session: whole sealed packets go out and come in.
///
/// Dropping it closes the socket at once.
#[cfg(feature = "tls")]
enum LiveWire {
    /// Length-prefixed packets over TLS.
    Tls(Box<TlsStream<CountingStream<TcpStream>>>),
    /// An HTTP/3 CONNECT stream. With `capsules` every packet travels in a `DATAGRAM` capsule
    /// (RFC 9298, CONNECT-UDP), otherwise with a length prefix (WebTransport).
    #[cfg(feature = "http3")]
    Tunnel {
        tunnel: Box<NativeH3Tunnel>,
        inbound: Vec<u8>,
        capsules: bool,
    },
}

#[cfg(feature = "tls")]
impl LiveWire {
    /// Send `packet` whole. `limit` holds for each part that the wire accepts.
    async fn send(
        &mut self,
        cx: &Cx,
        limit: Duration,
        packet: &ProtectedWirePacket,
    ) -> Result<(), WireError> {
        match self {
            Self::Tls(stream) => {
                let encoded = encode_len_prefixed_packet(packet);
                let mut left = encoded.as_slice();
                while !left.is_empty() {
                    let sent = wire_step(cx, limit, stream.write(left)).await?;
                    if sent == 0 {
                        return Err(WireError::Failed("the connection is closed".to_string()));
                    }
                    left = &left[sent..];
                }
                wire_step(cx, limit, stream.flush()).await
            }
            #[cfg(feature = "http3")]
            Self::Tunnel {
                tunnel,
                inbound,
                capsules,
            } => {
                let encoded = if *capsules {
                    encode_connect_udp_capsule(&packet.to_bytes())
                } else {
                    encode_len_prefixed_packet(packet)
                };
                let mut left = encoded.as_slice();
                loop {
                    // Ready means that everything queued before has left the local queues.
                    if tunnel.send_ready() {
                        if left.is_empty() {
                            return Ok(());
                        }
                        let queued = tunnel
                            .queue_data(left)
                            .map_err(|e| WireError::Failed(e.to_string()))?;
                        left = &left[queued..];
                    }
                    match wire_step(cx, limit, tunnel.next_event()).await? {
                        Some(NativeH3TunnelEvent::SendReady) => {}
                        Some(NativeH3TunnelEvent::Data(bytes)) => inbound.extend_from_slice(&bytes),
                        _ => {
                            return Err(WireError::Failed(
                                "the peer closed the HTTP/3 stream".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Wait at most `limit` for the next whole packet.
    async fn receive(
        &mut self,
        cx: &Cx,
        limit: Duration,
    ) -> Result<ProtectedWirePacket, WireError> {
        match self {
            Self::Tls(stream) => {
                let body = wire_step(cx, limit, async {
                    let mut prefix = [0u8; 4];
                    stream.read_exact(&mut prefix).await?;
                    let len = u32::from_be_bytes(prefix) as usize;
                    if len == 0 || len > MAX_CONTROL_WIRE_FRAME_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid packet length {len}"),
                        ));
                    }
                    let mut body = vec![0u8; len];
                    stream.read_exact(&mut body).await?;
                    Ok(body)
                })
                .await?;
                ProtectedWirePacket::from_bytes(&body)
                    .map_err(|e| WireError::Failed(format!("malformed packet: {e}")))
            }
            #[cfg(feature = "http3")]
            Self::Tunnel {
                tunnel,
                inbound,
                capsules,
            } => {
                wire_step(cx, limit, async {
                    loop {
                        let packet = if *capsules {
                            match try_pop_connect_udp_capsule(inbound)? {
                                Some(raw) => Some(
                                    ProtectedWirePacket::from_bytes(&raw)
                                        .map_err(LiveAdapterError::from)?,
                                ),
                                None => None,
                            }
                        } else {
                            try_pop_len_prefixed_packet(inbound)?
                        };
                        if let Some(packet) = packet {
                            return Ok(packet);
                        }
                        match tunnel.next_event().await {
                            Ok(Some(NativeH3TunnelEvent::Data(bytes))) => {
                                inbound.extend_from_slice(&bytes);
                            }
                            Ok(Some(
                                NativeH3TunnelEvent::SendReady | NativeH3TunnelEvent::WriteClosed,
                            )) => {}
                            Ok(Some(NativeH3TunnelEvent::ReadClosed) | None) => {
                                return Err(LiveAdapterError::Io(
                                    "the peer closed the HTTP/3 stream".to_string(),
                                ));
                            }
                            Err(error) => return Err(LiveAdapterError::Io(error.to_string())),
                        }
                    }
                })
                .await
            }
        }
    }

    /// Bytes this side has put on the wire, overhead included.
    fn sent_bytes(&self) -> u64 {
        match self {
            Self::Tls(stream) => stream.get_ref().bytes_written.load(Ordering::Relaxed),
            #[cfg(feature = "http3")]
            Self::Tunnel { tunnel, .. } => tunnel.sent_bytes() as u64,
        }
    }

    /// Bytes that have arrived from the wire, overhead included.
    fn received_bytes(&self) -> u64 {
        match self {
            Self::Tls(stream) => stream.get_ref().bytes_read.load(Ordering::Relaxed),
            #[cfg(feature = "http3")]
            Self::Tunnel { tunnel, .. } => tunnel.received_bytes() as u64,
        }
    }

    /// End a session whose receipt is verified, so that the peer sees TLS `close_notify` or the
    /// FIN of the stream and need not wait for its idle timeout.
    ///
    /// This takes at most [`FINISH_GRACE`], and no outcome here changes the receipt.
    async fn finish(mut self, cx: &Cx, limit: Duration) {
        let limit = limit.min(FINISH_GRACE);
        match &mut self {
            Self::Tls(stream) => {
                let _ = wire_step(cx, limit, stream.shutdown()).await;
            }
            #[cfg(feature = "http3")]
            Self::Tunnel { tunnel, .. } => {
                if tunnel.finish_send().is_ok() {
                    // Polling on lets QUIC repeat a lost FIN until the peer has closed its side.
                    let _ = wire_step(cx, limit, async {
                        while tunnel.next_event().await?.is_some() {}
                        Ok::<(), NativeH3TunnelError>(())
                    })
                    .await;
                }
            }
        }
    }
}

#[cfg(feature = "tls")]
impl LiveClientLedger {
    /// Pass on the outcome of a connection attempt and count it when it gave no session.
    fn count_failed<T>(
        &mut self,
        attempt: Result<T, LiveAdapterError>,
    ) -> Result<T, LiveAdapterError> {
        if attempt.is_err() {
            self.failed_connections = self.failed_connections.saturating_add(1);
        }
        attempt
    }
}

/// An open session in the ledger of its client. Dropping it closes the entry, however the
/// transfer ends: with a receipt, with an error, or because its future is dropped.
#[cfg(feature = "tls")]
struct OpenSession<'a>(&'a mut LiveClientLedger);

#[cfg(feature = "tls")]
impl<'a> OpenSession<'a> {
    fn new(ledger: &'a mut LiveClientLedger) -> Self {
        ledger.negotiated_connections = ledger.negotiated_connections.saturating_add(1);
        ledger.active_live_sessions = ledger.active_live_sessions.saturating_add(1);
        Self(ledger)
    }

    fn commit(self, receipt: &LiveTransferReceipt) {
        self.0.receipts_issued = self.0.receipts_issued.saturating_add(1);
        self.0.throughput_samples_bps.push(receipt.throughput_bps);
    }
}

#[cfg(feature = "tls")]
impl Drop for OpenSession<'_> {
    fn drop(&mut self) {
        self.0.active_live_sessions = self.0.active_live_sessions.saturating_sub(1);
    }
}

/// How far a transfer has come, and the chunks that wait in its bounded queue.
#[cfg(feature = "tls")]
struct TransferProgress<'a> {
    adapter_type: AdapterType,
    accounting: AdapterByteAccounting,
    peak_queued_bytes: u64,
    acknowledged_chunks: u32,
    chunks: Vec<&'a [u8]>,
    next_chunk: usize,
    queue: VecDeque<(u32, &'a [u8])>,
}

#[cfg(feature = "tls")]
impl<'a> TransferProgress<'a> {
    fn new(adapter_type: AdapterType, chunks: Vec<&'a [u8]>) -> Self {
        Self {
            adapter_type,
            accounting: AdapterByteAccounting::default(),
            peak_queued_bytes: 0,
            acknowledged_chunks: 0,
            chunks,
            next_chunk: 0,
            queue: VecDeque::new(),
        }
    }

    /// Move chunks into the queue until the budget allows no more, by number or by bytes.
    fn fill_queue(&mut self, budget: &LiveAdapterBudget) {
        while self.queue.len() < budget.max_inflight_frames {
            let Some(chunk) = self.chunks.get(self.next_chunk).copied() else {
                break;
            };
            let queued = self
                .accounting
                .queued_bytes
                .saturating_add(chunk.len() as u64);
            if queued > budget.max_queued_bytes as u64 {
                break;
            }
            self.queue.push_back((self.next_chunk as u32, chunk));
            self.accounting.queued_bytes = queued;
            self.peak_queued_bytes = self.peak_queued_bytes.max(queued);
            self.next_chunk += 1;
        }
    }

    /// The error of a transfer that ends here. Its queue is empty afterwards.
    fn stopped(&mut self, sent_bytes: u64, during: &str, cause: &WireError) -> LiveAdapterError {
        self.queue.clear();
        self.accounting.queued_bytes = 0;
        self.accounting.wire_overhead_bytes =
            sent_bytes.saturating_sub(self.accounting.written_bytes);
        let partial = Box::new(LivePartialProgress {
            provenance: ExecutionProvenance::LiveProvider,
            adapter_type: self.adapter_type,
            accounting: self.accounting.clone(),
            peak_queued_bytes: self.peak_queued_bytes,
            queued_bytes_after_drain: 0,
            provider_drained: true,
            committed: false,
            peer_observed_chunks: self.acknowledged_chunks,
            peer_observed_wire_bytes: sent_bytes,
            termination_reason: format!("{cause} while {during}"),
        });
        if matches!(cause, WireError::Cancelled) {
            LiveAdapterError::Cancelled { partial }
        } else {
            LiveAdapterError::PathDropped { partial }
        }
    }
}

/// The error of a transfer that was cancelled before its session was negotiated.
#[cfg(feature = "tls")]
fn cancelled_while_connecting(adapter_type: AdapterType) -> LiveAdapterError {
    TransferProgress::new(adapter_type, Vec::new()).stopped(0, "connecting", &WireError::Cancelled)
}

/// Why an exchange ended without a verified receipt.
#[cfg(feature = "tls")]
enum ExchangeError {
    /// The wire gave out or the caller cancelled: the bytes so far are reported.
    Stopped { during: String, cause: WireError },
    /// The peer answered, but its answer cannot be accepted.
    Refused(LiveAdapterError),
}

#[cfg(feature = "tls")]
impl From<TransportCryptoError> for ExchangeError {
    fn from(error: TransportCryptoError) -> Self {
        Self::Refused(error.into())
    }
}

#[cfg(feature = "tls")]
impl ExchangeError {
    fn stopped(during: impl Into<String>, cause: WireError) -> Self {
        Self::Stopped {
            during: during.into(),
            cause,
        }
    }
}

/// Send `payload` over `wire` within `budget` and return the peer's verified receipt.
#[cfg(feature = "tls")]
#[allow(clippy::too_many_arguments)]
async fn transfer_over(
    cx: &Cx,
    mut wire: LiveWire,
    capabilities: ObservedProviderCapabilities,
    model_estimated_overhead_ratio: f64,
    budget: &LiveAdapterBudget,
    security: &LiveSessionSecurity,
    mut sender: JointTransportSession,
    payload: &[u8],
) -> Result<LiveTransferReceipt, LiveAdapterError> {
    let started = Instant::now();
    let adapter_type = capabilities.adapter_type;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(budget.max_chunk_bytes).collect()
    };
    let mut progress = TransferProgress::new(adapter_type, chunks);
    progress.accounting.model_estimated_overhead_ratio = Some(model_estimated_overhead_ratio);

    let receipt = match exchange(cx, &mut wire, &mut sender, &mut progress, budget, payload).await {
        Ok(receipt) => receipt,
        Err(ExchangeError::Refused(error)) => return Err(error),
        Err(ExchangeError::Stopped { during, cause }) => {
            return Err(progress.stopped(wire.sent_bytes(), &during, &cause));
        }
    };

    let elapsed = started.elapsed();
    let sent_bytes = wire.sent_bytes();
    let received_bytes = wire.received_bytes();
    wire.finish(cx, budget.io_timeout).await;

    let mut accounting = progress.accounting;
    accounting.queued_bytes = 0;
    accounting.verified_bytes = receipt.verified_bytes;
    accounting.wire_overhead_bytes = sent_bytes.saturating_sub(receipt.verified_bytes);
    Ok(LiveTransferReceipt {
        provenance: ExecutionProvenance::LiveProvider,
        adapter_type,
        session_id_hex: hex_bytes(&security.session_id),
        transfer_id: security.transfer_id.clone(),
        capabilities,
        accounting,
        payload_sha256: receipt.payload_sha256,
        peer_observed_wire_bytes: sent_bytes.saturating_add(received_bytes),
        peer_verified_chunks: receipt.verified_chunks,
        committed: true,
        peak_queued_bytes: progress.peak_queued_bytes,
        elapsed,
        throughput_bps: compute_throughput_bps(receipt.verified_bytes, elapsed),
        overhead_comparison: OverheadComparison::from_measured(
            adapter_type,
            receipt.verified_bytes,
            sent_bytes,
            model_estimated_overhead_ratio,
        ),
    })
}

/// The authenticated exchange: manifest, chunks one by one with their acknowledgements, receipt.
#[cfg(feature = "tls")]
async fn exchange(
    cx: &Cx,
    wire: &mut LiveWire,
    sender: &mut JointTransportSession,
    progress: &mut TransferProgress<'_>,
    budget: &LiveAdapterBudget,
    payload: &[u8],
) -> Result<ProtectedTransferReceipt, ExchangeError> {
    let limit = budget.io_timeout;
    let chunk_count = u32::try_from(progress.chunks.len()).map_err(|_| {
        ExchangeError::Refused(LiveAdapterError::BudgetExceeded {
            reason: "chunk count exceeds u32".to_string(),
        })
    })?;
    let payload_sha256: [u8; 32] = Sha256::digest(payload).into();

    // 1. The manifest, and the peer's authenticated answer to it.
    let manifest = ProtectedTransferManifest {
        chunk_count,
        total_bytes: payload.len() as u64,
        payload_sha256,
    };
    let packet = sender.seal(
        TransportChannel::TcpControl,
        ProtectedPayloadKind::ControlManifest,
        &manifest.to_bytes(),
    )?;
    wire.send(cx, limit, &packet)
        .await
        .map_err(|cause| ExchangeError::stopped("sending the manifest", cause))?;
    let answer = wire
        .receive(cx, limit)
        .await
        .map_err(|cause| ExchangeError::stopped("waiting for the answer to the manifest", cause))?;
    let answer = sender.open(TransportChannel::TcpControl, &answer)?;
    if answer.as_slice() != MANIFEST_ACK_MAGIC {
        return Err(ExchangeError::Refused(
            LiveAdapterError::ProtocolNegotiationRejected {
                status: None,
                reason: "invalid authenticated manifest ack".to_string(),
            },
        ));
    }

    // 2. The chunks. The queue is filled again before each wait for an acknowledgement, so it
    //    reaches its bound while the peer holds the acknowledgement back.
    loop {
        progress.fill_queue(budget);
        if cx.checkpoint().is_err() {
            return Err(ExchangeError::stopped(
                "chunks were queued",
                WireError::Cancelled,
            ));
        }
        let Some((index, chunk)) = progress.queue.pop_front() else {
            break;
        };
        let chunk_len = chunk.len() as u64;
        let accounting = &mut progress.accounting;
        accounting.queued_bytes = accounting.queued_bytes.saturating_sub(chunk_len);
        accounting.accepted_bytes = accounting.accepted_bytes.saturating_add(chunk_len);

        let failed = |during: &str, reason: String| {
            ExchangeError::stopped(format!("{during} chunk {index}"), WireError::Failed(reason))
        };
        let packet = sender
            .seal(
                TransportChannel::UdpSymbols,
                ProtectedPayloadKind::DataSymbol,
                &encode_symbol_chunk(index, chunk),
            )
            .map_err(|e| failed("sealing", e.to_string()))?;
        wire.send(cx, limit, &packet)
            .await
            .map_err(|cause| ExchangeError::stopped(format!("sending chunk {index}"), cause))?;
        let accounting = &mut progress.accounting;
        accounting.written_bytes = accounting.written_bytes.saturating_add(chunk_len);

        progress.fill_queue(budget);
        let ack = wire.receive(cx, limit).await.map_err(|cause| {
            ExchangeError::stopped(
                format!("waiting for the acknowledgement of chunk {index}"),
                cause,
            )
        })?;
        let ack = sender
            .open(TransportChannel::TcpControl, &ack)
            .map_err(|e| failed("opening the acknowledgement of", e.to_string()))?;
        match decode_chunk_ack(&ack) {
            Some((acknowledged, _)) if acknowledged == index => {}
            Some((acknowledged, _)) => {
                return Err(failed(
                    "expecting the acknowledgement of",
                    format!("got that of chunk {acknowledged}"),
                ));
            }
            None => {
                return Err(failed(
                    "reading the acknowledgement of",
                    "malformed payload".to_string(),
                ));
            }
        }
        let accounting = &mut progress.accounting;
        accounting.acknowledged_bytes = accounting.acknowledged_bytes.saturating_add(chunk_len);
        progress.acknowledged_chunks = progress.acknowledged_chunks.saturating_add(1);
    }

    // 3. The end of the transfer, and the peer's sealed receipt.
    let packet = sender.seal(
        TransportChannel::TcpControl,
        ProtectedPayloadKind::ControlComplete,
        b"done",
    )?;
    wire.send(cx, limit, &packet)
        .await
        .map_err(|cause| ExchangeError::stopped("sending the end of the transfer", cause))?;
    let packet = wire
        .receive(cx, limit)
        .await
        .map_err(|cause| ExchangeError::stopped("waiting for the receipt", cause))?;
    let packet = sender.open(TransportChannel::TcpControl, &packet)?;
    let receipt = ProtectedTransferReceipt::from_bytes(&packet)?;
    if receipt.payload_sha256 != payload_sha256
        || receipt.verified_bytes != payload.len() as u64
        || receipt.verified_chunks != chunk_count
    {
        return Err(ExchangeError::Refused(
            LiveAdapterError::IntegrityMismatch {
                reason: "peer commit receipt did not match local object digest/size".to_string(),
            },
        ));
    }
    Ok(receipt)
}

// ============================================================================
// Route 1: Live TCP/TLS Provider (`#[cfg(feature = "tls")]`)
// ============================================================================

#[cfg(feature = "tls")]
fn parse_cert_chain_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, LiveAdapterError> {
    let mut reader = io::BufReader::new(pem);
    let mut certs = Vec::new();
    for item in CertificateDer::pem_reader_iter(&mut reader) {
        let cert = item.map_err(|e| LiveAdapterError::TlsHandshakeRejected {
            reason: format!("invalid certificate PEM: {e}"),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(LiveAdapterError::TlsHandshakeRejected {
            reason: "no certificates found in PEM".to_string(),
        });
    }
    Ok(certs)
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
fn parse_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, LiveAdapterError> {
    let mut reader = io::BufReader::new(pem);
    PrivateKeyDer::pem_reader_iter(&mut reader)
        .next()
        .transpose()
        .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
            reason: format!("invalid private key PEM: {e}"),
        })?
        .ok_or_else(|| LiveAdapterError::TlsHandshakeRejected {
            reason: "no private key found in PEM".to_string(),
        })
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
fn write_framed_packet_io<W: Write>(
    writer: &mut W,
    packet: &ProtectedWirePacket,
    split: Option<Duration>,
) -> Result<(), LiveAdapterError> {
    let encoded = encode_len_prefixed_packet(packet);
    let mut write = |part: &[u8]| {
        writer
            .write_all(part)
            .and_then(|()| writer.flush())
            .map_err(|e| LiveAdapterError::Io(e.to_string()))
    };
    let Some(pause) = split else {
        return write(&encoded);
    };
    let (first, second) = encoded.split_at(encoded.len() / 2);
    write(first)?;
    thread::sleep(pause);
    write(second)
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
fn read_framed_packet_io<R: Read>(reader: &mut R) -> Result<ProtectedWirePacket, LiveAdapterError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_WIRE_FRAME_BYTES {
        return Err(LiveAdapterError::Io(format!(
            "invalid framed TLS ATP packet length: {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    ProtectedWirePacket::from_bytes(&payload)
        .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))
}

/// Configuration for a controlled live TCP/TLS ATP endpoint.
#[cfg(all(feature = "tls", feature = "test-internals"))]
#[derive(Clone)]
pub struct ControlledTlsServerConfig {
    /// PEM-encoded server certificate chain.
    pub cert_chain_pem: Vec<u8>,
    /// PEM-encoded server private key.
    pub private_key_pem: Vec<u8>,
    /// ALPN protocols accepted by this TLS server (e.g. `b"atp/1"`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// #100 session security shared with the authorized initiator.
    pub security: LiveSessionSecurity,
    /// Caller budget enforced on the server side.
    pub budget: LiveAdapterBudget,
    /// Optional fault injection: pause reading/acknowledging after `N` chunks.
    pub pause_after_chunks: Option<u32>,
    /// Optional gate paired with `pause_after_chunks`.
    pub backpressure_gate: Option<Arc<BackpressureGate>>,
    /// Optional fault injection: hard-drop the TCP/TLS connection after `N` chunks.
    pub drop_after_chunks: Option<u32>,
    /// Optional fault injection: send each reply as two TLS records with this pause between them.
    pub split_replies: Option<Duration>,
}

/// Live loopback TCP/TLS server executing real `rustls` handshakes and #100
/// authenticated ATP commit verification.
#[cfg(all(feature = "tls", feature = "test-internals"))]
pub struct ControlledTlsServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    observation: Arc<Mutex<PeerObservationSnapshot>>,
    active_workers: Arc<AtomicU32>,
    join_handle: Option<JoinHandle<()>>,
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
impl ControlledTlsServer {
    /// Bind and start a controlled live TCP/TLS ATP endpoint on `127.0.0.1:0`.
    pub fn start(config: ControlledTlsServerConfig) -> Result<Self, LiveAdapterError> {
        config.budget.validate()?;
        let certs = parse_cert_chain_pem(&config.cert_chain_pem)?;
        let key = parse_private_key_pem(&config.private_key_pem)?;
        let provider = crate::tls::resolve_crypto_provider(None)
            .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
                reason: e.to_string(),
            })?;
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
                reason: e.to_string(),
            })?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
                reason: e.to_string(),
            })?;
        tls_cfg.alpn_protocols = config.alpn_protocols.clone();
        let tls_cfg = Arc::new(tls_cfg);

        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| LiveAdapterError::Io(format!("bind TLS listener: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let observation = Arc::new(Mutex::new(PeerObservationSnapshot::default()));
        let active_workers = Arc::new(AtomicU32::new(0));

        let stop_bg = Arc::clone(&stop);
        let obs_bg = Arc::clone(&observation);
        let workers_bg = Arc::clone(&active_workers);
        let join_handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let tls_cfg = Arc::clone(&tls_cfg);
                        let cfg = config.clone();
                        let stop_w = Arc::clone(&stop_bg);
                        let obs_w = Arc::clone(&obs_bg);
                        let w_count = Arc::clone(&workers_bg);
                        w_count.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut guard) = obs_w.lock() {
                            guard.active_workers = w_count.load(Ordering::SeqCst);
                        }
                        workers.push(thread::spawn(move || {
                            let _ = handle_tls_server_connection(
                                stream, tls_cfg, cfg, &stop_w, &obs_w,
                            );
                            w_count.fetch_sub(1, Ordering::SeqCst);
                            if let Ok(mut guard) = obs_w.lock() {
                                guard.active_workers = w_count.load(Ordering::SeqCst);
                            }
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(Self {
            local_addr,
            stop,
            observation,
            active_workers,
            join_handle: Some(join_handle),
        })
    }

    /// Listening loopback address of this live TCP/TLS server.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Snapshot of wire bytes, verified chunks, and commit state observed by the server.
    #[must_use]
    pub fn snapshot(&self) -> PeerObservationSnapshot {
        let mut snap = self
            .observation
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        snap.active_workers = self.active_workers.load(Ordering::SeqCst);
        snap
    }

    /// Shut down the listener and join all connection handler threads cleanly.
    pub fn shutdown(mut self) -> PeerObservationSnapshot {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        self.snapshot()
    }
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
impl Drop for ControlledTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(all(feature = "tls", feature = "test-internals"))]
fn handle_tls_server_connection(
    stream: std::net::TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    config: ControlledTlsServerConfig,
    stop: &AtomicBool,
    observation: &Arc<Mutex<PeerObservationSnapshot>>,
) -> Result<(), LiveAdapterError> {
    stream
        .set_nonblocking(false)
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    stream
        .set_read_timeout(Some(config.budget.io_timeout))
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    stream
        .set_write_timeout(Some(config.budget.io_timeout))
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    let _ = stream.set_nodelay(true);

    let mut counting = CountingStream::new(stream);
    let wire_in = Arc::clone(&counting.bytes_read);
    let wire_out = Arc::clone(&counting.bytes_written);
    let mut conn = rustls::ServerConnection::new(tls_cfg)
        .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
            reason: e.to_string(),
        })?;
    conn.complete_io(&mut counting)
        .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
            reason: e.to_string(),
        })?;

    if let Ok(mut guard) = observation.lock() {
        guard.negotiated_protocol = conn.protocol_version().map(|v| format!("{v:?}"));
        guard.negotiated_alpn = conn
            .alpn_protocol()
            .map(|a| String::from_utf8_lossy(a).into_owned());
        guard.observed_wire_bytes_in = wire_in.load(Ordering::Relaxed);
        guard.observed_wire_bytes_out = wire_out.load(Ordering::Relaxed);
    }

    let mut tls_stream = rustls::StreamOwned::new(conn, counting);
    let responder_session = config
        .security
        .build_session(SessionRole::Responder, &config.budget)?;
    let mut receiver = ProtectedDualTransportReceiver::new(responder_session);

    let mut chunks_seen: u32 = 0;
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let pkt = match read_framed_packet_io(&mut tls_stream) {
            Ok(pkt) => pkt,
            Err(_) => break,
        };
        if let Ok(mut guard) = observation.lock() {
            guard.observed_wire_bytes_in = wire_in.load(Ordering::Relaxed);
            guard.observed_wire_bytes_out = wire_out.load(Ordering::Relaxed);
        }

        match pkt.payload_kind {
            ProtectedPayloadKind::ControlManifest => {
                receiver
                    .ingest_control_packet(&pkt)
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                let ack_pkt = receiver
                    .session_mut()
                    .seal(
                        TransportChannel::TcpControl,
                        ProtectedPayloadKind::ControlCustom,
                        MANIFEST_ACK_MAGIC,
                    )
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                write_framed_packet_io(&mut tls_stream, &ack_pkt, config.split_replies)?;
            }
            ProtectedPayloadKind::DataSymbol => {
                let chunk_idx = receiver
                    .ingest_symbol_packet(&pkt, true)
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                chunks_seen = chunks_seen.saturating_add(1);
                if let Ok(mut guard) = observation.lock() {
                    guard.verified_chunks = chunks_seen;
                    guard.observed_wire_bytes_in = wire_in.load(Ordering::Relaxed);
                }

                if config.drop_after_chunks == Some(chunks_seen) {
                    // Hard-drop the live path mid-transfer before acknowledging further chunks.
                    let _ = tls_stream.sock.inner.shutdown(std::net::Shutdown::Both);
                    break;
                }

                if config.pause_after_chunks == Some(chunks_seen) {
                    if let Some(gate) = &config.backpressure_gate {
                        gate.mark_paused();
                        gate.wait_for_release_or_stop(stop, config.budget.io_timeout);
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }

                // Estimate chunk payload length from the packet plaintext length minus 4-byte index.
                let ack_payload = encode_chunk_ack(chunk_idx, 0);
                let ack_pkt = receiver
                    .session_mut()
                    .seal(
                        TransportChannel::TcpControl,
                        ProtectedPayloadKind::ControlCustom,
                        &ack_payload,
                    )
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                write_framed_packet_io(&mut tls_stream, &ack_pkt, config.split_replies)?;
            }
            ProtectedPayloadKind::ControlComplete => {
                receiver
                    .ingest_control_packet(&pkt)
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                let (receipt, receipt_pkt) = receiver
                    .finalize_and_seal_receipt()
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
                write_framed_packet_io(&mut tls_stream, &receipt_pkt, config.split_replies)?;
                // `Ok(0)` is the peer's close_notify; a bare end of the connection is an error.
                let orderly_end = matches!(tls_stream.read(&mut [0u8; 1]), Ok(0));
                if let Ok(mut guard) = observation.lock() {
                    guard.orderly_end = orderly_end;
                    guard.committed_sha256 = Some(receipt.payload_sha256);
                    guard.committed_bytes = receipt.verified_bytes;
                    guard.verified_chunks = receipt.verified_chunks;
                    guard.observed_wire_bytes_in = wire_in.load(Ordering::Relaxed);
                    guard.observed_wire_bytes_out = wire_out.load(Ordering::Relaxed);
                }
                break;
            }
            _ => {
                receiver
                    .ingest_control_packet(&pkt)
                    .map_err(|e| LiveAdapterError::CryptoError(e.to_string()))?;
            }
        }
    }

    if let Ok(mut guard) = observation.lock() {
        guard.observed_wire_bytes_in = wire_in.load(Ordering::Relaxed);
        guard.observed_wire_bytes_out = wire_out.load(Ordering::Relaxed);
    }
    receiver.session_mut().shutdown();
    Ok(())
}

/// Client configuration for live TCP/TLS ATP transfers.
#[cfg(feature = "tls")]
#[derive(Clone)]
pub struct LiveTcpTlsConfig {
    /// PEM-encoded trust anchor certificate(s) verified via WebPKI.
    pub root_ca_pem: Vec<u8>,
    /// Expected server DNS name verified against the peer certificate SAN.
    pub server_name: String,
    /// ALPN protocols offered during TLS handshake (e.g. `b"atp/1"`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Required ALPN protocol; if `Some`, mismatch fails closed immediately.
    pub required_alpn: Option<Vec<u8>>,
    /// Bounded memory/queue/timeout budget.
    pub budget: LiveAdapterBudget,
}

/// Live TCP/TLS client backed by `rustls` over real OS TCP sockets.
///
/// **Experimental:** used by no command and not by the runtime. See the [module](crate::atp::adapter::live).
#[cfg(feature = "tls")]
#[derive(Debug, Default)]
pub struct LiveTcpTlsClient {
    ledger: LiveClientLedger,
}

#[cfg(feature = "tls")]
impl LiveTcpTlsClient {
    /// Create a new live TCP/TLS adapter client.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ledger: LiveClientLedger::default(),
        }
    }

    /// Inspect live session, receipt, and throughput accounting.
    #[must_use]
    pub const fn ledger(&self) -> &LiveClientLedger {
        &self.ledger
    }

    /// Transfer `payload` to a live TCP/TLS endpoint under #99 memory bounds and
    /// #100 joint AEAD + commit receipt verification.
    ///
    /// The transfer waits on the runtime's sockets and leaves the worker to other tasks. When
    /// `cx` is cancelled, it closes the connection and returns [`LiveAdapterError::Cancelled`];
    /// dropping the future closes the connection too. A cancellation that arrives after the
    /// receipt is verified does not take the receipt back.
    pub async fn transfer(
        &mut self,
        cx: &Cx,
        endpoint: SocketAddr,
        config: &LiveTcpTlsConfig,
        security: &LiveSessionSecurity,
        payload: &[u8],
    ) -> Result<LiveTransferReceipt, LiveAdapterError> {
        config.budget.admit(payload.len())?;
        let sender = security.build_session(SessionRole::Initiator, &config.budget)?;
        self.ledger.attempted_connections = self.ledger.attempted_connections.saturating_add(1);
        let connected = connect_tls(cx, endpoint, config).await;
        let (stream, capabilities) = self.ledger.count_failed(connected)?;

        let session = OpenSession::new(&mut self.ledger);
        let receipt = transfer_over(
            cx,
            LiveWire::Tls(Box::new(stream)),
            capabilities,
            super::tcptls::TcpTlsAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
            &config.budget,
            security,
            sender,
            payload,
        )
        .await?;
        session.commit(&receipt);
        Ok(receipt)
    }
}

/// Open a verified TLS session to `endpoint` and record what was negotiated.
#[cfg(feature = "tls")]
async fn connect_tls(
    cx: &Cx,
    endpoint: SocketAddr,
    config: &LiveTcpTlsConfig,
) -> Result<
    (
        TlsStream<CountingStream<TcpStream>>,
        ObservedProviderCapabilities,
    ),
    LiveAdapterError,
> {
    let rejected = |reason: String| LiveAdapterError::TlsHandshakeRejected { reason };
    let limit = config.budget.io_timeout;

    let mut roots = rustls::RootCertStore::empty();
    for cert in parse_cert_chain_pem(&config.root_ca_pem)? {
        roots
            .add(cert)
            .map_err(|e| rejected(format!("invalid trust root: {e}")))?;
    }
    let provider =
        crate::tls::resolve_crypto_provider(None).map_err(|e| rejected(e.to_string()))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| rejected(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = config.alpn_protocols.clone();
    TlsConnector::validate_domain(&config.server_name)
        .map_err(|e| rejected(format!("invalid SNI server name: {e}")))?;
    let connector = TlsConnector::new(tls);

    let tcp = match wire_step(cx, limit, TcpStream::connect_timeout(endpoint, limit)).await {
        Ok(tcp) => tcp,
        Err(WireError::Cancelled) => {
            return Err(cancelled_while_connecting(AdapterType::TcpTlsFallback));
        }
        Err(error) => {
            return Err(LiveAdapterError::ConnectionRefused {
                endpoint: endpoint.to_string(),
                reason: error.to_string(),
            });
        }
    };
    let local_addr = tcp
        .local_addr()
        .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    let _ = tcp.set_nodelay(true);

    let handshake = connector.connect(&config.server_name, CountingStream::new(tcp));
    let stream = match wire_step(cx, limit, handshake).await {
        Ok(stream) => stream,
        Err(WireError::Cancelled) => {
            return Err(cancelled_while_connecting(AdapterType::TcpTlsFallback));
        }
        Err(error) => return Err(rejected(error.to_string())),
    };

    let negotiated_alpn = stream.alpn_protocol().map(<[u8]>::to_vec);
    if let Some(required) = &config.required_alpn {
        if negotiated_alpn.as_ref() != Some(required) {
            return Err(rejected(format!(
                "ALPN mismatch: expected {:?}, negotiated {:?}",
                String::from_utf8_lossy(required),
                negotiated_alpn.as_deref().map(String::from_utf8_lossy)
            )));
        }
    }

    let capabilities = ObservedProviderCapabilities {
        adapter_type: AdapterType::TcpTlsFallback,
        provenance: ExecutionProvenance::LiveProvider,
        availability: RouteAvailability::Available,
        provider_name: "rustls-tcp".to_string(),
        local_endpoint: Some(local_addr.to_string()),
        remote_endpoint: Some(endpoint.to_string()),
        negotiated_protocol: stream.protocol_version().map(|v| format!("{v:?}")),
        negotiated_cipher_suite: stream.negotiated_cipher_suite().map(|cs| format!("{cs:?}")),
        negotiated_alpn: negotiated_alpn
            .as_deref()
            .map(|a| String::from_utf8_lossy(a).into_owned()),
        peer_cert_sha256: stream
            .peer_leaf_certificate_der()
            .map(|leaf| hex_bytes(&Sha256::digest(&leaf))),
        supports_streams: true,
        supports_datagrams: false,
        observed_max_frame_bytes: Some(config.budget.max_chunk_bytes),
        diagnostics: vec!["route=live-tcp-tls".to_string(), format!("peer={endpoint}")],
    };
    Ok((stream, capabilities))
}

// ============================================================================
// Routes 2 & 3: Live WebTransport over HTTP/3 & Live MASQUE CONNECT-UDP Proxy
// (`#[cfg(all(feature = "http3", feature = "tls"))]`)
// ============================================================================

#[cfg(all(feature = "http3", feature = "tls"))]
fn h3_quic_connection_config() -> NativeQuicConnectionConfig {
    NativeQuicConnectionConfig {
        max_local_bidi: 16,
        max_local_uni: 8,
        send_window: 1 << 18,
        recv_window: 1 << 18,
        connection_send_limit: 4 << 20,
        connection_recv_limit: 4 << 20,
        ..NativeQuicConnectionConfig::default()
    }
}

#[cfg(all(feature = "http3", feature = "tls"))]
fn h3_transport_parameters(config: NativeQuicConnectionConfig) -> TransportParameters {
    TransportParameters {
        max_udp_payload_size: Some(1_200),
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_stream_data_uni: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        initial_max_streams_uni: Some(config.max_local_uni),
        disable_active_migration: true,
        max_datagram_frame_size: Some(config.max_datagram_frame_size as u64),
        ..TransportParameters::default()
    }
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
fn encode_h3_transport_parameters(
    config: NativeQuicConnectionConfig,
) -> Result<Vec<u8>, LiveAdapterError> {
    let mut encoded = Vec::new();
    h3_transport_parameters(config)
        .encode(&mut encoded)
        .map_err(|e| LiveAdapterError::Io(format!("encode QUIC transport params: {e}")))?;
    Ok(encoded)
}

#[cfg(all(feature = "http3", feature = "tls"))]
fn h3_default_udp_config() -> QuicUdpEndpointConfig {
    QuicUdpEndpointConfig {
        max_packet_size: 16_384,
        ..QuicUdpEndpointConfig::default()
    }
}

/// Open a verified HTTP/3 session to `peer` and an Extended CONNECT tunnel in it. Returns the
/// tunnel with the local address and the negotiated ALPN.
#[cfg(all(feature = "http3", feature = "tls"))]
#[allow(clippy::too_many_arguments)]
async fn connect_h3_tunnel(
    cx: &Cx,
    adapter_type: AdapterType,
    peer: SocketAddr,
    initial_dcid: ConnectionId,
    client_cid: &[u8],
    server_name: &str,
    root_ca_pem: &[u8],
    budget: &LiveAdapterBudget,
    connect: H3PseudoHeaders,
    headers: Vec<(String, String)>,
) -> Result<(NativeH3Tunnel, SocketAddr, String), LiveAdapterError> {
    let tls_rejected = |reason: String| LiveAdapterError::TlsHandshakeRejected { reason };
    let connect_rejected = |status: Option<u16>, reason: String| {
        if adapter_type == AdapterType::MasqueConnectUdp {
            LiveAdapterError::ProxyRejected { status, reason }
        } else {
            LiveAdapterError::ProtocolNegotiationRejected { status, reason }
        }
    };
    let limit = budget.io_timeout;

    let roots = parse_cert_chain_pem(root_ca_pem)?;
    let tls = client_config(roots, vec![QUIC_H3_ALPN.to_vec()])
        .map_err(|e| tls_rejected(e.to_string()))?;
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|e| tls_rejected(format!("invalid SNI server name: {e}")))?;
    let client_cid =
        ConnectionId::new(client_cid).map_err(|e| LiveAdapterError::Io(e.to_string()))?;
    let quic = h3_quic_connection_config();
    let driver = QuicHandshakeDriver::client_for_connection_id(
        tls,
        server_name,
        h3_transport_parameters(quic),
        client_cid,
    )
    .map_err(|e| tls_rejected(e.to_string()))?;

    // The wildcard address of the peer's family: a socket on loopback reaches no other host.
    let wildcard = match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let bind = QuicUdpEndpoint::bind(cx, wildcard, h3_default_udp_config());
    let endpoint = match wire_step(cx, limit, bind).await {
        Ok(endpoint) => endpoint,
        Err(WireError::Cancelled) => return Err(cancelled_while_connecting(adapter_type)),
        Err(error) => return Err(LiveAdapterError::Io(error.to_string())),
    };
    let local_addr = endpoint.local_addr();

    let handshake = NativeQuicUdpConnection::connect(
        cx,
        endpoint,
        peer,
        driver,
        initial_dcid,
        client_cid,
        quic,
        QUIC_H3_ALPN,
    );
    let connection = match wire_step(cx, limit, handshake).await {
        Ok(connection) => connection,
        Err(WireError::Cancelled) => return Err(cancelled_while_connecting(adapter_type)),
        Err(WireError::TimedOut) => {
            return Err(LiveAdapterError::ConnectionRefused {
                endpoint: peer.to_string(),
                reason: "QUIC handshake timed out (no listener or unreachable)".to_string(),
            });
        }
        Err(WireError::Failed(reason)) => return Err(tls_rejected(reason)),
    };
    let negotiated_alpn = String::from_utf8_lossy(connection.negotiated_alpn()).into_owned();

    let client = NativeH3Client::new(
        connection,
        NativeH3ClientConfig {
            timeout: limit,
            // The payload is the caller's own slice, and the peer answers each chunk with one
            // small packet: neither direction needs a second size limit.
            max_request_body_bytes: isize::MAX as usize,
            max_response_body_bytes: isize::MAX as usize,
            ..NativeH3ClientConfig::default()
        },
    )
    .map_err(|e| connect_rejected(None, e.to_string()))?;
    let request = H3RequestHead::new_with_settings(connect, headers, true)
        .map_err(|e| connect_rejected(None, e.to_string()))?;
    match client.connect_tunnel(cx, request).await {
        Ok(tunnel) => Ok((tunnel, local_addr, negotiated_alpn)),
        Err(_) if cx.checkpoint().is_err() => Err(cancelled_while_connecting(adapter_type)),
        Err(NativeH3TunnelError::Rejected(status)) => Err(connect_rejected(
            Some(status),
            format!("Extended CONNECT was rejected with HTTP {status}"),
        )),
        Err(NativeH3TunnelError::NotNegotiated) => Err(connect_rejected(
            None,
            "the peer did not enable HTTP/3 Extended CONNECT".to_string(),
        )),
        Err(error) => Err(connect_rejected(None, error.to_string())),
    }
}

/// Configuration for a controlled live WebTransport-over-HTTP/3 server.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
#[derive(Clone)]
pub struct ControlledWebTransportConfig {
    /// PEM-encoded server leaf certificate chain.
    pub cert_chain_pem: Vec<u8>,
    /// PEM-encoded server private key.
    pub private_key_pem: Vec<u8>,
    /// Allowed Origin header values (empty = allow any).
    pub allowed_origins: Vec<String>,
    /// Allowed WebTransport Extended CONNECT `:path` (e.g. `"/atp/wt"`).
    pub allowed_path: String,
    /// Whether server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    pub enable_connect_protocol: bool,
    /// #100 authenticated session security parameters.
    pub security: LiveSessionSecurity,
    /// Bounded transfer budget.
    pub budget: LiveAdapterBudget,
    /// Optional fault injection: pause after `N` chunks.
    pub pause_after_chunks: Option<u32>,
    /// Optional backpressure release gate.
    pub backpressure_gate: Option<Arc<BackpressureGate>>,
    /// Optional fault injection: drop H3 connection after `N` chunks.
    pub drop_after_chunks: Option<u32>,
}

/// Client configuration for live WebTransport-over-HTTP/3 transfers.
#[cfg(all(feature = "http3", feature = "tls"))]
#[derive(Clone)]
pub struct LiveWebTransportConfig {
    /// PEM-encoded CA trust anchor verified via WebPKI.
    pub root_ca_pem: Vec<u8>,
    /// Expected TLS SNI hostname (e.g. `"localhost"`).
    pub server_name: String,
    /// HTTP/3 `:authority` header (e.g. `"localhost:443"`).
    pub authority: String,
    /// WebTransport Extended CONNECT `:path` (e.g. `"/atp/wt"`).
    pub path: String,
    /// Browser `origin` header sent during WebTransport handshake.
    pub origin: String,
    /// Bounded memory/queue/timeout budget.
    pub budget: LiveAdapterBudget,
}

/// Controlled live WebTransport-over-HTTP/3 server bound on a real loopback UDP
/// socket. Call [`Self::serve_one`] concurrently with [`LiveWebTransportClient::transfer`].
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
pub struct ControlledWebTransportServer {
    endpoint: QuicUdpEndpoint,
    local_addr: SocketAddr,
    config: ControlledWebTransportConfig,
    initial_dcid: ConnectionId,
    server_cid: ConnectionId,
    observation: Arc<Mutex<PeerObservationSnapshot>>,
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
impl ControlledWebTransportServer {
    /// Bind a real loopback UDP socket for a controlled WebTransport endpoint.
    pub async fn bind(
        cx: &Cx,
        config: ControlledWebTransportConfig,
    ) -> Result<Self, LiveAdapterError> {
        config.budget.validate()?;
        let endpoint = QuicUdpEndpoint::bind(
            cx,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            h3_default_udp_config(),
        )
        .await
        .map_err(|e| LiveAdapterError::Io(format!("bind WebTransport UDP endpoint: {e}")))?;
        let local_addr = endpoint.local_addr();
        let initial_dcid = ConnectionId::new(b"atpwt001")
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        let server_cid = ConnectionId::new(b"atpwts01")
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        Ok(Self {
            endpoint,
            local_addr,
            config,
            initial_dcid,
            server_cid,
            observation: Arc::new(Mutex::new(PeerObservationSnapshot::default())),
        })
    }

    /// Bound loopback UDP address of this WebTransport server.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Expected initial DCID for this single-connection controlled endpoint.
    #[must_use]
    pub const fn initial_dcid(&self) -> ConnectionId {
        self.initial_dcid
    }

    /// Shared observation handle updated live as packets arrive.
    #[must_use]
    pub fn observation(&self) -> Arc<Mutex<PeerObservationSnapshot>> {
        Arc::clone(&self.observation)
    }

    /// Accept and serve one live WebTransport-over-HTTP/3 session until commit,
    /// rejection, cancellation, or timeout.
    pub async fn serve_one(
        self,
        cx: &Cx,
        stop: Arc<LiveServerStop>,
    ) -> Result<PeerObservationSnapshot, LiveAdapterError> {
        let certs = parse_cert_chain_pem(&self.config.cert_chain_pem)?;
        let key = parse_private_key_pem(&self.config.private_key_pem)?;
        let server_tls = server_config(certs, key, vec![QUIC_H3_ALPN.to_vec()]).map_err(|e| {
            LiveAdapterError::TlsHandshakeRejected {
                reason: e.to_string(),
            }
        })?;
        let conn_cfg = h3_quic_connection_config();
        let driver =
            QuicHandshakeDriver::server(server_tls, encode_h3_transport_parameters(conn_cfg)?)
                .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
                    reason: e.to_string(),
                })?;

        let accept_fut = NativeQuicUdpConnection::accept(
            cx,
            self.endpoint,
            driver,
            self.initial_dcid,
            self.server_cid,
            conn_cfg,
            QUIC_H3_ALPN,
        );
        let mut server_conn = match crate::time::timeout(
            cx.now(),
            self.config.budget.io_timeout,
            accept_fut,
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return Err(LiveAdapterError::TlsHandshakeRejected {
                    reason: err.to_string(),
                });
            }
            Err(_) => {
                return Err(LiveAdapterError::ConnectionRefused {
                    endpoint: self.local_addr.to_string(),
                    reason: "WebTransport server accept timed out".to_string(),
                });
            }
        };

        let server_id = server_conn.local_connection_id();
        if let Ok(mut guard) = self.observation.lock() {
            guard.negotiated_protocol = Some("h3/webtransport".to_string());
            guard.negotiated_alpn = Some(
                String::from_utf8_lossy(server_conn.negotiated_alpn()).into_owned(),
            );
            guard.active_workers = 1;
        }

        let mut h3_session = NativeH3Session::server();
        let recv_cap = std::num::NonZeroUsize::new(16_384).ok_or_else(|| {
            LiveAdapterError::Io("invalid H3 streaming receive capacity".to_string())
        })?;
        h3_session
            .enable_streaming_receive(recv_cap)
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        let settings = H3Settings {
            enable_connect_protocol: Some(self.config.enable_connect_protocol),
            h3_datagram: Some(true),
            ..H3Settings::default()
        };
        h3_session
            .initialize(cx, server_conn.connection_mut(), settings)
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;

        let mut endpoint = server_conn
            .into_managed(
                cx,
                ManagedEndpointConfig {
                    is_server: true,
                    max_connections: 1,
                    ..Default::default()
                },
            )
            .map_err(|e| LiveAdapterError::Io(format!("managed WebTransport server: {e:?}")))?;

        let responder_session = self
            .config
            .security
            .build_session(SessionRole::Responder, &self.config.budget)?;
        let mut receiver = ProtectedDualTransportReceiver::new(responder_session);

        let mut stream_id_opt = None;
        let mut writer: Option<NativeH3ResponseBodyWriter> = None;
        let mut inbound_buf: Vec<u8> = Vec::new();
        let mut outbound_queue: VecDeque<Vec<u8>> = VecDeque::new();
        let mut finish_response = false;
        let mut rejected_response = false;
        let mut chunks_seen: u32 = 0;
        let mut paused_notified = false;
        let mut dropped_path = false;
        let obs = Arc::clone(&self.observation);
        let cfg = self.config.clone();

        let _ = crate::time::timeout(
            cx.now(),
            cfg.budget.io_timeout.saturating_mul(2),
            endpoint.run_event_loop_with_application(cx, |cx, endpoint, task| {
                stop.register_waker(task.waker());
                if dropped_path {
                    return Poll::Ready(Ok(()));
                }
                match endpoint.with_connection_mut(cx, server_id, |connection| {
                    let paused = !stop.is_stopped()
                        && cfg.pause_after_chunks == Some(chunks_seen)
                        && cfg
                            .backpressure_gate
                            .as_ref()
                            .is_some_and(|gate| !gate.is_released());
                    if paused {
                        if let Some(gate) = &cfg.backpressure_gate {
                            gate.register_waker(task.waker());
                            if !paused_notified {
                                paused_notified = true;
                                gate.mark_paused();
                            }
                        }
                        return Poll::Pending;
                    }

                    for step in 0..32 {
                        let event = match h3_session.poll_event(cx, connection, task) {
                            Poll::Pending => break,
                            Poll::Ready(Err(err)) => {
                                return Poll::Ready(Err(ManagedEndpointError::UdpEndpoint(
                                    err.to_string(),
                                )));
                            }
                            Poll::Ready(Ok(ev)) => ev,
                        };
                        match event {
                            NativeH3Event::RequestHeaders { stream_id, head } => {
                                stream_id_opt = Some(stream_id);
                                let is_wt = head.pseudo.method.as_deref() == Some("CONNECT")
                                    && head.pseudo.protocol.as_deref() == Some("webtransport");
                                let path_ok =
                                    head.pseudo.path.as_deref() == Some(cfg.allowed_path.as_str());
                                let origin_hdr = head
                                    .headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                                    .map(|(_, v)| v.as_str());
                                let origin_ok = cfg.allowed_origins.is_empty()
                                    || origin_hdr.is_some_and(|o| {
                                        cfg.allowed_origins.iter().any(|allowed| allowed == o)
                                    });

                                let response = if !is_wt || !origin_ok {
                                    rejected_response = true;
                                    finish_response = true;
                                    H3ResponseHead::new(403, vec![]).map_err(|e| {
                                        ManagedEndpointError::UdpEndpoint(e.to_string())
                                    })
                                } else if !path_ok {
                                    rejected_response = true;
                                    finish_response = true;
                                    H3ResponseHead::new(404, vec![]).map_err(|e| {
                                        ManagedEndpointError::UdpEndpoint(e.to_string())
                                    })
                                } else {
                                    H3ResponseHead::new(
                                        200,
                                        vec![(
                                            "sec-webtransport-http3-draft02".to_string(),
                                            "1".to_string(),
                                        )],
                                    )
                                    .map_err(|e| ManagedEndpointError::UdpEndpoint(e.to_string()))
                                };
                                let response = match response {
                                    Ok(r) => r,
                                    Err(e) => return Poll::Ready(Err(e)),
                                };
                                match h3_session.start_response_body_writer(
                                    cx,
                                    connection,
                                    stream_id,
                                    &response,
                                    rejected_response,
                                ) {
                                    Ok(w) => writer = Some(w),
                                    Err(e) => {
                                        return Poll::Ready(Err(ManagedEndpointError::UdpEndpoint(
                                            e.to_string(),
                                        )));
                                    }
                                }
                            }
                            NativeH3Event::Data { bytes, .. } => {
                                if let Ok(mut guard) = obs.lock() {
                                    guard.observed_wire_bytes_in = guard
                                        .observed_wire_bytes_in
                                        .saturating_add(bytes.len() as u64);
                                }
                                inbound_buf.extend_from_slice(&bytes);
                                loop {
                                    match try_pop_len_prefixed_packet(&mut inbound_buf) {
                                        Ok(Some(pkt)) => match pkt.payload_kind {
                                            ProtectedPayloadKind::ControlManifest => {
                                                if let Err(e) = receiver.ingest_control_packet(&pkt) {
                                                    return Poll::Ready(Err(
                                                        ManagedEndpointError::UdpEndpoint(
                                                            e.to_string(),
                                                        ),
                                                    ));
                                                }
                                                if let Ok(ack) = receiver.session_mut().seal(
                                                    TransportChannel::TcpControl,
                                                    ProtectedPayloadKind::ControlCustom,
                                                    MANIFEST_ACK_MAGIC,
                                                ) {
                                                    outbound_queue
                                                        .push_back(encode_len_prefixed_packet(&ack));
                                                }
                                            }
                                            ProtectedPayloadKind::DataSymbol => {
                                                let chunk_idx = match receiver
                                                    .ingest_symbol_packet(&pkt, true)
                                                {
                                                    Ok(idx) => idx,
                                                    Err(e) => {
                                                        return Poll::Ready(Err(
                                                            ManagedEndpointError::UdpEndpoint(
                                                                e.to_string(),
                                                            ),
                                                        ));
                                                    }
                                                };
                                                chunks_seen = chunks_seen.saturating_add(1);
                                                if let Ok(mut guard) = obs.lock() {
                                                    guard.verified_chunks = chunks_seen;
                                                }
                                                if cfg.drop_after_chunks == Some(chunks_seen) {
                                                    dropped_path = true;
                                                    return Poll::Ready(Ok(()));
                                                }
                                                let ack_payload = encode_chunk_ack(chunk_idx, 0);
                                                if let Ok(ack) = receiver.session_mut().seal(
                                                    TransportChannel::TcpControl,
                                                    ProtectedPayloadKind::ControlCustom,
                                                    &ack_payload,
                                                ) {
                                                    outbound_queue
                                                        .push_back(encode_len_prefixed_packet(&ack));
                                                }
                                            }
                                            ProtectedPayloadKind::ControlComplete => {
                                                if let Err(e) = receiver.ingest_control_packet(&pkt) {
                                                    return Poll::Ready(Err(
                                                        ManagedEndpointError::UdpEndpoint(
                                                            e.to_string(),
                                                        ),
                                                    ));
                                                }
                                                match receiver.finalize_and_seal_receipt() {
                                                    Ok((receipt, receipt_pkt)) => {
                                                        outbound_queue.push_back(
                                                            encode_len_prefixed_packet(&receipt_pkt),
                                                        );
                                                        finish_response = true;
                                                        if let Ok(mut guard) = obs.lock() {
                                                            guard.committed_sha256 =
                                                                Some(receipt.payload_sha256);
                                                            guard.committed_bytes =
                                                                receipt.verified_bytes;
                                                            guard.verified_chunks =
                                                                receipt.verified_chunks;
                                                        }
                                                    }
                                                    Err(e) => {
                                                        return Poll::Ready(Err(
                                                            ManagedEndpointError::UdpEndpoint(
                                                                e.to_string(),
                                                            ),
                                                        ));
                                                    }
                                                }
                                            }
                                            _ => {}
                                        },
                                        Ok(None) => break,
                                        Err(e) => {
                                            return Poll::Ready(Err(
                                                ManagedEndpointError::UdpEndpoint(e.to_string()),
                                            ));
                                        }
                                    }
                                }
                            }
                            NativeH3Event::Finished { .. } => {
                                if let Ok(mut guard) = obs.lock() {
                                    guard.orderly_end = true;
                                }
                            }
                            NativeH3Event::Settings(_) | NativeH3Event::StreamReset { .. } => {}
                            _ => {}
                        }
                        if step == 31 {
                            task.waker().wake_by_ref();
                        }
                    }

                    if stream_id_opt.is_some() {
                        if let Some(w) = writer.as_mut() {
                            for step in 0..32 {
                                if w.is_finished() {
                                    break;
                                }
                                match w.poll_flush(cx, connection, task) {
                                    Poll::Pending => break,
                                    Poll::Ready(Err(err)) => {
                                        return Poll::Ready(Err(
                                            ManagedEndpointError::UdpEndpoint(err.to_string()),
                                        ));
                                    }
                                    Poll::Ready(Ok(_)) => {}
                                }
                                if w.is_finished() {
                                    break;
                                }
                                if let Some(frame) = outbound_queue.pop_front() {
                                    let len = frame.len() as u64;
                                    if w.queue_data(crate::bytes::Bytes::from(frame)).is_ok() {
                                        if let Ok(mut guard) = obs.lock() {
                                            guard.observed_wire_bytes_out =
                                                guard.observed_wire_bytes_out.saturating_add(len);
                                        }
                                    }
                                } else if finish_response {
                                    let _ = w.finish();
                                } else {
                                    break;
                                }
                                if step == 31 {
                                    task.waker().wake_by_ref();
                                }
                            }
                        }
                    }

                    if stop.is_stopped() {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }) {
                    Ok(res) => res,
                    Err(err) => Poll::Ready(Err(err)),
                }
            }),
        )
        .await;

        receiver.session_mut().shutdown();
        drop(endpoint);
        let mut snap = self.observation.lock().map(|g| g.clone()).unwrap_or_default();
        snap.active_workers = 0;
        if let Ok(mut guard) = self.observation.lock() {
            guard.active_workers = 0;
        }
        Ok(snap)
    }
}

/// Live WebTransport-over-HTTP/3 client executing real QUIC+TLS+H3 Extended
/// CONNECT handshakes over real UDP sockets.
///
/// **Experimental:** used by no command and not by the runtime. See the [module](crate::atp::adapter::live).
#[cfg(all(feature = "http3", feature = "tls"))]
#[derive(Debug, Default)]
pub struct LiveWebTransportClient {
    ledger: LiveClientLedger,
}

#[cfg(all(feature = "http3", feature = "tls"))]
impl LiveWebTransportClient {
    /// Create a new live WebTransport client.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ledger: LiveClientLedger::default(),
        }
    }

    /// Inspect live session, receipt, and throughput accounting.
    #[must_use]
    pub const fn ledger(&self) -> &LiveClientLedger {
        &self.ledger
    }

    /// Transfer `payload` over a live WebTransport-over-HTTP/3 Extended CONNECT
    /// session (`:protocol = "webtransport"`).
    ///
    /// Cancelling `cx` or dropping the future ends the session, as described at
    /// [`LiveTcpTlsClient::transfer`].
    pub async fn transfer(
        &mut self,
        cx: &Cx,
        server_addr: SocketAddr,
        initial_dcid: ConnectionId,
        config: &LiveWebTransportConfig,
        security: &LiveSessionSecurity,
        payload: &[u8],
    ) -> Result<LiveTransferReceipt, LiveAdapterError> {
        config.budget.admit(payload.len())?;
        let sender = security.build_session(SessionRole::Initiator, &config.budget)?;
        self.ledger.attempted_connections = self.ledger.attempted_connections.saturating_add(1);

        let connected = connect_h3_tunnel(
            cx,
            AdapterType::WebTransport,
            server_addr,
            initial_dcid,
            b"atpwtc01",
            &config.server_name,
            &config.root_ca_pem,
            &config.budget,
            H3PseudoHeaders {
                method: Some("CONNECT".to_string()),
                protocol: Some("webtransport".to_string()),
                scheme: Some("https".to_string()),
                authority: Some(config.authority.clone()),
                path: Some(config.path.clone()),
                ..Default::default()
            },
            vec![
                ("origin".to_string(), config.origin.clone()),
                ("sec-webtransport-http3-draft02".to_string(), "1".to_string()),
            ],
        )
        .await;
        let (tunnel, local_addr, negotiated_alpn) = self.ledger.count_failed(connected)?;

        let capabilities = ObservedProviderCapabilities {
            adapter_type: AdapterType::WebTransport,
            provenance: ExecutionProvenance::LiveProvider,
            availability: RouteAvailability::Available,
            provider_name: "asupersync-h3-webtransport".to_string(),
            local_endpoint: Some(local_addr.to_string()),
            remote_endpoint: Some(server_addr.to_string()),
            negotiated_protocol: Some(format!(
                "h3/webtransport (HTTP {})",
                tunnel.response_head().status
            )),
            negotiated_cipher_suite: Some("TLS13_QUIC_AEAD".to_string()),
            negotiated_alpn: Some(negotiated_alpn),
            peer_cert_sha256: None,
            supports_streams: true,
            supports_datagrams: true,
            observed_max_frame_bytes: Some(config.budget.max_chunk_bytes),
            diagnostics: vec![
                "route=live-webtransport-h3".to_string(),
                format!("stream_id={}", tunnel.stream_id().0),
                format!("origin={}", config.origin),
            ],
        };

        let session = OpenSession::new(&mut self.ledger);
        let receipt = transfer_over(
            cx,
            LiveWire::Tunnel {
                tunnel: Box::new(tunnel),
                inbound: Vec::new(),
                capsules: false,
            },
            capabilities,
            super::webtransport::WebTransportAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
            &config.budget,
            security,
            sender,
            payload,
        )
        .await?;
        session.commit(&receipt);
        Ok(receipt)
    }
}

/// Independent live UDP target peer sitting behind a MASQUE CONNECT-UDP proxy.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
pub struct ControlledMasqueTarget {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    observation: Arc<Mutex<PeerObservationSnapshot>>,
    active_workers: Arc<AtomicU32>,
    join_handle: Option<JoinHandle<()>>,
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
impl ControlledMasqueTarget {
    /// Bind a real loopback UDP target peer executing #100 authenticated ATP
    /// commit verification on packets forwarded through a CONNECT-UDP proxy.
    pub fn start(
        security: LiveSessionSecurity,
        budget: LiveAdapterBudget,
    ) -> Result<Self, LiveAdapterError> {
        budget.validate()?;
        let socket = UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| LiveAdapterError::Io(format!("bind MASQUE target UDP: {e}")))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(25)))
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let observation = Arc::new(Mutex::new(PeerObservationSnapshot {
            negotiated_protocol: Some("udp-target-behind-connect-udp".to_string()),
            active_workers: 1,
            ..PeerObservationSnapshot::default()
        }));
        let active_workers = Arc::new(AtomicU32::new(1));

        let stop_bg = Arc::clone(&stop);
        let obs_bg = Arc::clone(&observation);
        let workers_bg = Arc::clone(&active_workers);
        let join_handle = thread::spawn(move || {
            let Ok(responder) = security.build_session(SessionRole::Responder, &budget) else {
                workers_bg.store(0, Ordering::SeqCst);
                return;
            };
            let mut receiver = ProtectedDualTransportReceiver::new(responder);
            let mut buf = vec![0u8; 65_535];
            let mut chunks_seen = 0u32;

            while !stop_bg.load(Ordering::SeqCst) {
                match socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if let Ok(mut guard) = obs_bg.lock() {
                            guard.observed_wire_bytes_in =
                                guard.observed_wire_bytes_in.saturating_add(n as u64);
                        }
                        let Ok(pkt) = ProtectedWirePacket::from_bytes(&buf[..n]) else {
                            continue;
                        };
                        match pkt.payload_kind {
                            ProtectedPayloadKind::ControlManifest => {
                                if receiver.ingest_control_packet(&pkt).is_ok() {
                                    if let Ok(ack) = receiver.session_mut().seal(
                                        TransportChannel::TcpControl,
                                        ProtectedPayloadKind::ControlCustom,
                                        MANIFEST_ACK_MAGIC,
                                    ) {
                                        let raw = ack.to_bytes();
                                        if let Ok(sent) = socket.send_to(&raw, src) {
                                            if let Ok(mut guard) = obs_bg.lock() {
                                                guard.observed_wire_bytes_out = guard
                                                    .observed_wire_bytes_out
                                                    .saturating_add(sent as u64);
                                            }
                                        }
                                    }
                                }
                            }
                            ProtectedPayloadKind::DataSymbol => {
                                if let Ok(chunk_idx) = receiver.ingest_symbol_packet(&pkt, false) {
                                    chunks_seen = chunks_seen.saturating_add(1);
                                    if let Ok(mut guard) = obs_bg.lock() {
                                        guard.verified_chunks = chunks_seen;
                                    }
                                    let ack_payload = encode_chunk_ack(chunk_idx, 0);
                                    if let Ok(ack) = receiver.session_mut().seal(
                                        TransportChannel::TcpControl,
                                        ProtectedPayloadKind::ControlCustom,
                                        &ack_payload,
                                    ) {
                                        let raw = ack.to_bytes();
                                        if let Ok(sent) = socket.send_to(&raw, src) {
                                            if let Ok(mut guard) = obs_bg.lock() {
                                                guard.observed_wire_bytes_out = guard
                                                    .observed_wire_bytes_out
                                                    .saturating_add(sent as u64);
                                            }
                                        }
                                    }
                                }
                            }
                            ProtectedPayloadKind::ControlComplete
                                if receiver.ingest_control_packet(&pkt).is_ok() =>
                            {
                                if let Ok((receipt, receipt_pkt)) =
                                    receiver.finalize_and_seal_receipt()
                                {
                                    let raw = receipt_pkt.to_bytes();
                                    if let Ok(sent) = socket.send_to(&raw, src) {
                                        if let Ok(mut guard) = obs_bg.lock() {
                                            guard.observed_wire_bytes_out = guard
                                                .observed_wire_bytes_out
                                                .saturating_add(sent as u64);
                                            guard.committed_sha256 = Some(receipt.payload_sha256);
                                            guard.committed_bytes = receipt.verified_bytes;
                                            guard.verified_chunks = receipt.verified_chunks;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
            receiver.session_mut().shutdown();
            workers_bg.store(0, Ordering::SeqCst);
            if let Ok(mut guard) = obs_bg.lock() {
                guard.active_workers = 0;
            }
        });

        Ok(Self {
            local_addr,
            stop,
            observation,
            active_workers,
            join_handle: Some(join_handle),
        })
    }

    /// Listening UDP address of the target peer.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Snapshot of bytes and commit digest observed by the target peer.
    #[must_use]
    pub fn snapshot(&self) -> PeerObservationSnapshot {
        let mut snap = self
            .observation
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        snap.active_workers = self.active_workers.load(Ordering::SeqCst);
        snap
    }

    /// Shut down the target peer cleanly.
    pub fn shutdown(mut self) -> PeerObservationSnapshot {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        self.snapshot()
    }
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
impl Drop for ControlledMasqueTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Configuration for a controlled live HTTP/3 MASQUE CONNECT-UDP proxy.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
#[derive(Clone)]
pub struct ControlledConnectUdpProxyConfig {
    /// PEM-encoded proxy TLS certificate chain.
    pub cert_chain_pem: Vec<u8>,
    /// PEM-encoded proxy TLS private key.
    pub private_key_pem: Vec<u8>,
    /// Required `authorization` header value (e.g. `"Bearer secret-token"`).
    pub required_authorization: Option<String>,
    /// Optional target socket allowlist (if `Some`, any other target gets `403`).
    pub allowed_target: Option<SocketAddr>,
    /// Bounded transfer budget.
    pub budget: LiveAdapterBudget,
    /// Optional fault injection: pause forwarding after `N` client capsules.
    pub pause_after_capsules: Option<u32>,
    /// Optional backpressure release gate.
    pub backpressure_gate: Option<Arc<BackpressureGate>>,
    /// Optional fault injection: drop the proxy tunnel after `N` client capsules.
    pub drop_after_capsules: Option<u32>,
}

/// Client configuration for live MASQUE CONNECT-UDP transfers through a proxy.
#[cfg(all(feature = "http3", feature = "tls"))]
#[derive(Clone)]
pub struct LiveMasqueConnectUdpConfig {
    /// PEM-encoded CA trust anchor verified via WebPKI.
    pub root_ca_pem: Vec<u8>,
    /// Expected proxy TLS SNI hostname (e.g. `"localhost"`).
    pub proxy_server_name: String,
    /// Proxy HTTP/3 `:authority` header (e.g. `"localhost:443"`).
    pub proxy_authority: String,
    /// Optional proxy `authorization` header value.
    pub authorization: Option<String>,
    /// Target UDP address reached through the CONNECT-UDP proxy.
    pub target_addr: SocketAddr,
    /// Bounded memory/queue/timeout budget.
    pub budget: LiveAdapterBudget,
}

/// Controlled live HTTP/3 CONNECT-UDP proxy forwarding RFC 9298 `DATAGRAM`
/// capsules to a real loopback UDP target peer.
#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
pub struct ControlledConnectUdpProxy {
    endpoint: QuicUdpEndpoint,
    local_addr: SocketAddr,
    config: ControlledConnectUdpProxyConfig,
    initial_dcid: ConnectionId,
    server_cid: ConnectionId,
    observation: Arc<Mutex<PeerObservationSnapshot>>,
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
impl ControlledConnectUdpProxy {
    /// Bind a real loopback UDP endpoint for the CONNECT-UDP proxy.
    pub async fn bind(
        cx: &Cx,
        config: ControlledConnectUdpProxyConfig,
    ) -> Result<Self, LiveAdapterError> {
        config.budget.validate()?;
        let endpoint = QuicUdpEndpoint::bind(
            cx,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            h3_default_udp_config(),
        )
        .await
        .map_err(|e| LiveAdapterError::Io(format!("bind CONNECT-UDP proxy: {e}")))?;
        let local_addr = endpoint.local_addr();
        let initial_dcid = ConnectionId::new(b"atpmq001")
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        let server_cid = ConnectionId::new(b"atpmqs01")
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        Ok(Self {
            endpoint,
            local_addr,
            config,
            initial_dcid,
            server_cid,
            observation: Arc::new(Mutex::new(PeerObservationSnapshot::default())),
        })
    }

    /// Bound loopback UDP address of this proxy.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Initial DCID for this controlled single-connection proxy.
    #[must_use]
    pub const fn initial_dcid(&self) -> ConnectionId {
        self.initial_dcid
    }

    /// Serve one CONNECT-UDP session, validating auth, RFC 9298 target URI, and
    /// `capsule-protocol: ?1`, then forwarding RFC 9298 capsules over a real
    /// proxy-owned UDP socket to the requested target peer.
    pub async fn serve_one(
        self,
        cx: &Cx,
        stop: Arc<LiveServerStop>,
    ) -> Result<PeerObservationSnapshot, LiveAdapterError> {
        let certs = parse_cert_chain_pem(&self.config.cert_chain_pem)?;
        let key = parse_private_key_pem(&self.config.private_key_pem)?;
        let server_tls = server_config(certs, key, vec![QUIC_H3_ALPN.to_vec()]).map_err(|e| {
            LiveAdapterError::TlsHandshakeRejected {
                reason: e.to_string(),
            }
        })?;
        let conn_cfg = h3_quic_connection_config();
        let driver =
            QuicHandshakeDriver::server(server_tls, encode_h3_transport_parameters(conn_cfg)?)
                .map_err(|e| LiveAdapterError::TlsHandshakeRejected {
                    reason: e.to_string(),
                })?;

        let accept_fut = NativeQuicUdpConnection::accept(
            cx,
            self.endpoint,
            driver,
            self.initial_dcid,
            self.server_cid,
            conn_cfg,
            QUIC_H3_ALPN,
        );
        let mut server_conn = match crate::time::timeout(
            cx.now(),
            self.config.budget.io_timeout,
            accept_fut,
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return Err(LiveAdapterError::TlsHandshakeRejected {
                    reason: err.to_string(),
                });
            }
            Err(_) => {
                return Err(LiveAdapterError::ConnectionRefused {
                    endpoint: self.local_addr.to_string(),
                    reason: "CONNECT-UDP proxy accept timed out".to_string(),
                });
            }
        };

        let server_id = server_conn.local_connection_id();
        if let Ok(mut guard) = self.observation.lock() {
            guard.negotiated_protocol = Some("h3/connect-udp".to_string());
            guard.negotiated_alpn = Some(
                String::from_utf8_lossy(server_conn.negotiated_alpn()).into_owned(),
            );
            guard.active_workers = 1;
        }

        let mut h3_session = NativeH3Session::server();
        let recv_cap = std::num::NonZeroUsize::new(16_384).ok_or_else(|| {
            LiveAdapterError::Io("invalid H3 streaming receive capacity".to_string())
        })?;
        h3_session
            .enable_streaming_receive(recv_cap)
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;
        h3_session
            .initialize(
                cx,
                server_conn.connection_mut(),
                H3Settings {
                    enable_connect_protocol: Some(true),
                    h3_datagram: Some(true),
                    ..H3Settings::default()
                },
            )
            .map_err(|e| LiveAdapterError::Io(e.to_string()))?;

        let mut endpoint = server_conn
            .into_managed(
                cx,
                ManagedEndpointConfig {
                    is_server: true,
                    max_connections: 1,
                    ..Default::default()
                },
            )
            .map_err(|e| LiveAdapterError::Io(format!("managed CONNECT-UDP proxy: {e:?}")))?;

        let proxy_stop = Arc::new(AtomicBool::new(false));
        let reply_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
        let server_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let mut relay_thread: Option<JoinHandle<()>> = None;
        let mut proxy_udp_send: Option<(UdpSocket, SocketAddr)> = None;

        let mut stream_id_opt = None;
        let mut writer: Option<NativeH3ResponseBodyWriter> = None;
        let mut inbound_buf: Vec<u8> = Vec::new();
        let mut rejected_response = false;
        let mut finish_response = false;
        let mut capsules_forwarded: u32 = 0;
        let mut paused_notified = false;
        let mut dropped_path = false;
        let obs = Arc::clone(&self.observation);
        let cfg = self.config.clone();

        let _ = crate::time::timeout(
            cx.now(),
            cfg.budget.io_timeout.saturating_mul(2),
            endpoint.run_event_loop_with_application(cx, |cx, endpoint, task| {
                stop.register_waker(task.waker());
                if let Ok(mut w) = server_waker.lock() {
                    *w = Some(task.waker().clone());
                }
                if dropped_path {
                    return Poll::Ready(Ok(()));
                }
                match endpoint.with_connection_mut(cx, server_id, |connection| {
                    let paused = !stop.is_stopped()
                        && cfg.pause_after_capsules == Some(capsules_forwarded)
                        && cfg
                            .backpressure_gate
                            .as_ref()
                            .is_some_and(|gate| !gate.is_released());
                    if paused {
                        if let Some(gate) = &cfg.backpressure_gate {
                            gate.register_waker(task.waker());
                            if !paused_notified {
                                paused_notified = true;
                                gate.mark_paused();
                            }
                        }
                        return Poll::Pending;
                    }

                    for step in 0..32 {
                        let event = match h3_session.poll_event(cx, connection, task) {
                            Poll::Pending => break,
                            Poll::Ready(Err(err)) => {
                                return Poll::Ready(Err(ManagedEndpointError::UdpEndpoint(
                                    err.to_string(),
                                )));
                            }
                            Poll::Ready(Ok(ev)) => ev,
                        };
                        match event {
                            NativeH3Event::RequestHeaders { stream_id, head } => {
                                stream_id_opt = Some(stream_id);
                                let is_connect_udp = head.pseudo.method.as_deref()
                                    == Some("CONNECT")
                                    && head.pseudo.protocol.as_deref() == Some("connect-udp");
                                let has_capsule_hdr = head.headers.iter().any(|(k, v)| {
                                    k.eq_ignore_ascii_case("capsule-protocol") && v.trim() == "?1"
                                });
                                let auth_hdr = head
                                    .headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                    .map(|(_, v)| v.as_str());
                                let auth_ok = match &cfg.required_authorization {
                                    Some(expected) => auth_hdr == Some(expected.as_str()),
                                    None => true,
                                };
                                let parsed_target = head
                                    .pseudo
                                    .path
                                    .as_deref()
                                    .and_then(parse_masque_udp_path);
                                let target_ok = match (parsed_target, cfg.allowed_target) {
                                    (Some(target), Some(allowed)) => target == allowed,
                                    (Some(_), None) => true,
                                    (None, _) => false,
                                };

                                let response = if !auth_ok {
                                    rejected_response = true;
                                    H3ResponseHead::new(407, vec![])
                                } else if !is_connect_udp || !has_capsule_hdr || parsed_target.is_none() {
                                    rejected_response = true;
                                    H3ResponseHead::new(400, vec![])
                                } else if !target_ok {
                                    rejected_response = true;
                                    H3ResponseHead::new(403, vec![])
                                } else if let Some(target_addr) = parsed_target {
                                    match UdpSocket::bind("127.0.0.1:0") {
                                        Ok(udp_sock) => {
                                            let _ = udp_sock.set_read_timeout(Some(
                                                Duration::from_millis(20),
                                            ));
                                            if let Ok(recv_sock) = udp_sock.try_clone() {
                                                let rq = Arc::clone(&reply_queue);
                                                let sw = Arc::clone(&server_waker);
                                                let ps = Arc::clone(&proxy_stop);
                                                let obs_r = Arc::clone(&obs);
                                                relay_thread = Some(thread::spawn(move || {
                                                    let mut buf = vec![0u8; 65_535];
                                                    while !ps.load(Ordering::SeqCst) {
                                                        match recv_sock.recv_from(&mut buf) {
                                                            Ok((n, _)) => {
                                                                let capsule =
                                                                    encode_connect_udp_capsule(
                                                                        &buf[..n],
                                                                    );
                                                                if let Ok(mut q) = rq.lock() {
                                                                    q.push_back(capsule);
                                                                }
                                                                if let Ok(mut guard) = obs_r.lock()
                                                                {
                                                                    guard.observed_wire_bytes_out =
                                                                        guard
                                                                            .observed_wire_bytes_out
                                                                            .saturating_add(
                                                                                n as u64,
                                                                            );
                                                                }
                                                                if let Ok(w) = sw.lock() {
                                                                    if let Some(waker) = w.as_ref()
                                                                    {
                                                                        waker.wake_by_ref();
                                                                    }
                                                                }
                                                            }
                                                            Err(err)
                                                                if err.kind()
                                                                    == io::ErrorKind::WouldBlock
                                                                    || err.kind()
                                                                        == io::ErrorKind::TimedOut =>
                                                            {}
                                                            Err(_) => break,
                                                        }
                                                    }
                                                }));
                                            }
                                            proxy_udp_send = Some((udp_sock, target_addr));
                                            H3ResponseHead::new(
                                                200,
                                                vec![(
                                                    "capsule-protocol".to_string(),
                                                    "?1".to_string(),
                                                )],
                                            )
                                        }
                                        Err(_) => {
                                            rejected_response = true;
                                            H3ResponseHead::new(502, vec![])
                                        }
                                    }
                                } else {
                                    rejected_response = true;
                                    H3ResponseHead::new(400, vec![])
                                };
                                let response = match response {
                                    Ok(r) => r,
                                    Err(e) => {
                                        return Poll::Ready(Err(
                                            ManagedEndpointError::UdpEndpoint(e.to_string()),
                                        ));
                                    }
                                };
                                match h3_session.start_response_body_writer(
                                    cx,
                                    connection,
                                    stream_id,
                                    &response,
                                    rejected_response,
                                ) {
                                    Ok(w) => writer = Some(w),
                                    Err(e) => {
                                        return Poll::Ready(Err(
                                            ManagedEndpointError::UdpEndpoint(e.to_string()),
                                        ));
                                    }
                                }
                            }
                            NativeH3Event::Data { bytes, .. } => {
                                if let Ok(mut guard) = obs.lock() {
                                    guard.observed_wire_bytes_in = guard
                                        .observed_wire_bytes_in
                                        .saturating_add(bytes.len() as u64);
                                }
                                inbound_buf.extend_from_slice(&bytes);
                                loop {
                                    match try_pop_connect_udp_capsule(&mut inbound_buf) {
                                        Ok(Some(udp_payload)) => {
                                            capsules_forwarded =
                                                capsules_forwarded.saturating_add(1);
                                            if let Ok(mut guard) = obs.lock() {
                                                guard.verified_chunks = capsules_forwarded;
                                            }
                                            if cfg.drop_after_capsules == Some(capsules_forwarded) {
                                                dropped_path = true;
                                                return Poll::Ready(Ok(()));
                                            }
                                            if let Some((sock, target)) = &proxy_udp_send {
                                                let _ = sock.send_to(&udp_payload, target);
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            return Poll::Ready(Err(
                                                ManagedEndpointError::UdpEndpoint(e.to_string()),
                                            ));
                                        }
                                    }
                                }
                            }
                            NativeH3Event::Finished { .. } => {
                                finish_response = true;
                                if let Ok(mut guard) = obs.lock() {
                                    guard.orderly_end = true;
                                }
                            }
                            NativeH3Event::Settings(_) | NativeH3Event::StreamReset { .. } => {}
                            _ => {}
                        }
                        if step == 31 {
                            task.waker().wake_by_ref();
                        }
                    }

                    if stream_id_opt.is_some() {
                        if let Some(w) = writer.as_mut() {
                            for step in 0..32 {
                                if w.is_finished() {
                                    break;
                                }
                                match w.poll_flush(cx, connection, task) {
                                    Poll::Pending => break,
                                    Poll::Ready(Err(err)) => {
                                        return Poll::Ready(Err(
                                            ManagedEndpointError::UdpEndpoint(err.to_string()),
                                        ));
                                    }
                                    Poll::Ready(Ok(_)) => {}
                                }
                                if w.is_finished() {
                                    break;
                                }
                                let next_reply = reply_queue
                                    .lock()
                                    .ok()
                                    .and_then(|mut q| q.pop_front());
                                if let Some(frame) = next_reply {
                                    let _ = w.queue_data(crate::bytes::Bytes::from(frame));
                                } else if finish_response {
                                    let _ = w.finish();
                                } else {
                                    break;
                                }
                                if step == 31 {
                                    task.waker().wake_by_ref();
                                }
                            }
                        }
                    }

                    if stop.is_stopped() {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }) {
                    Ok(res) => res,
                    Err(err) => Poll::Ready(Err(err)),
                }
            }),
        )
        .await;

        proxy_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = relay_thread.take() {
            let _ = handle.join();
        }
        drop(proxy_udp_send);
        drop(endpoint);
        let mut snap = self.observation.lock().map(|g| g.clone()).unwrap_or_default();
        snap.active_workers = 0;
        if let Ok(mut guard) = self.observation.lock() {
            guard.active_workers = 0;
        }
        Ok(snap)
    }
}

#[cfg(all(feature = "http3", feature = "tls", feature = "test-internals"))]
fn parse_masque_udp_path(path: &str) -> Option<SocketAddr> {
    let rest = path.strip_prefix("/.well-known/masque/udp/")?;
    let trimmed = rest.trim_end_matches('/');
    let mut parts = trimmed.split('/');
    let host = parts.next()?;
    let port_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let ip: std::net::IpAddr = host.parse().ok()?;
    let port: u16 = port_str.parse().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Live MASQUE CONNECT-UDP client executing real RFC 9298 Extended CONNECT +
/// `DATAGRAM` capsules over real HTTP/3 + QUIC to a live proxy and target peer.
///
/// **Experimental:** used by no command and not by the runtime. See the [module](crate::atp::adapter::live).
#[cfg(all(feature = "http3", feature = "tls"))]
#[derive(Debug, Default)]
pub struct LiveMasqueConnectUdpClient {
    ledger: LiveClientLedger,
}

#[cfg(all(feature = "http3", feature = "tls"))]
impl LiveMasqueConnectUdpClient {
    /// Create a new live MASQUE CONNECT-UDP client.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ledger: LiveClientLedger::default(),
        }
    }

    /// Inspect live session, receipt, and throughput accounting.
    #[must_use]
    pub const fn ledger(&self) -> &LiveClientLedger {
        &self.ledger
    }

    /// Transfer `payload` through a live HTTP/3 CONNECT-UDP proxy to
    /// `config.target_addr`, verifying the target peer's authenticated #100
    /// commit receipt end-to-end.
    ///
    /// Cancelling `cx` or dropping the future ends the session, as described at
    /// [`LiveTcpTlsClient::transfer`].
    pub async fn transfer(
        &mut self,
        cx: &Cx,
        proxy_addr: SocketAddr,
        initial_dcid: ConnectionId,
        config: &LiveMasqueConnectUdpConfig,
        security: &LiveSessionSecurity,
        payload: &[u8],
    ) -> Result<LiveTransferReceipt, LiveAdapterError> {
        config.budget.admit(payload.len())?;
        let sender = security.build_session(SessionRole::Initiator, &config.budget)?;
        self.ledger.attempted_connections = self.ledger.attempted_connections.saturating_add(1);

        let mut headers = vec![("capsule-protocol".to_string(), "?1".to_string())];
        if let Some(auth) = &config.authorization {
            headers.push(("authorization".to_string(), auth.clone()));
        }
        let connected = connect_h3_tunnel(
            cx,
            AdapterType::MasqueConnectUdp,
            proxy_addr,
            initial_dcid,
            b"atpmqc01",
            &config.proxy_server_name,
            &config.root_ca_pem,
            &config.budget,
            H3PseudoHeaders {
                method: Some("CONNECT".to_string()),
                protocol: Some("connect-udp".to_string()),
                scheme: Some("https".to_string()),
                authority: Some(config.proxy_authority.clone()),
                path: Some(format!(
                    "/.well-known/masque/udp/{}/{}/",
                    config.target_addr.ip(),
                    config.target_addr.port()
                )),
                ..Default::default()
            },
            headers,
        )
        .await;
        let (tunnel, local_addr, negotiated_alpn) = self.ledger.count_failed(connected)?;

        let capabilities = ObservedProviderCapabilities {
            adapter_type: AdapterType::MasqueConnectUdp,
            provenance: ExecutionProvenance::LiveProvider,
            availability: RouteAvailability::Available,
            provider_name: "asupersync-h3-connect-udp".to_string(),
            local_endpoint: Some(local_addr.to_string()),
            remote_endpoint: Some(proxy_addr.to_string()),
            negotiated_protocol: Some(format!(
                "h3/connect-udp (HTTP {})",
                tunnel.response_head().status
            )),
            negotiated_cipher_suite: Some("TLS13_QUIC_AEAD".to_string()),
            negotiated_alpn: Some(negotiated_alpn),
            peer_cert_sha256: None,
            supports_streams: true,
            supports_datagrams: true,
            observed_max_frame_bytes: Some(config.budget.max_chunk_bytes),
            diagnostics: vec![
                "route=live-masque-connect-udp".to_string(),
                format!("proxy={proxy_addr}"),
                format!("target={}", config.target_addr),
                format!("stream_id={}", tunnel.stream_id().0),
            ],
        };

        let session = OpenSession::new(&mut self.ledger);
        let receipt = transfer_over(
            cx,
            LiveWire::Tunnel {
                tunnel: Box::new(tunnel),
                inbound: Vec::new(),
                capsules: true,
            },
            capabilities,
            super::masque::MasqueAdapter::MODEL_ESTIMATED_OVERHEAD_RATIO,
            &config.budget,
            security,
            sender,
            payload,
        )
        .await?;
        session.commit(&receipt);
        Ok(receipt)
    }
}

impl From<TransportCryptoError> for LiveAdapterError {
    fn from(value: TransportCryptoError) -> Self {
        Self::CryptoError(value.to_string())
    }
}
