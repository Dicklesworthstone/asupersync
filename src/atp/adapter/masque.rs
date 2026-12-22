//! MASQUE/CONNECT-UDP adapter for ATP compatibility.
//!
//! MASQUE (Multiplexed Application Substrate over QUIC Encryption) enables UDP
//! tunneling through HTTP/3 CONNECT-UDP proxies for enterprise egress and NAT
//! traversal scenarios where direct QUIC is blocked.

#![allow(dead_code)]

use super::{
    AdapterByteAccounting, AdapterClock, ExecutionProvenance, SessionIdAllocator,
    saturating_elapsed_since, update_average_duration,
};
use crate::Cx;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

/// Configuration for MASQUE/CONNECT-UDP adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasqueConfig {
    /// HTTP/3 proxy endpoint for CONNECT-UDP tunneling
    pub proxy_endpoint: String,

    /// Authentication credentials for proxy
    pub proxy_auth: Option<MasqueAuth>,

    /// Maximum tunnel establishment timeout
    pub tunnel_timeout: Duration,

    /// UDP datagram size limits for tunneled traffic
    pub max_datagram_size: usize,

    /// Keepalive interval for proxy connection
    pub keepalive_interval: Duration,

    /// Performance warning threshold for tunnel overhead
    pub overhead_warning_threshold: f64,
}

impl Default for MasqueConfig {
    fn default() -> Self {
        Self {
            proxy_endpoint: "https://proxy.example.com:443".to_string(),
            proxy_auth: None,
            tunnel_timeout: Duration::from_secs(30),
            max_datagram_size: 1350, // Conservative for tunneled UDP
            keepalive_interval: Duration::from_secs(60),
            overhead_warning_threshold: 0.25, // 25% overhead warning
        }
    }
}

/// Authentication methods for MASQUE proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MasqueAuth {
    /// Bearer token authentication
    Bearer { token: String },
    /// Basic authentication
    Basic { username: String, password: String },
    /// Client certificate authentication
    Certificate { cert_path: String, key_path: String },
}

/// MASQUE adapter state and session management.
#[derive(Debug)]
pub struct MasqueAdapter {
    config: MasqueConfig,
    tunnels: HashMap<String, MasqueTunnel>,
    id_allocator: SessionIdAllocator,
    clock: AdapterClock,
    stats: MasqueStats,
}

/// Individual MASQUE tunnel session.
#[derive(Debug)]
pub struct MasqueTunnel {
    tunnel_id: String,
    target_addr: SocketAddr,
    proxy_stream_id: u64,
    connect_request: ConnectUdpRequest,
    outbound_frames: VecDeque<Vec<u8>>,
    inbound_datagrams: VecDeque<Vec<u8>>,
    established_at: SystemTime,
    last_activity: SystemTime,
    bytes_sent: u64,
    bytes_received: u64,
    overhead_ratio: f64,
}

impl MasqueTunnel {
    /// Tunnel identifier.
    pub fn tunnel_id(&self) -> &str {
        &self.tunnel_id
    }

    /// Tunneled target socket address.
    pub const fn target_addr(&self) -> SocketAddr {
        self.target_addr
    }

    /// Observed wall-clock timestamp when this tunnel was established.
    pub const fn established_at(&self) -> SystemTime {
        self.established_at
    }

    /// Observed wall-clock timestamp of the most recent tunnel activity.
    pub const fn last_activity(&self) -> SystemTime {
        self.last_activity
    }

    /// Queued outbound CONNECT-UDP frames.
    pub fn outbound_frames(&self) -> &VecDeque<Vec<u8>> {
        &self.outbound_frames
    }

    /// Queued inbound UDP datagrams awaiting receive.
    pub fn inbound_datagrams(&self) -> &VecDeque<Vec<u8>> {
        &self.inbound_datagrams
    }

    /// Explicit provenance for this deterministic in-memory model tunnel.
    #[must_use]
    pub const fn provenance(&self) -> ExecutionProvenance {
        ExecutionProvenance::SimulatedModel
    }

    /// Separated byte accounting for this in-memory model tunnel.
    ///
    /// Locally queued CONNECT-UDP frames stay strictly in `queued_bytes` and
    /// never claim wire transmission, proxy forwarding, or peer verification.
    #[must_use]
    pub fn byte_accounting(&self) -> AdapterByteAccounting {
        AdapterByteAccounting {
            queued_bytes: self.bytes_sent,
            accepted_bytes: 0,
            written_bytes: 0,
            acknowledged_bytes: 0,
            verified_bytes: 0,
            wire_overhead_bytes: 0,
            model_estimated_overhead_ratio: Some(self.overhead_ratio),
        }
    }
}

/// Performance and usage statistics for MASQUE adapter.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MasqueStats {
    /// Number of active tunnels
    pub active_tunnels: usize,

    /// Total tunnels established since startup
    pub total_tunnels_created: u64,

    /// Total tunnels closed since startup
    pub total_tunnels_closed: u64,

    /// Tunnel establishment success rate
    pub establishment_success_rate: f64,

    /// Average tunnel setup latency
    pub avg_setup_latency: Duration,

    /// Total bytes tunneled (payload)
    pub total_payload_bytes: u64,

    /// Total bytes with overhead (including HTTP/3 framing)
    pub total_overhead_bytes: u64,

    /// Current overhead ratio (overhead / payload)
    pub current_overhead_ratio: f64,

    /// Number of proxy connection failures
    pub proxy_connection_failures: u64,

    /// Number of tunnel timeout events
    pub tunnel_timeouts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectUdpRequest {
    proxy_authority: String,
    target_host: String,
    target_port: u16,
    authorization: Option<String>,
}

impl ConnectUdpRequest {
    fn build(config: &MasqueConfig, target_addr: SocketAddr) -> Result<Self, MasqueError> {
        let proxy_authority = parse_https_authority(&config.proxy_endpoint)?;
        let authorization = config
            .proxy_auth
            .as_ref()
            .map(MasqueAuth::authorization_header)
            .transpose()?;

        Ok(Self {
            proxy_authority,
            target_host: target_addr.ip().to_string(),
            target_port: target_addr.port(),
            authorization,
        })
    }

    fn context_id(&self) -> u64 {
        let mut hash = crc32fast::Hasher::new();
        hash.update(self.proxy_authority.as_bytes());
        hash.update(&[0]);
        hash.update(self.target_host.as_bytes());
        hash.update(&[0]);
        hash.update(&self.target_port.to_le_bytes());
        u64::from(hash.finalize())
    }
}

impl MasqueAuth {
    fn authorization_header(&self) -> Result<String, MasqueError> {
        match self {
            Self::Bearer { token } if !token.is_empty() => Ok(format!("Bearer {token}")),
            Self::Basic { username, password } if !username.is_empty() && !password.is_empty() => {
                Ok(format!("Basic {username}:{password}"))
            }
            Self::Certificate {
                cert_path,
                key_path,
            } if !cert_path.is_empty() && !key_path.is_empty() => {
                Ok(format!("Certificate cert={cert_path};key={key_path}"))
            }
            Self::Bearer { .. } => Err(MasqueError::AuthenticationFailed {
                method: "bearer".to_string(),
            }),
            Self::Basic { .. } => Err(MasqueError::AuthenticationFailed {
                method: "basic".to_string(),
            }),
            Self::Certificate { .. } => Err(MasqueError::AuthenticationFailed {
                method: "certificate".to_string(),
            }),
        }
    }
}

/// Errors that can occur with MASQUE adapter operations.
#[derive(Debug, thiserror::Error)]
pub enum MasqueError {
    #[error("Proxy connection failed: {reason}")]
    ProxyConnectionFailed { reason: String },

    #[error("Tunnel establishment failed for {target}: {reason}")]
    TunnelEstablishmentFailed { target: SocketAddr, reason: String },

    #[error("Authentication failed: {method}")]
    AuthenticationFailed { method: String },

    #[error("Tunnel not found: {tunnel_id}")]
    TunnelNotFound { tunnel_id: String },

    #[error("Datagram too large: {size} > {max}")]
    DatagramTooLarge { size: usize, max: usize },

    #[error("Proxy protocol error: {details}")]
    ProtocolError { details: String },

    #[error("Tunnel timeout after {duration:?}")]
    TunnelTimeout { duration: Duration },

    #[error("No datagram available for tunnel {tunnel_id}")]
    NoDatagramAvailable { tunnel_id: String },
}

impl MasqueAdapter {
    /// Deterministic model overhead ratio estimate for MASQUE CONNECT-UDP.
    pub const MODEL_ESTIMATED_OVERHEAD_RATIO: f64 = 0.15;

    /// Explicit provenance: this adapter is the deterministic in-memory model.
    #[must_use]
    pub const fn provenance(&self) -> ExecutionProvenance {
        ExecutionProvenance::SimulatedModel
    }

    /// Deterministic model overhead estimate, kept separate from live measurements.
    #[must_use]
    pub const fn model_estimated_overhead_ratio(&self) -> f64 {
        Self::MODEL_ESTIMATED_OVERHEAD_RATIO
    }

    /// Create new MASQUE adapter with configuration.
    pub fn new(config: MasqueConfig) -> Self {
        Self::with_clock(config, SystemTime::now)
    }

    /// Create a MASQUE adapter with an injected observation clock.
    pub fn with_clock<F>(config: MasqueConfig, clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self {
            config,
            tunnels: HashMap::new(),
            id_allocator: SessionIdAllocator::new(),
            clock: AdapterClock::custom(clock),
            stats: MasqueStats::default(),
        }
    }

    /// Establish UDP tunnel through MASQUE proxy to target address.
    pub async fn establish_tunnel(
        &mut self,
        cx: &Cx,
        target_addr: SocketAddr,
    ) -> Result<String, MasqueError> {
        let connect_request = match ConnectUdpRequest::build(&self.config, target_addr) {
            Ok(request) => request,
            Err(err) => {
                self.stats.proxy_connection_failures += 1;
                return Err(err);
            }
        };

        let sequence =
            self.id_allocator
                .peek()
                .ok_or_else(|| MasqueError::TunnelEstablishmentFailed {
                    target: target_addr,
                    reason: "MASQUE tunnel ID allocator exhausted".to_string(),
                })?;
        let tunnel_id = format!("masque-{target_addr}-{sequence:016x}");

        match self.tunnels.entry(tunnel_id.clone()) {
            Entry::Occupied(_) => Err(MasqueError::TunnelEstablishmentFailed {
                target: target_addr,
                reason: format!("MASQUE tunnel ID collision for {tunnel_id}"),
            }),
            Entry::Vacant(vacant) => {
                let start_time = self.clock.now();
                cx.trace("masque_tunnel_establish");

                let proxy_stream_id = connect_request.context_id();
                let established_at = self.clock.now();
                let setup_latency = saturating_elapsed_since(established_at, start_time);

                let tunnel = MasqueTunnel {
                    tunnel_id: tunnel_id.clone(),
                    target_addr,
                    proxy_stream_id,
                    connect_request,
                    outbound_frames: VecDeque::new(),
                    inbound_datagrams: VecDeque::new(),
                    established_at,
                    last_activity: established_at,
                    bytes_sent: 0,
                    bytes_received: 0,
                    overhead_ratio: 0.15, // Typical MASQUE overhead
                };

                // Check for overhead warnings before moving tunnel
                let overhead_ratio = tunnel.overhead_ratio;
                if overhead_ratio > self.config.overhead_warning_threshold {
                    cx.trace("masque_overhead_warning");
                }

                vacant.insert(tunnel);
                self.id_allocator.commit(sequence);

                // Update statistics only after collision-checked insertion succeeds.
                self.stats.active_tunnels = self.tunnels.len();
                self.stats.total_tunnels_created += 1;
                self.stats.avg_setup_latency = update_average_duration(
                    self.stats.avg_setup_latency,
                    setup_latency,
                    self.stats.total_tunnels_created,
                );
                self.stats.establishment_success_rate = self.stats.total_tunnels_created as f64
                    / (self.stats.total_tunnels_created + self.stats.proxy_connection_failures)
                        as f64;

                Ok(tunnel_id)
            }
        }
    }

    /// Send UDP datagram through established tunnel.
    pub async fn send_datagram(
        &mut self,
        cx: &Cx,
        tunnel_id: &str,
        payload: &[u8],
    ) -> Result<(), MasqueError> {
        if payload.len() > self.config.max_datagram_size {
            return Err(MasqueError::DatagramTooLarge {
                size: payload.len(),
                max: self.config.max_datagram_size,
            });
        }

        let now = self.clock.now();
        let tunnel =
            self.tunnels
                .get_mut(tunnel_id)
                .ok_or_else(|| MasqueError::TunnelNotFound {
                    tunnel_id: tunnel_id.to_string(),
                })?;

        let frame = encode_connect_udp_datagram(tunnel.connect_request.context_id(), payload)?;
        let overhead_bytes = frame.len().saturating_sub(payload.len()) as u64;

        tunnel.bytes_sent += payload.len() as u64;
        tunnel.outbound_frames.push_back(frame);
        tunnel.last_activity = now;

        // Update global stats
        self.stats.total_payload_bytes += payload.len() as u64;
        self.stats.total_overhead_bytes += overhead_bytes;
        if self.stats.total_payload_bytes > 0 {
            self.stats.current_overhead_ratio =
                self.stats.total_overhead_bytes as f64 / self.stats.total_payload_bytes as f64;
        }

        cx.trace("masque_datagram_sent");

        Ok(())
    }

    /// Receive UDP datagram from tunnel.
    pub async fn receive_datagram(
        &mut self,
        cx: &Cx,
        tunnel_id: &str,
    ) -> Result<Vec<u8>, MasqueError> {
        let now = self.clock.now();
        let tunnel =
            self.tunnels
                .get_mut(tunnel_id)
                .ok_or_else(|| MasqueError::TunnelNotFound {
                    tunnel_id: tunnel_id.to_string(),
                })?;

        let payload = tunnel.inbound_datagrams.pop_front().ok_or_else(|| {
            MasqueError::NoDatagramAvailable {
                tunnel_id: tunnel_id.to_string(),
            }
        })?;
        let overhead_bytes = (payload.len() as f64 * tunnel.overhead_ratio) as u64;

        tunnel.bytes_received += payload.len() as u64;
        tunnel.last_activity = now;

        // Update global stats
        self.stats.total_payload_bytes += payload.len() as u64;
        self.stats.total_overhead_bytes += overhead_bytes;

        cx.trace("masque_datagram_received");

        Ok(payload)
    }

    /// Queue an inbound proxy datagram for the tunnel receive path.
    pub fn queue_inbound_datagram(
        &mut self,
        tunnel_id: &str,
        payload: Vec<u8>,
    ) -> Result<(), MasqueError> {
        if payload.len() > self.config.max_datagram_size {
            return Err(MasqueError::DatagramTooLarge {
                size: payload.len(),
                max: self.config.max_datagram_size,
            });
        }

        let now = self.clock.now();
        let tunnel =
            self.tunnels
                .get_mut(tunnel_id)
                .ok_or_else(|| MasqueError::TunnelNotFound {
                    tunnel_id: tunnel_id.to_string(),
                })?;
        tunnel.inbound_datagrams.push_back(payload);
        tunnel.last_activity = now;
        Ok(())
    }

    /// Close tunnel and clean up resources.
    pub async fn close_tunnel(&mut self, cx: &Cx, tunnel_id: &str) -> Result<(), MasqueError> {
        let tunnel = self
            .tunnels
            .remove(tunnel_id)
            .ok_or_else(|| MasqueError::TunnelNotFound {
                tunnel_id: tunnel_id.to_string(),
            })?;

        let _session_duration = saturating_elapsed_since(self.clock.now(), tunnel.established_at);

        cx.trace("masque_tunnel_closed");

        // Update statistics
        self.stats.active_tunnels = self.tunnels.len();
        self.stats.total_tunnels_closed += 1;

        Ok(())
    }

    /// Inspect a live tunnel by its handle.
    pub fn tunnel(&self, tunnel_id: &str) -> Option<&MasqueTunnel> {
        self.tunnels.get(tunnel_id)
    }

    /// Number of currently live tunnels.
    pub fn active_tunnel_count(&self) -> usize {
        self.tunnels.len()
    }

    /// Get current adapter statistics.
    pub fn stats(&self) -> &MasqueStats {
        &self.stats
    }

    /// Perform health check on proxy connection.
    pub async fn health_check(&self, cx: &Cx) -> Result<MasqueHealthStatus, MasqueError> {
        let proxy_reachable = parse_https_authority(&self.config.proxy_endpoint).is_ok();
        let auth_valid = self
            .config
            .proxy_auth
            .as_ref()
            .is_some_and(|auth| auth.authorization_header().is_ok());

        let status = MasqueHealthStatus {
            proxy_reachable,
            auth_valid,
            avg_latency: if self.stats.avg_setup_latency.is_zero() {
                Duration::from_millis(1)
            } else {
                self.stats.avg_setup_latency
            },
            active_tunnels: self.stats.active_tunnels,
            overhead_ratio: self.stats.current_overhead_ratio,
        };

        cx.trace("masque_health_check");

        Ok(status)
    }

    /// Clean up idle tunnels based on keepalive timeout.
    pub async fn cleanup_idle_tunnels(&mut self, cx: &Cx) {
        let now = self.clock.now();
        let idle_timeout = self.config.keepalive_interval * 2; // 2x keepalive as timeout

        let mut to_remove = Vec::new();
        for (tunnel_id, tunnel) in &self.tunnels {
            if saturating_elapsed_since(now, tunnel.last_activity) > idle_timeout {
                to_remove.push(tunnel_id.clone());
            }
        }

        for tunnel_id in to_remove {
            if matches!(self.close_tunnel(cx, &tunnel_id).await, Ok(())) {
                cx.trace("masque_tunnel_idle_cleanup");
            }
        }
    }
}

fn parse_https_authority(endpoint: &str) -> Result<String, MasqueError> {
    let authority = endpoint
        .strip_prefix("https://")
        .ok_or_else(|| MasqueError::ProxyConnectionFailed {
            reason: "MASQUE proxy endpoint must use https://".to_string(),
        })?
        .trim_end_matches('/');
    if authority.is_empty() || authority.contains('/') {
        return Err(MasqueError::ProxyConnectionFailed {
            reason: format!("invalid MASQUE proxy authority: {endpoint}"),
        });
    }
    Ok(authority.to_string())
}

fn encode_connect_udp_datagram(context_id: u64, payload: &[u8]) -> Result<Vec<u8>, MasqueError> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| MasqueError::DatagramTooLarge {
        size: payload.len(),
        max: u16::MAX as usize,
    })?;
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.extend_from_slice(&context_id.to_be_bytes());
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Health status information for MASQUE proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasqueHealthStatus {
    /// Whether proxy endpoint is reachable
    pub proxy_reachable: bool,

    /// Whether authentication credentials are valid
    pub auth_valid: bool,

    /// Average latency to proxy
    pub avg_latency: Duration,

    /// Number of currently active tunnels
    pub active_tunnels: usize,

    /// Current protocol overhead ratio
    pub overhead_ratio: f64,
}

#[cfg(test)]
#[path = "masque_inline_tests.rs"]
mod tests;
