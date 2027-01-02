//! Authenticated single-connection native QUIC over a real UDP endpoint.
//!
//! This module owns the production composition seam between the wire-driven
//! rustls handshake, handshake-derived 1-RTT packet protection, the real UDP
//! endpoint, and the application-facing [`QuicConnection`]. It deliberately
//! remains caller-driven: no executor, background task, or ambient listener is
//! created.
//!
//! # Caller-driven waits (GH#67)
//!
//! [`NativeQuicUdpConnection::drive_io_once`] bounds its receive wait with
//! [`timeout`] over [`QuicUdpEndpoint::receive_batch`]. Under the documented
//! composition — a plain executor such as `futures_lite::block_on` plus an
//! explicit [`Cx`] that carries no runtime drivers — both halves of that wait
//! park the calling thread: the timeout's `Sleep` registers with the
//! process-global fallback timer, and the socket's readiness interest
//! registers with the process-global fallback I/O driver owned by `net::udp`,
//! whose pump thread wakes the waiter when a datagram arrives. A quiet
//! connection therefore costs ~0 CPU between wakeups instead of re-polling in
//! a hot loop until the timeout fires. Under a runtime whose `Cx` carries I/O
//! and timer drivers, the same wait uses those drivers instead.
//!
//! # Connecting to standard servers
//!
//! RFC 9000 section 7.3 makes the transport parameter
//! `initial_source_connection_id` (`0x0f`) mandatory: it repeats the Source
//! Connection ID of the client's first packet, and a standard server closes
//! the handshake without it. Create the driver with
//! [`QuicHandshakeDriver::client_for_connection_id`] and the same `local_cid`
//! that [`NativeQuicUdpConnection::connect`] gets. `examples/http3_get.rs` is
//! a complete HTTP/3 client.
//!
//! [`QuicHandshakeDriver::client`] sends the parameters as they are. Servers
//! of this crate accept a client without `0x0f`.

use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::bytes::{Bytes, BytesMut};
use crate::cx::Cx;
use crate::net::atp::protocol::quic_frames::QuicFrame;
use crate::net::atp::protocol::varint::VarInt;
use crate::net::atp::quic::{AtpPacketProtection, AtpPacketProtectionConfig};
use crate::net::quic_core::{ConnectionId, ProtectedHeaderPrefix, TransportParameters};
use crate::net::quic_native::PacketProtectionSpace;
use crate::time::timeout;
use crate::tracing_compat::{debug, warn};

use super::connection::{
    NativeQuicConnectionConfig, NativeQuicConnectionError, STATELESS_RESET_TOKEN_LEN,
};
use super::connection_manager::{
    ConnectionRouterError, PROTECTED_1RTT_MAX_PACKET_BYTES, RoutedOutgoingPacket,
    assemble_protected_1rtt_packet_inner, generate_congestion_admitted_1rtt_frames,
    is_ack_eliciting, protected_1rtt_packet_len, unprotect_1rtt_packet_with_connection,
};
use super::endpoint::{
    OutgoingPacket, QuicUdpEndpoint, QuicUdpEndpointConfig, QuicUdpEndpointError, ReceivedPacket,
};
use super::endpoint_api::QuicConnection;
use super::handshake_driver::{
    INITIAL_SOURCE_CID_MISMATCH_CODE, PROTOCOL_VIOLATION, QuicHandshakeDriver,
    TRANSPORT_PARAMETER_ERROR, connection_refused_initial, drive_client_handshake,
    server_handshake_over_udp_with_early_data,
};
use super::managed_endpoint::{
    ManagedEndpointConfig, ManagedEndpointError, ManagedQuicEndpoint, send_error_blames_destination,
};
use super::streams::{StreamRole, StreamWindows};
use super::transport::{PacketNumberSpace, QuicConnectionState};

const RECEIVE_BATCH_SIZE: usize = 32;
const MAX_PACKETS_PER_FLUSH: usize = 64;
pub(crate) const FINAL_HANDSHAKE_FLIGHT_RESEND_INTERVAL: Duration = Duration::from_millis(750);

/// Progress made by one bounded live-UDP drive operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NativeQuicUdpIoProgress {
    /// Early 1-RTT packets retained during server handshake completion and
    /// replayed into the authenticated application-data path.
    pub early_packets_replayed: usize,
    /// Authenticated 1-RTT packets delivered to the connection state machine.
    pub packets_received: usize,
    /// Protected 1-RTT packets sent after receive processing.
    pub packets_sent: usize,
    /// Packets ignored before application delivery.
    pub packets_dropped: usize,
    /// Retained final handshake flights retransmitted after stale long-header traffic.
    pub handshake_flights_retransmitted: usize,
    /// Whether the bounded receive window elapsed without a UDP batch.
    pub receive_timed_out: bool,
}

/// Errors from the authenticated single-connection UDP owner.
#[derive(Debug)]
pub enum NativeQuicUdpConnectionError {
    /// The explicit capability context was cancelled.
    Cancelled,
    /// The real TLS/QUIC handshake failed.
    Handshake(super::tls::QuicTlsError),
    /// The native connection state machine rejected an operation.
    Transport(NativeQuicConnectionError),
    /// The real UDP endpoint failed.
    Endpoint(QuicUdpEndpointError),
    /// The completed handshake did not install all required state.
    HandshakeIncomplete(&'static str),
    /// TLS selected a protocol other than the required application protocol.
    AlpnMismatch {
        /// Required ALPN.
        expected: Vec<u8>,
        /// Negotiated ALPN, or `None` when the peer selected none.
        negotiated: Option<Vec<u8>>,
    },
    /// TLS-authenticated QUIC transport parameters were missing or invalid.
    TransportParameters(String),
    /// The packet-protection or packet-assembly boundary failed.
    Packet(String),
    /// A UDP batch reported partial failure.
    BatchSend(String),
}

impl fmt::Display for NativeQuicUdpConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "native QUIC UDP operation cancelled"),
            Self::Handshake(error) => write!(f, "native QUIC handshake failed: {error}"),
            Self::Transport(error) => write!(f, "native QUIC transport failed: {error}"),
            Self::Endpoint(error) => write!(f, "native QUIC UDP endpoint failed: {error}"),
            Self::HandshakeIncomplete(reason) => {
                write!(f, "native QUIC handshake handoff incomplete: {reason}")
            }
            Self::AlpnMismatch {
                expected,
                negotiated,
            } => write!(
                f,
                "native QUIC ALPN mismatch: expected {:?}, negotiated {:?}",
                String::from_utf8_lossy(expected),
                negotiated.as_deref().map(String::from_utf8_lossy)
            ),
            Self::TransportParameters(reason) => {
                write!(f, "native QUIC transport parameters invalid: {reason}")
            }
            Self::Packet(reason) => write!(f, "native QUIC packet failed: {reason}"),
            Self::BatchSend(reason) => write!(f, "native QUIC UDP batch failed: {reason}"),
        }
    }
}

impl std::error::Error for NativeQuicUdpConnectionError {}

impl From<NativeQuicConnectionError> for NativeQuicUdpConnectionError {
    fn from(value: NativeQuicConnectionError) -> Self {
        match value {
            NativeQuicConnectionError::Cancelled => Self::Cancelled,
            other => Self::Transport(other),
        }
    }
}

impl From<QuicUdpEndpointError> for NativeQuicUdpConnectionError {
    fn from(value: QuicUdpEndpointError) -> Self {
        match value {
            QuicUdpEndpointError::Cancelled => Self::Cancelled,
            other => Self::Endpoint(other),
        }
    }
}

impl From<ConnectionRouterError> for NativeQuicUdpConnectionError {
    fn from(value: ConnectionRouterError) -> Self {
        match value {
            ConnectionRouterError::Cancelled => Self::Cancelled,
            other => Self::Packet(other.to_string()),
        }
    }
}

/// One authenticated native QUIC connection bound to its real UDP socket.
///
/// The handle is intentionally not split: application stream state, packet
/// protection, connection IDs, timers, and UDP ownership cannot outlive or
/// silently detach from one another. Callers queue/read streams through
/// [`Self::connection_mut`], then call [`Self::flush`] and
/// [`Self::drive_io_once`] from their structured-concurrency scope.
/// [`Self::into_managed`] transfers this complete owner into a managed endpoint
/// without repeating the handshake or detaching its packet protection.
pub struct NativeQuicUdpConnection {
    connection: QuicConnection,
    endpoint: QuicUdpEndpoint,
    protection: AtpPacketProtection,
    local_cid: ConnectionId,
    peer_cid: ConnectionId,
    // The peer's address in the handshake. `connection` tracks later ones.
    peer_addr: SocketAddr,
    negotiated_alpn: Vec<u8>,
    final_handshake_flight: Vec<OutgoingPacket>,
    early_one_rtt_packets: Vec<ReceivedPacket>,
    last_final_flight_retransmit: Option<Instant>,
    clock_origin: Instant,
    last_activity: Instant,
    // RFC 9000 section 10.1: only the first ack-eliciting send after
    // authenticated input may restart the negotiated idle timeout.
    sent_since_receive: bool,
    // Already protected/accounted packets remain owned across a dropped flush.
    pending_outgoing: Vec<RoutedOutgoingPacket>,
    local_close: Option<LocalClosePacket>,
    // `Some` once `refuse_foreign_initials` opted in: when the last refusal left.
    foreign_initial_refusal: Option<Option<Instant>>,
}

/// At most one CONNECTION_REFUSED answer per interval, whatever the sources.
const FOREIGN_INITIAL_REFUSAL_INTERVAL: Duration = Duration::from_millis(100);

/// One encrypted close is retained through send failure and reused verbatim
/// for bounded responses. Reusing ciphertext does not reuse an AEAD nonce for
/// a new encryption operation.
struct LocalClosePacket {
    packet: OutgoingPacket,
    pending: bool,
    last_sent: Option<Instant>,
}

/// Crate-private ownership transfer after the managed endpoint's preflight.
///
/// Keep the complete application handle and its original recovery clock. These
/// parts are moved, never reconstructed from handshake flags or cloned keys.
/// The retained packet vectors keep their existing order and timestamps.
pub(crate) struct NativeQuicUdpHandoffParts {
    pub(crate) connection: QuicConnection,
    pub(crate) endpoint: QuicUdpEndpoint,
    pub(crate) protection: AtpPacketProtection,
    pub(crate) local_cid: ConnectionId,
    pub(crate) peer_cid: ConnectionId,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) negotiated_alpn: Vec<u8>,
    pub(crate) final_handshake_flight: Vec<OutgoingPacket>,
    pub(crate) early_one_rtt_packets: Vec<ReceivedPacket>,
    pub(crate) last_final_flight_retransmit: Option<Instant>,
    pub(crate) clock_origin: Instant,
    pub(crate) last_activity: Instant,
    pub(crate) sent_since_receive: bool,
    pub(crate) pending_outgoing: Vec<RoutedOutgoingPacket>,
}

/// TLS-derived application ownership independent of the socket that drove it.
/// Only the completed-driver validator below creates these parts; managed
/// admission keeps its original UDP endpoint throughout the handshake.
pub(crate) struct AuthenticatedQuicParts {
    pub(crate) connection: QuicConnection,
    pub(crate) protection: AtpPacketProtection,
    pub(crate) peer_cid: ConnectionId,
    pub(crate) negotiated_alpn: Vec<u8>,
    pub(crate) final_handshake_flight: Vec<OutgoingPacket>,
}

/// A refused managed handoff, retaining the original authenticated UDP owner.
///
/// No connection, socket, queued stream data, packet-protection state, or
/// retained handshake/early packets are discarded by a preflight refusal.
/// Recover the owner with [`Self::into_connection`] to continue driving it or
/// retry the handoff with a suitable context and configuration.
#[derive(Debug)]
pub struct ManagedQuicHandoffError {
    error: ManagedEndpointError,
    connection: Box<NativeQuicUdpConnection>,
}

impl ManagedQuicHandoffError {
    pub(crate) fn new(error: ManagedEndpointError, connection: NativeQuicUdpConnection) -> Self {
        Self {
            error,
            connection: Box::new(connection),
        }
    }

    /// The typed reason the managed endpoint refused the handoff.
    #[must_use]
    pub fn error(&self) -> &ManagedEndpointError {
        &self.error
    }

    /// Inspect the original owner without consuming the refusal.
    #[must_use]
    pub fn connection(&self) -> &NativeQuicUdpConnection {
        &self.connection
    }

    /// Recover the original authenticated UDP owner.
    #[must_use]
    pub fn into_connection(self) -> NativeQuicUdpConnection {
        *self.connection
    }

    /// Recover both the refusal reason and the original owner.
    #[must_use]
    pub fn into_parts(self) -> (ManagedEndpointError, NativeQuicUdpConnection) {
        (self.error, *self.connection)
    }
}

impl fmt::Display for ManagedQuicHandoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "native QUIC managed handoff refused: {}", self.error)
    }
}

impl std::error::Error for ManagedQuicHandoffError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl fmt::Debug for NativeQuicUdpConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeQuicUdpConnection")
            .field("role", &self.connection.role())
            .field("local_addr", &self.endpoint.local_addr())
            .field("peer_addr", &self.peer_addr)
            .field("local_cid", &self.local_cid)
            .field("peer_cid", &self.peer_cid)
            .field(
                "negotiated_alpn",
                &String::from_utf8_lossy(&self.negotiated_alpn),
            )
            .finish_non_exhaustive()
    }
}

impl NativeQuicUdpConnection {
    /// Transfer this authenticated connection and its socket to a managed driver.
    ///
    /// The handoff preserves the whole application handle, verified TLS state,
    /// packet-protection provider, negotiated transport parameters and ALPN,
    /// distinct local/peer connection IDs, original recovery clock, retained
    /// final handshake flight, negotiated idle activity, and early application
    /// packets in their order.
    /// It performs no network I/O and starts no background task. Drive the
    /// returned endpoint from the caller's structured-concurrency scope.
    ///
    /// The supplied configuration controls managed scheduling and lifecycle.
    /// Its UDP and connection templates do not reconfigure the already bound
    /// socket or replace the authenticated connection's negotiated state.
    ///
    /// # Errors
    ///
    /// Returns the original owner with a typed reason when managed preflight
    /// refuses the context, configuration, role, clock, or connection state.
    pub fn into_managed(
        self,
        cx: &Cx,
        config: ManagedEndpointConfig,
    ) -> Result<ManagedQuicEndpoint, ManagedQuicHandoffError> {
        ManagedQuicEndpoint::from_authenticated_connection(cx, self, config)
    }

    /// The exact configuration retained by the already bound UDP endpoint.
    pub(crate) fn udp_config(&self) -> &QuicUdpEndpointConfig {
        self.endpoint.config()
    }

    pub(crate) fn into_managed_parts(self) -> NativeQuicUdpHandoffParts {
        // Managed preflight refuses a draining/closed owner and returns it
        // intact, including this cache. Only established owners reach here.
        debug_assert!(self.local_close.is_none());
        let Self {
            connection,
            endpoint,
            protection,
            local_cid,
            peer_cid,
            peer_addr,
            negotiated_alpn,
            final_handshake_flight,
            early_one_rtt_packets,
            last_final_flight_retransmit,
            clock_origin,
            last_activity,
            sent_since_receive,
            pending_outgoing,
            local_close: _,
            foreign_initial_refusal: _,
        } = self;
        NativeQuicUdpHandoffParts {
            connection,
            endpoint,
            protection,
            local_cid,
            peer_cid,
            peer_addr,
            negotiated_alpn,
            final_handshake_flight,
            early_one_rtt_packets,
            last_final_flight_retransmit,
            clock_origin,
            last_activity,
            sent_since_receive,
            pending_outgoing,
        }
    }

    pub(crate) fn from_managed_parts(parts: NativeQuicUdpHandoffParts) -> Self {
        let NativeQuicUdpHandoffParts {
            connection,
            endpoint,
            protection,
            local_cid,
            peer_cid,
            peer_addr,
            negotiated_alpn,
            final_handshake_flight,
            early_one_rtt_packets,
            last_final_flight_retransmit,
            clock_origin,
            last_activity,
            sent_since_receive,
            pending_outgoing,
        } = parts;
        Self {
            connection,
            endpoint,
            protection,
            local_cid,
            peer_cid,
            peer_addr,
            negotiated_alpn,
            final_handshake_flight,
            early_one_rtt_packets,
            last_final_flight_retransmit,
            clock_origin,
            last_activity,
            sent_since_receive,
            pending_outgoing,
            local_close: None,
            foreign_initial_refusal: None,
        }
    }

    /// Complete a client handshake over `endpoint` and bind its authenticated
    /// state directly to a live application-data connection.
    ///
    /// Standard servers need a driver made with
    /// [`QuicHandshakeDriver::client_for_connection_id`] and this `local_cid`.
    ///
    /// # Errors
    ///
    /// [`NativeQuicUdpConnectionError::TransportParameters`] when the driver's
    /// `initial_source_connection_id` (`0x0f`) is not `local_cid` (nothing is
    /// sent), or when it has none and the server closes the handshake with
    /// TRANSPORT_PARAMETER_ERROR or PROTOCOL_VIOLATION, the two codes RFC 9000
    /// section 7.3 prescribes for that. The same variant when the server's
    /// `initial_source_connection_id` is not the connection ID it uses. Every
    /// other handshake failure is [`NativeQuicUdpConnectionError::Handshake`].
    ///
    /// A server whose transport parameters name other connection IDs than this
    /// handshake used is told so with TRANSPORT_PARAMETER_ERROR before its side
    /// of the handshake completes.
    pub async fn connect(
        cx: &Cx,
        endpoint: QuicUdpEndpoint,
        peer_addr: SocketAddr,
        mut driver: QuicHandshakeDriver,
        initial_dcid: ConnectionId,
        local_cid: ConnectionId,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
    ) -> Result<Self, NativeQuicUdpConnectionError> {
        if cx.checkpoint().is_err() {
            return Err(NativeQuicUdpConnectionError::Cancelled);
        }
        let mut lacks_source_cid = false;
        if let Ok(local_params) = TransportParameters::decode(driver.local_transport_parameters()) {
            match local_params.initial_source_connection_id() {
                Some(advertised_scid) if advertised_scid != local_cid => {
                    return Err(NativeQuicUdpConnectionError::TransportParameters(
                        "local initial_source_connection_id does not match client local_cid".into(),
                    ));
                }
                Some(_) => {}
                None => {
                    lacks_source_cid = true;
                    warn!(
                        peer = %peer_addr,
                        "the client's QUIC transport parameters lack initial_source_connection_id \
                         (0x0f); a standard server will close this handshake, \
                         QuicHandshakeDriver::client_for_connection_id adds it"
                    );
                }
            }
        }
        let mut endpoint = endpoint;
        let early_one_rtt_packets = match drive_client_handshake(
            cx,
            &mut endpoint,
            peer_addr,
            &mut driver,
            initial_dcid,
            local_cid,
            true,
        )
        .await
        {
            Ok(packets) => packets,
            Err(error) => {
                if cx.checkpoint().is_err() {
                    return Err(NativeQuicUdpConnectionError::Cancelled);
                }
                if lacks_source_cid
                    && let Some(code @ (TRANSPORT_PARAMETER_ERROR | PROTOCOL_VIOLATION)) =
                        driver.peer_close_error_code()
                {
                    return Err(NativeQuicUdpConnectionError::TransportParameters(format!(
                        "the server closed the handshake with error {code:#04x}; RFC 9000 section \
                         7.3 requires initial_source_connection_id (0x0f), which these client \
                         parameters lack: create the driver with \
                         QuicHandshakeDriver::client_for_connection_id"
                    )));
                }
                if matches!(
                    error,
                    super::tls::QuicTlsError::CryptoProviderFailure {
                        code: INITIAL_SOURCE_CID_MISMATCH_CODE,
                        ..
                    }
                ) {
                    return Err(peer_source_cid_mismatch());
                }
                return Err(NativeQuicUdpConnectionError::Handshake(error));
            }
        };
        Self::from_completed_handshake(
            cx,
            endpoint,
            peer_addr,
            driver,
            local_cid,
            connection_config,
            required_alpn,
            StreamRole::Client,
            early_one_rtt_packets,
        )
    }

    /// Complete a server handshake over `endpoint` and bind its authenticated
    /// state directly to a live application-data connection.
    ///
    /// `initial_dcid` is the destination CID from the client's Initial packet;
    /// a multi-connection listener is responsible for inspecting and routing
    /// that first datagram before calling this single-connection API.
    ///
    /// A client whose NAT gives it a new address keeps its connection. This
    /// owner follows it there, sends at most three times the bytes received
    /// from there until the address has answered a PATH_CHALLENGE, and goes
    /// back when it does not answer (RFC 9000 sections 8.2 and 9). Set
    /// `disable_active_migration` in the driver's transport parameters: this
    /// owner offers a client no connection IDs to migrate with. A driver
    /// without it is accepted and behaves the same.
    pub async fn accept(
        cx: &Cx,
        endpoint: QuicUdpEndpoint,
        driver: QuicHandshakeDriver,
        initial_dcid: ConnectionId,
        local_cid: ConnectionId,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
    ) -> Result<Self, NativeQuicUdpConnectionError> {
        Self::accept_inner(
            cx,
            endpoint,
            driver,
            initial_dcid,
            local_cid,
            connection_config,
            required_alpn,
            None,
        )
        .await
    }

    /// [`Self::accept`] for a caller that already received the client's first
    /// Initial on `endpoint` (for example to learn its address and DCID before
    /// admitting it). The handshake processes that packet first instead of
    /// waiting for the client's retransmission, which costs a handshake PTO.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_with_initial(
        cx: &Cx,
        endpoint: QuicUdpEndpoint,
        driver: QuicHandshakeDriver,
        initial_dcid: ConnectionId,
        local_cid: ConnectionId,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
        initial: ReceivedPacket,
    ) -> Result<Self, NativeQuicUdpConnectionError> {
        Self::accept_inner(
            cx,
            endpoint,
            driver,
            initial_dcid,
            local_cid,
            connection_config,
            required_alpn,
            Some(initial),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_inner(
        cx: &Cx,
        endpoint: QuicUdpEndpoint,
        mut driver: QuicHandshakeDriver,
        initial_dcid: ConnectionId,
        local_cid: ConnectionId,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
        first: Option<ReceivedPacket>,
    ) -> Result<Self, NativeQuicUdpConnectionError> {
        if cx.checkpoint().is_err() {
            return Err(NativeQuicUdpConnectionError::Cancelled);
        }
        let mut endpoint = endpoint;
        let (peer_addr, early_one_rtt_packets) = match server_handshake_over_udp_with_early_data(
            cx,
            &mut endpoint,
            &mut driver,
            initial_dcid,
            local_cid,
            first,
        )
        .await
        {
            Ok(peer_addr) => peer_addr,
            Err(error) => {
                return if cx.checkpoint().is_err() {
                    Err(NativeQuicUdpConnectionError::Cancelled)
                } else {
                    Err(NativeQuicUdpConnectionError::Handshake(error))
                };
            }
        };
        Self::from_completed_handshake(
            cx,
            endpoint,
            peer_addr,
            driver,
            local_cid,
            connection_config,
            required_alpn,
            StreamRole::Server,
            early_one_rtt_packets,
        )
    }

    fn from_completed_handshake(
        cx: &Cx,
        endpoint: QuicUdpEndpoint,
        peer_addr: SocketAddr,
        driver: QuicHandshakeDriver,
        local_cid: ConnectionId,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
        role: StreamRole,
        early_one_rtt_packets: Vec<ReceivedPacket>,
    ) -> Result<Self, NativeQuicUdpConnectionError> {
        let mut parts = Self::finish_authenticated_handshake(
            cx,
            driver,
            connection_config,
            required_alpn,
            role,
        )?;
        parts.connection.inner_mut().track_peer_address(peer_addr);
        let now = Instant::now();
        Ok(Self {
            connection: parts.connection,
            endpoint,
            protection: parts.protection,
            local_cid,
            peer_cid: parts.peer_cid,
            peer_addr,
            negotiated_alpn: parts.negotiated_alpn,
            final_handshake_flight: parts.final_handshake_flight,
            early_one_rtt_packets,
            last_final_flight_retransmit: None,
            clock_origin: now,
            last_activity: now,
            sent_since_receive: false,
            pending_outgoing: Vec::new(),
            local_close: None,
            foreign_initial_refusal: None,
        })
    }

    pub(crate) fn finish_authenticated_handshake(
        cx: &Cx,
        mut driver: QuicHandshakeDriver,
        connection_config: NativeQuicConnectionConfig,
        required_alpn: &[u8],
        role: StreamRole,
    ) -> Result<AuthenticatedQuicParts, NativeQuicUdpConnectionError> {
        if !driver.is_complete() || !driver.one_rtt_keys_installed() {
            return Err(NativeQuicUdpConnectionError::HandshakeIncomplete(
                "TLS did not complete with installed 1-RTT keys",
            ));
        }
        let negotiated_alpn = match driver.negotiated_alpn().map(<[u8]>::to_vec) {
            Some(negotiated) if negotiated == required_alpn => negotiated,
            negotiated => {
                return Err(NativeQuicUdpConnectionError::AlpnMismatch {
                    expected: required_alpn.to_vec(),
                    negotiated,
                });
            }
        };
        let peer_cid = driver.peer_connection_id().ok_or(
            NativeQuicUdpConnectionError::HandshakeIncomplete(
                "peer connection ID was not authenticated",
            ),
        )?;

        let local_parameters = TransportParameters::decode(driver.local_transport_parameters())
            .map_err(|error| {
                NativeQuicUdpConnectionError::TransportParameters(format!(
                    "local decode failed: {error}"
                ))
            })?;
        let peer_parameter_bytes = driver.peer_transport_parameters().ok_or(
            NativeQuicUdpConnectionError::HandshakeIncomplete(
                "peer transport parameters were not authenticated",
            ),
        )?;
        let peer_parameters =
            TransportParameters::decode(peer_parameter_bytes).map_err(|error| {
                NativeQuicUdpConnectionError::TransportParameters(format!(
                    "peer decode failed: {error}"
                ))
            })?;
        if peer_parameters.unknown.iter().any(|parameter| {
            parameter.id == 0x0f && parameter.value.as_slice() != peer_cid.as_bytes()
        }) {
            return Err(peer_source_cid_mismatch());
        }
        if role == StreamRole::Server && peer_parameters.initial_source_connection_id().is_none() {
            // RFC 9000 section 7.3 wants this refused, but no published
            // asupersync client sends the parameter (asupersync-bi2462.276).
            debug!(
                peer_cid = ?peer_cid,
                "accepted a QUIC client without initial_source_connection_id (0x0f)"
            );
        }
        let reset_token = peer_reset_token(role, &peer_parameters)?;
        warn_of_wider_advertisement(&connection_config, &local_parameters);
        let bound =
            bind_transport_parameters(connection_config, &local_parameters, &peer_parameters);

        let mut connection = match role {
            StreamRole::Client => QuicConnection::client(bound.config),
            StreamRole::Server => QuicConnection::server(bound.config),
        };
        // `bound.config` holds the peer's limits by now. The configured ones
        // bound what this endpoint queues.
        connection.inner_mut().set_send_queue_bounds(
            connection_config.send_window,
            connection_config.connection_send_limit,
        );
        if let Some(token) = reset_token {
            connection.inner_mut().set_peer_stateless_reset_token(token);
        }
        connection
            .inner_mut()
            .apply_peer_transport_parameters_with_datagram_cap(
                cx,
                &peer_parameters,
                connection_config.max_datagram_frame_size,
            )?;
        connection
            .inner_mut()
            .set_negotiated_idle_timeout(&local_parameters, &peer_parameters);
        connection.inner_mut().set_remote_stream_limits(
            local_parameters.initial_max_streams_bidi.unwrap_or(0),
            local_parameters.initial_max_streams_uni.unwrap_or(0),
        );
        connection
            .inner_mut()
            .set_local_max_datagram_frame_size(local_parameters.max_datagram_frame_size);
        connection
            .inner_mut()
            .set_initial_stream_windows(bound.send_windows, bound.recv_windows);
        connection.begin_handshake(cx)?;
        connection.mark_handshake_keys_available(cx)?;
        connection.mark_app_keys_available(cx)?;
        if role == StreamRole::Client {
            // Reaching here means rustls/WebPKI completed the client handshake
            // for its configured ServerName and roots.
            connection.record_verified_server_identity();
            connection
                .inner_mut()
                .on_authenticated_handshake_complete(cx)?;
        } else {
            connection.confirm_handshake(cx)?;
        }

        // DATAGRAM admission must know this connection's exact packet budget
        // before the first flush (GH#66).
        connection.inner_mut().set_one_rtt_frame_budget(
            PROTECTED_1RTT_MAX_PACKET_BYTES.saturating_sub(protected_1rtt_packet_len(peer_cid, 0)),
        );
        let final_handshake_flight = driver.take_final_flight();
        let protection = AtpPacketProtection::from_provider(
            Box::new(driver.into_provider()),
            AtpPacketProtectionConfig::default(),
        );
        Ok(AuthenticatedQuicParts {
            connection,
            protection,
            peer_cid,
            negotiated_alpn,
            final_handshake_flight,
        })
    }

    /// Application-facing QUIC stream/datagram handle.
    #[must_use]
    pub fn connection(&self) -> &QuicConnection {
        &self.connection
    }

    /// Application-facing mutable QUIC stream/datagram handle.
    pub fn connection_mut(&mut self) -> &mut QuicConnection {
        &mut self.connection
    }

    /// UDP socket address owned by this connection.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    /// The peer's UDP address as the handshake or a later path validation
    /// proved it. A client's is the server address it connected to. A server's
    /// changes when the client has answered from a new address; until then
    /// this is still the old one, even while packets already go to the new
    /// one.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.connection
            .inner()
            .validated_peer_address()
            .unwrap_or(self.peer_addr)
    }

    /// Connection ID the peer uses as its short-header destination.
    #[must_use]
    pub fn local_connection_id(&self) -> ConnectionId {
        self.local_cid
    }

    /// Authenticated peer source CID retained from the handshake.
    #[must_use]
    pub fn peer_connection_id(&self) -> ConnectionId {
        self.peer_cid
    }

    /// Exact ALPN admitted before application state was exposed.
    #[must_use]
    pub fn negotiated_alpn(&self) -> &[u8] {
        &self.negotiated_alpn
    }

    /// Begin a local application close using this owner's recovery clock and
    /// flush its protected CONNECTION_CLOSE. Continue driving I/O during the
    /// configured drain window to answer subsequent peer traffic with bounded
    /// retransmissions. A send error retains the close for a later `flush`.
    pub async fn close(
        &mut self,
        cx: &Cx,
        app_error_code: u64,
    ) -> Result<usize, NativeQuicUdpConnectionError> {
        cx.checkpoint()
            .map_err(|_| NativeQuicUdpConnectionError::Cancelled)?;
        if VarInt::new(app_error_code).is_err() {
            return Err(NativeQuicConnectionError::InvalidState(
                "application close code must fit a QUIC varint",
            )
            .into());
        }
        if self.expire_idle_at(cx, Instant::now())? {
            return Ok(0);
        }
        if self.connection.inner().state() != QuicConnectionState::Closed {
            let now_micros = self.instant_micros(Instant::now());
            self.connection
                .begin_close(cx, now_micros, app_error_code)?;
        }
        self.flush(cx).await
    }

    async fn flush_local_close(
        &mut self,
        cx: &Cx,
        now: Instant,
    ) -> Result<usize, NativeQuicUdpConnectionError> {
        if self.connection.close_was_peer_initiated() {
            self.local_close = None;
            return Ok(0);
        }
        if self.local_close.is_none() {
            let code = self.connection.inner().transport().close_code().ok_or(
                NativeQuicConnectionError::InvalidState("local close has no error code"),
            )?;
            let crate::types::Outcome::Ok(error_code) = VarInt::new(code) else {
                return Err(NativeQuicConnectionError::InvalidState(
                    "application close code must fit a QUIC varint",
                )
                .into());
            };
            let frames = [QuicFrame::ConnectionClose {
                error_code,
                frame_type: self.connection.inner().local_close_frame_type(),
                reason_phrase: Bytes::new(),
            }];
            let mut payload = BytesMut::new();
            super::NativeQuicConnection::encode_frames(&frames, &mut payload)?;
            let now_micros = self.instant_micros(now);
            let data = assemble_protected_1rtt_packet_inner(
                cx,
                self.peer_cid,
                self.connection.inner_mut(),
                &mut self.protection,
                &frames,
                &payload,
                now_micros,
                false,
                false,
            )
            .await?;
            let dst_addr = self
                .connection
                .inner_mut()
                .close_destination(data.len())
                .unwrap_or(self.peer_addr);
            self.local_close = Some(LocalClosePacket {
                packet: OutgoingPacket {
                    dst_addr,
                    data,
                    send_time: Some(now),
                },
                pending: true,
                last_sent: None,
            });
        }
        let clock_origin = self.clock_origin;
        let close = self.local_close.as_mut().expect("retained local close");
        if !close.pending {
            return Ok(0);
        }
        let limit = self.endpoint.config().max_packet_size;
        if close.packet.data.len() > limit {
            return Err(QuicUdpEndpointError::PacketTooLarge {
                size: close.packet.data.len(),
                limit,
            }
            .into());
        }
        std::future::poll_fn(|task_cx| {
            use std::task::Poll;
            // A previous poll may have parked on socket writability. Do not
            // send after the deadline merely because this flush began earlier.
            let now_micros = Instant::now()
                .saturating_duration_since(clock_origin)
                .as_micros()
                .min(u128::from(u64::MAX)) as u64;
            if let Err(error) = self.connection.inner_mut().poll(cx, now_micros) {
                return Poll::Ready(Err(error.into()));
            }
            if self.connection.inner().state() == QuicConnectionState::Closed {
                close.pending = false;
                return Poll::Ready(Ok(0));
            }
            let report =
                match self
                    .endpoint
                    .poll_send_batch(cx, task_cx, std::iter::once(&close.packet))
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(
                            if error.kind() == std::io::ErrorKind::Interrupted {
                                NativeQuicUdpConnectionError::Cancelled
                            } else {
                                NativeQuicUdpConnectionError::Endpoint(error.into())
                            },
                        ));
                    }
                    Poll::Ready(Ok(report)) => report,
                };
            if report.packets_processed > 0 {
                close.pending = false;
                close.last_sent = Some(Instant::now());
            }
            if let Some(error) = report.error {
                return Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(error)));
            }
            if report.packets_processed == 0 {
                return Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(
                    "UDP close send made no progress".to_owned(),
                )));
            }
            Poll::Ready(Ok(report.packets_processed))
        })
        .await
    }

    /// Protect and send a bounded batch of queued application frames, or the
    /// retained local close while draining.
    /// Unsent protected packets stay in this owner across errors or a dropped
    /// flush future and are retried before new application frames are admitted.
    pub fn flush(
        &mut self,
        cx: &Cx,
    ) -> impl Future<Output = Result<usize, NativeQuicUdpConnectionError>> {
        // The inner future itself, not one wrapping it: no added state.
        self.flush_inner(cx, false)
    }

    /// `acks_only`: assemble pending ACK frames and nothing else. No PTO
    /// probe, STREAM, DATAGRAM or other control frame and no close; and
    /// nothing at all outside the established state or while packets
    /// assembled earlier still wait for the socket.
    async fn flush_inner(
        &mut self,
        cx: &Cx,
        acks_only: bool,
    ) -> Result<usize, NativeQuicUdpConnectionError> {
        if cx.checkpoint().is_err() {
            return Err(NativeQuicUdpConnectionError::Cancelled);
        }
        let now = Instant::now();
        if self.expire_idle_at(cx, now)? {
            return Ok(0);
        }
        let now_micros = self.instant_micros(now);
        let state = self.connection.inner().state();
        if acks_only
            && (state != QuicConnectionState::Established || !self.pending_outgoing.is_empty())
        {
            return Ok(0);
        }
        if matches!(
            state,
            QuicConnectionState::Closed | QuicConnectionState::Draining
        ) {
            self.connection.inner_mut().poll(cx, now_micros)?;
            self.pending_outgoing.clear();
            if self.connection.inner().state() == QuicConnectionState::Closed {
                self.local_close = None;
                return Ok(0);
            }
            return self.flush_local_close(cx, now).await;
        }
        let max_frame_bytes = PROTECTED_1RTT_MAX_PACKET_BYTES
            .saturating_sub(protected_1rtt_packet_len(self.peer_cid, 0));
        self.connection
            .inner_mut()
            .set_one_rtt_frame_budget(max_frame_bytes);
        // The shared packet assembler checks key-update eligibility and the
        // AEAD limit for every new packet, including PTO and close packets.
        // Retry retained output before admitting more application work.
        let packet_budget = if self.pending_outgoing.is_empty() {
            MAX_PACKETS_PER_FLUSH
        } else {
            0
        };
        for _ in 0..packet_budget {
            let path_packet = if acks_only {
                None
            } else {
                self.connection
                    .inner_mut()
                    .next_path_packet(cx, protected_1rtt_packet_len(self.peer_cid, 0))
            };
            if path_packet.is_none() && !self.connection.inner().path_admits_output() {
                break;
            }
            let (path_addr, path_frames) = path_packet
                .map(|packet| (packet.dst_addr, packet.frames))
                .unzip();
            // A due PTO permits one PING even when the original flight fills
            // cwnd. It must not drain application frames or declare them lost.
            let probe_frames = if acks_only || path_frames.is_some() {
                Vec::new()
            } else {
                self.connection
                    .inner_mut()
                    .generate_pto_probe_frames(cx, max_frame_bytes)?
            };
            let pto_probe = !probe_frames.is_empty();
            let frames = if let Some(frames) = path_frames {
                frames
            } else if pto_probe {
                probe_frames
            } else if acks_only {
                self.connection
                    .inner_mut()
                    .generate_pending_ack_frames(cx, max_frame_bytes)?
            } else {
                generate_congestion_admitted_1rtt_frames(
                    cx,
                    self.connection.inner_mut(),
                    max_frame_bytes,
                )?
            };
            if frames.is_empty() {
                break;
            }
            let mut payload = BytesMut::new();
            super::connection::NativeQuicConnection::encode_frames(&frames, &mut payload)?;
            let assembled = assemble_protected_1rtt_packet_inner(
                cx,
                self.peer_cid,
                self.connection.inner_mut(),
                &mut self.protection,
                &frames,
                payload.as_ref(),
                now_micros,
                frames.iter().any(is_ack_eliciting),
                pto_probe,
            )
            .await;
            let data = match assembled {
                Ok(data) => data,
                Err(error) => {
                    if !pto_probe {
                        self.connection
                            .inner_mut()
                            .on_generated_frames_dropped(&frames)?;
                    }
                    return Err(error.into());
                }
            };
            let connection = self.connection.inner_mut();
            if path_addr.is_none() {
                connection.on_path_output(data.len());
            }
            let dst_addr = path_addr
                .or_else(|| connection.peer_destination())
                .unwrap_or(self.peer_addr);
            self.pending_outgoing.push(RoutedOutgoingPacket {
                connection_id: self.local_cid,
                packet: OutgoingPacket {
                    dst_addr,
                    data,
                    send_time: Some(now),
                },
                final_handshake_flight: false,
                ack_eliciting: frames.iter().any(is_ack_eliciting),
            });
        }

        // Preserve the public endpoint error classification used by send_batch.
        let packet_limit = self.endpoint.config().max_packet_size;
        if let Some(packet) = self
            .pending_outgoing
            .iter()
            .find(|packet| packet.packet.data.len() > packet_limit)
        {
            return Err(QuicUdpEndpointError::PacketTooLarge {
                size: packet.packet.data.len(),
                limit: packet_limit,
            }
            .into());
        }
        let mut sent = 0;
        let mut idle_wake: Option<(Instant, crate::time::Sleep)> = None;
        std::future::poll_fn(|task_cx| {
            while !self.pending_outgoing.is_empty() {
                match self.expire_idle_at(cx, Instant::now()) {
                    Ok(true) => return std::task::Poll::Ready(Ok(sent)),
                    Ok(false) => {}
                    Err(error) => return std::task::Poll::Ready(Err(error)),
                }
                let report = match self.endpoint.poll_send_batch(
                    cx,
                    task_cx,
                    self.pending_outgoing.iter().map(|packet| &packet.packet),
                ) {
                    std::task::Poll::Pending => {
                        self.poll_idle_wake(cx, task_cx, &mut idle_wake);
                        return std::task::Poll::Pending;
                    }
                    std::task::Poll::Ready(Ok(report)) => report,
                    std::task::Poll::Ready(Err(error)) => {
                        let dst_addr = self.pending_outgoing[0].packet.dst_addr;
                        let connection = self.connection.inner_mut();
                        if send_error_blames_destination(&error)
                            && connection.follows_peer_address()
                            && connection.on_unsendable_address(dst_addr)
                        {
                            // The peer is reachable elsewhere. What was in
                            // these packets is recovered like any other loss.
                            self.pending_outgoing
                                .retain(|packet| packet.packet.dst_addr != dst_addr);
                            continue;
                        }
                        return std::task::Poll::Ready(Err(
                            if error.kind() == std::io::ErrorKind::Interrupted {
                                NativeQuicUdpConnectionError::Cancelled
                            } else {
                                NativeQuicUdpConnectionError::Endpoint(error.into())
                            },
                        ));
                    }
                };
                // Publish every acknowledged prefix before returning Pending
                // or an error. The future owns no unsent wire bytes.
                if !self.sent_since_receive
                    && self.pending_outgoing[..report.packets_processed]
                        .iter()
                        .any(|packet| packet.ack_eliciting)
                {
                    self.last_activity = self.last_activity.max(Instant::now());
                    self.sent_since_receive = true;
                }
                drop(self.pending_outgoing.drain(..report.packets_processed));
                sent += report.packets_processed;
                if let Some(error) = report.error {
                    let peer_addr = self.peer_addr();
                    let connection = self.connection.inner();
                    if report.packets_processed > 0
                        && connection.follows_peer_address()
                        && (connection.peer_destination() != Some(peer_addr)
                            || self
                                .pending_outgoing
                                .iter()
                                .any(|packet| packet.packet.dst_addr != peer_addr))
                    {
                        // Only the text of the error came with the sent
                        // prefix. Sending the rest again tells its kind, and
                        // with it whether one of several addresses is at fault.
                        continue;
                    }
                    return std::task::Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(
                        error,
                    )));
                }
                if report.packets_processed == 0 {
                    return std::task::Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(
                        "UDP send made no progress".to_owned(),
                    )));
                }
            }
            std::task::Poll::Ready(Ok(sent))
        })
        .await
    }

    /// Answer a QUIC v1 Initial from any source other than this connection's
    /// peer with an Initial-space CONNECTION_CLOSE carrying CONNECTION_REFUSED,
    /// instead of dropping it silently. Off by default.
    ///
    /// A server that serves one connection at a time can opt in so that a
    /// second client fails at once with `peer_connection_refused` rather than
    /// retransmitting its Initial until its handshake timeout. The answer is
    /// advisory (Initial keys are public) and is built from the received
    /// header alone (`handshake_driver::connection_refused_initial`). This
    /// connection's peer, keys, packet numbers and timers are untouched. At
    /// most one answer leaves per 100 ms, and each is about 60 bytes for a
    /// received datagram of at least 1200, inside RFC 9000's three-times
    /// amplification limit. A failed send is not retried or reported.
    pub fn refuse_foreign_initials(&mut self) {
        self.foreign_initial_refusal.get_or_insert(None);
    }

    async fn refuse_foreign_initial(&mut self, cx: &Cx, packet: &ReceivedPacket) {
        let Some(last) = &mut self.foreign_initial_refusal else {
            return;
        };
        if last.is_some_and(|last| {
            packet.receive_time.saturating_duration_since(last) < FOREIGN_INITIAL_REFUSAL_INTERVAL
        }) {
            return;
        }
        let Some(data) = connection_refused_initial(&packet.data) else {
            return;
        };
        *last = Some(packet.receive_time);
        // Boxed: inline, the batch sender's state (about 3 KB) would become
        // part of every `drive_io_once` future and of every caller's future
        // that holds one, for a send that happens at most ten times a second.
        let _ = Box::pin(self.endpoint.send_batch(
            cx,
            &[OutgoingPacket {
                dst_addr: packet.src_addr,
                data,
                send_time: None,
            }],
        ))
        .await;
    }

    /// Receive at most one bounded UDP batch, deliver authenticated 1-RTT
    /// payloads, service a due loss timer, and flush resulting ACK/application
    /// frames. A quiet timeout is reported as progress rather than an error so
    /// callers can compose their own explicit drive loop and cancellation scope.
    /// The receive wait also observes the negotiated idle deadline, with the
    /// required three-PTO minimum. Idle expiry closes locally without sending
    /// CONNECTION_CLOSE; `connection().state()` then reports `Closed`.
    pub fn drive_io_once(
        &mut self,
        cx: &Cx,
        receive_timeout: Duration,
    ) -> impl Future<Output = Result<NativeQuicUdpIoProgress, NativeQuicUdpConnectionError>> {
        // The inner future itself, not one wrapping it: no added state.
        self.drive_io_once_inner(cx, receive_timeout, None, true)
    }

    /// [`drive_io_once`](Self::drive_io_once) that transmits ACK frames ONLY:
    /// receive at most one bounded UDP batch, process authenticated 1-RTT
    /// payloads (so the peer's ACKs release retained frames) and acknowledge
    /// what arrived. It does not service the loss timer (no PTO probe and no
    /// time-threshold loss), send STREAM, DATAGRAM or other control frames,
    /// resend a handshake flight, or send a CONNECTION_CLOSE for a peer
    /// violation (the error is returned and the close waits for a later
    /// flush). Bytes the peer's ACKs declare lost are requeued as usual but
    /// not sent. Nothing is sent outside the established state or while
    /// packets assembled earlier still wait for the socket.
    ///
    /// A due loss timer neither sends a probe nor shortens the receive wait,
    /// so ACKs that queued while the owner was not scheduled are still read.
    ///
    /// For an owner that must learn which already-sent bytes the peer has
    /// acknowledged without sending application data, e.g. after an
    /// authority fence, while still acknowledging a peer that may be waiting
    /// the same way.
    pub fn acknowledge_io_once(
        &mut self,
        cx: &Cx,
        receive_timeout: Duration,
    ) -> impl Future<Output = Result<NativeQuicUdpIoProgress, NativeQuicUdpConnectionError>> {
        self.drive_io_once_inner(cx, receive_timeout, None, false)
    }

    /// [`drive_io_once`](Self::drive_io_once) whose receive wait also ends
    /// when `wake` completes, so an owner with new data to send need not wait
    /// out `receive_timeout` before it can queue it. A packet already
    /// readable is received first. An early end is a quiet timeout: the loss
    /// timer is serviced, pending frames are flushed and `receive_timed_out`
    /// is set. `wake` is polled only during the receive wait; the caller
    /// supplies a fresh one for each call.
    pub fn drive_io_once_or_wake<'a>(
        &'a mut self,
        cx: &'a Cx,
        receive_timeout: Duration,
        wake: Pin<&'a mut (dyn Future<Output = ()> + Send)>,
    ) -> impl Future<Output = Result<NativeQuicUdpIoProgress, NativeQuicUdpConnectionError>> + 'a
    {
        self.drive_io_once_inner(cx, receive_timeout, Some(wake), true)
    }

    /// `transmit: false` is [`acknowledge_io_once`](Self::acknowledge_io_once).
    async fn drive_io_once_inner(
        &mut self,
        cx: &Cx,
        receive_timeout: Duration,
        mut wake: Option<Pin<&mut (dyn Future<Output = ()> + Send)>>,
        transmit: bool,
    ) -> Result<NativeQuicUdpIoProgress, NativeQuicUdpConnectionError> {
        if cx.checkpoint().is_err() {
            return Err(NativeQuicUdpConnectionError::Cancelled);
        }
        let mut progress = NativeQuicUdpIoProgress::default();
        if self.expire_idle_at(cx, Instant::now())? {
            progress.receive_timed_out = true;
            return Ok(progress);
        }
        let received = if self.early_one_rtt_packets.is_empty() {
            let bounded_wait = self.receive_wait_duration(cx, receive_timeout, transmit)?;
            if bounded_wait.is_zero() {
                progress.receive_timed_out = true;
                if transmit {
                    self.service_due_loss_timer(cx)?;
                }
                progress.packets_sent = self.flush_inner(cx, !transmit).await?;
                return Ok(progress);
            }
            let waited = {
                let mut receive = pin!(self.endpoint.receive_batch(cx, RECEIVE_BATCH_SIZE));
                let raced = poll_fn(|task| {
                    if let Poll::Ready(result) = receive.as_mut().poll(task) {
                        return Poll::Ready(Some(result));
                    }
                    if let Some(wake) = wake.as_mut() {
                        if wake.as_mut().poll(task).is_ready() {
                            return Poll::Ready(None);
                        }
                    }
                    Poll::Pending
                });
                timeout(cx.now(), bounded_wait, raced).await
            };
            match waited {
                Ok(Some(Ok(packets))) => packets,
                Ok(Some(Err(error))) => return Err(error.into()),
                // Woken, or the wait elapsed.
                Ok(None) | Err(_) => {
                    progress.receive_timed_out = true;
                    if transmit {
                        self.service_due_loss_timer(cx)?;
                    }
                    progress.packets_sent = self.flush_inner(cx, !transmit).await?;
                    return Ok(progress);
                }
            }
        } else {
            let early = std::mem::take(&mut self.early_one_rtt_packets);
            progress.early_packets_replayed = early.len();
            early
        };

        for packet in received {
            // A ready socket can win the generic timeout race after its
            // deadline, especially without an ambient runtime timer. Admit
            // input against the owner's monotonic clock before any packet
            // can refresh idle activity or restart an expired connection.
            if self.expire_idle_at(cx, Instant::now())? {
                progress.receive_timed_out = true;
                return Ok(progress);
            }
            let now_micros = self.instant_micros(packet.receive_time);
            if self.connection.inner_mut().take_stateless_reset(
                packet.src_addr,
                &packet.data,
                now_micros,
            ) {
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                continue;
            }
            let one_rtt = packet.data.first().is_some_and(|byte| byte & 0x80 == 0);
            if !self
                .connection
                .inner()
                .admits_packet_from(packet.src_addr, one_rtt)
            {
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                self.refuse_foreign_initial(cx, &packet).await;
                continue;
            }
            if matches!(
                self.connection.inner().state(),
                QuicConnectionState::Draining | QuicConnectionState::Closed
            ) {
                // Never retransmit retained handshake/application data after
                // closing. Only matching peer traffic can arm a cached close,
                // at most once per base PTO, until the drain deadline expires.
                if self.connection.inner().state() == QuicConnectionState::Draining
                    && matches!(ProtectedHeaderPrefix::decode(&packet.data, self.local_cid.len()),
                        Ok(ProtectedHeaderPrefix::Short { dst_cid, .. }) if dst_cid == self.local_cid)
                {
                    let interval = Duration::from_micros(
                        self.connection
                            .inner()
                            .transport()
                            .idle_timeout_floor_micros()
                            / 3,
                    )
                    .max(Duration::from_millis(1));
                    if let Some(close) = &mut self.local_close {
                        if close.packet.dst_addr == packet.src_addr
                            && close.last_sent.is_none_or(|last| {
                                packet.receive_time.saturating_duration_since(last) >= interval
                            })
                        {
                            close.pending = true;
                        }
                    }
                }
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                continue;
            }
            if packet.data.first().is_some_and(|byte| byte & 0x80 != 0) {
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                if super::connection_manager::authenticated_handshake_ack_only(
                    cx,
                    self.local_cid,
                    &mut self.protection,
                    &packet.data,
                ) {
                    self.last_activity = self.last_activity.max(packet.receive_time);
                    self.sent_since_receive = false;
                    continue;
                }
                if transmit
                    && !self.final_handshake_flight.is_empty()
                    && self.last_final_flight_retransmit.is_none_or(|last| {
                        packet.receive_time.saturating_duration_since(last)
                            >= FINAL_HANDSHAKE_FLIGHT_RESEND_INTERVAL
                    })
                {
                    if !self.retransmit_final_flight(cx).await? {
                        progress.receive_timed_out = true;
                        return Ok(progress);
                    }
                    progress.handshake_flights_retransmitted =
                        progress.handshake_flights_retransmitted.saturating_add(1);
                    self.last_final_flight_retransmit = Some(packet.receive_time);
                }
                continue;
            }

            // Only the header-protection-invariant prefix is readable before
            // the peer's HP key unmasks the packet number (RFC 9001 §5.4);
            // `unprotect_1rtt_packet` does the unmask + AEAD in RFC order.
            let Ok(ProtectedHeaderPrefix::Short { dst_cid, .. }) =
                ProtectedHeaderPrefix::decode(&packet.data, self.local_cid.len())
            else {
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                continue;
            };
            if dst_cid != self.local_cid {
                progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                continue;
            }
            let unprotected = match unprotect_1rtt_packet_with_connection(
                cx,
                self.local_cid,
                &mut self.protection,
                Some(self.connection.inner()),
                &packet.data,
            )
            .await
            {
                Ok(unprotected) => unprotected,
                Err(ConnectionRouterError::Cancelled) => {
                    return Err(NativeQuicUdpConnectionError::Cancelled);
                }
                Err(_err) => {
                    if self
                        .protection
                        .integrity_limit_reached(PacketProtectionSpace::OneRtt)
                    {
                        return Err(NativeQuicUdpConnectionError::Packet(
                            "1-RTT AEAD integrity limit reached".to_string(),
                        ));
                    }
                    progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                    continue;
                }
            };
            let header = unprotected.header;
            let plaintext = unprotected.plaintext;
            if unprotected.peer_key_update {
                self.connection.inner_mut().on_peer_key_phase_pn(
                    cx,
                    header.key_phase,
                    header.packet_number,
                )?;
                self.protection
                    .note_peer_key_update(PacketProtectionSpace::OneRtt);
                if self.connection.inner().tls().local_key_phase() != header.key_phase {
                    self.connection.inner_mut().request_local_key_update(cx)?;
                    self.connection.inner_mut().commit_local_key_update(cx)?;
                    self.protection
                        .note_local_key_update(PacketProtectionSpace::OneRtt);
                }
            }
            self.connection
                .inner_mut()
                .on_datagram_received(cx, packet.data.len() as u64)?;
            if let Err(error) = self.connection.inner_mut().process_packet_payload(
                cx,
                PacketNumberSpace::ApplicationData,
                header.packet_number,
                &plaintext,
                now_micros,
            ) {
                if error.is_stream_reassembly_backpressure() {
                    // Do not ACK or park ahead of the packet that fills the
                    // hole. Reliable frames can return under a fresh number.
                    progress.packets_dropped = progress.packets_dropped.saturating_add(1);
                    continue;
                }
                // A peer violation closed the connection: send its transport
                // CONNECTION_CLOSE before reporting the error. A failed send
                // keeps the close for a later flush.
                if transmit
                    && self.connection.inner().local_close_frame_type().is_some()
                    && matches!(
                        self.flush_inner(cx, false).await,
                        Err(NativeQuicUdpConnectionError::Cancelled)
                    )
                {
                    return Err(NativeQuicUdpConnectionError::Cancelled);
                }
                return Err(error.into());
            }
            self.connection.inner_mut().on_packet_from(
                cx,
                packet.src_addr,
                packet.data.len(),
                header.packet_number,
                now_micros,
            );
            self.last_activity = self.last_activity.max(packet.receive_time);
            self.sent_since_receive = false;
            progress.packets_received = progress.packets_received.saturating_add(1);
        }

        if transmit {
            self.service_due_loss_timer(cx)?;
        }
        progress.packets_sent = self.flush_inner(cx, !transmit).await?;
        Ok(progress)
    }

    fn instant_micros(&self, instant: Instant) -> u64 {
        instant
            .checked_duration_since(self.clock_origin)
            .unwrap_or(Duration::ZERO)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64
    }

    async fn retransmit_final_flight(
        &mut self,
        cx: &Cx,
    ) -> Result<bool, NativeQuicUdpConnectionError> {
        let packet_limit = self.endpoint.config().max_packet_size;
        if let Some(packet) = self
            .final_handshake_flight
            .iter()
            .find(|packet| packet.data.len() > packet_limit)
        {
            return Err(QuicUdpEndpointError::PacketTooLarge {
                size: packet.data.len(),
                limit: packet_limit,
            }
            .into());
        }
        let mut sent = 0;
        let mut idle_wake = None;
        std::future::poll_fn(|task_cx| {
            loop {
                match self.expire_idle_at(cx, Instant::now()) {
                    Ok(true) => return std::task::Poll::Ready(Ok(false)),
                    Ok(false) => {}
                    Err(error) => return std::task::Poll::Ready(Err(error)),
                }
                if sent == self.final_handshake_flight.len() {
                    return std::task::Poll::Ready(Ok(true));
                }
                let report = match self.endpoint.poll_send_batch(
                    cx,
                    task_cx,
                    self.final_handshake_flight[sent..].iter(),
                ) {
                    std::task::Poll::Pending => {
                        self.poll_idle_wake(cx, task_cx, &mut idle_wake);
                        return std::task::Poll::Pending;
                    }
                    std::task::Poll::Ready(Ok(report)) => report,
                    std::task::Poll::Ready(Err(error)) => {
                        return std::task::Poll::Ready(Err(
                            if error.kind() == std::io::ErrorKind::Interrupted {
                                NativeQuicUdpConnectionError::Cancelled
                            } else {
                                NativeQuicUdpConnectionError::Endpoint(error.into())
                            },
                        ));
                    }
                };
                sent += report.packets_processed;
                // Retained handshake ciphertext has no trusted per-packet
                // ack-eliciting metadata. Match the managed router: replaying
                // this cache cannot initiate an idle-timer refresh.
                if let Some(error) = report.error {
                    return std::task::Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(
                        error,
                    )));
                }
                if report.packets_processed == 0 {
                    return std::task::Poll::Ready(Err(NativeQuicUdpConnectionError::BatchSend(
                        "final handshake flight retransmission made no progress".to_owned(),
                    )));
                }
            }
        })
        .await
    }

    fn poll_idle_wake(
        &self,
        cx: &Cx,
        task_cx: &mut std::task::Context<'_>,
        idle_wake: &mut Option<(Instant, crate::time::Sleep)>,
    ) {
        let Some(deadline) = self.idle_deadline() else {
            return;
        };
        if idle_wake.as_ref().is_none_or(|(at, _)| *at != deadline) {
            *idle_wake = Some((
                deadline,
                crate::time::sleep(cx.now(), deadline.saturating_duration_since(Instant::now())),
            ));
        }
        if let Some((_, sleep)) = idle_wake
            && std::pin::Pin::new(sleep).poll_deadline(task_cx).is_ready()
        {
            // Retire a completed Sleep even if the timer fired before
            // the monotonic owner clock reached its exact deadline.
            *idle_wake = None;
            task_cx.waker().wake_by_ref();
        }
    }

    fn idle_deadline(&self) -> Option<Instant> {
        if matches!(
            self.connection.inner().state(),
            QuicConnectionState::Closed | QuicConnectionState::Draining
        ) {
            return None;
        }
        let timeout = self
            .connection
            .inner()
            .negotiated_idle_timeout_micros()?
            .max(
                self.connection
                    .inner()
                    .transport()
                    .idle_timeout_floor_micros(),
            );
        self.last_activity
            .checked_add(Duration::from_micros(timeout))
    }

    fn expire_idle_at(
        &mut self,
        cx: &Cx,
        now: Instant,
    ) -> Result<bool, NativeQuicUdpConnectionError> {
        if self.idle_deadline().is_none_or(|deadline| deadline > now) {
            return Ok(false);
        }
        // RFC 9000 section 10.1: idle expiry discards connection state without
        // a wire close. In particular, no retained datagram, final handshake
        // flight or recovery probe may escape after the owner expires.
        self.connection.inner_mut().close_immediately(cx, 0)?;
        self.pending_outgoing.clear();
        self.final_handshake_flight.clear();
        self.early_one_rtt_packets.clear();
        self.local_close = None;
        Ok(true)
    }

    /// The receive wait: `requested`, cut short by the idle deadline and, when
    /// `loss_timer` is set, by the loss timer this drive services on wake.
    ///
    /// The ACK-only drive passes `loss_timer: false`. It never services the
    /// loss timer, so an overdue probe must not cut its wait to zero: a zero
    /// wait returns without reading the socket, and an owner that was not
    /// scheduled past its PTO could then never learn the ACKs already queued
    /// for it.
    fn receive_wait_duration(
        &mut self,
        cx: &Cx,
        requested: Duration,
        loss_timer: bool,
    ) -> Result<Duration, NativeQuicUdpConnectionError> {
        let now = Instant::now();
        let now_micros = self.instant_micros(now);
        let deadline = match self.connection.inner().state() {
            QuicConnectionState::Draining => {
                self.connection.inner().transport().drain_deadline_micros()
            }
            // Preserve caller-driven idle pacing after expiry. Returning zero
            // forever would turn an existing drive loop into a busy loop.
            QuicConnectionState::Closed => return Ok(requested),
            _ if !loss_timer => None,
            _ => {
                let connection = self.connection.inner();
                connection
                    .pto_deadline_micros(cx, now_micros)?
                    .into_iter()
                    .chain(connection.path_deadline_micros())
                    .min()
            }
        };
        let recovery_wait = deadline.map(|deadline_micros| {
            Duration::from_micros(deadline_micros.saturating_sub(now_micros))
        });
        let idle_wait = self
            .idle_deadline()
            .map(|deadline| deadline.saturating_duration_since(now));
        Ok([Some(requested), recovery_wait, idle_wait]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(requested))
    }

    fn service_due_loss_timer(&mut self, cx: &Cx) -> Result<(), NativeQuicUdpConnectionError> {
        let now = Instant::now();
        if self.expire_idle_at(cx, now)? {
            return Ok(());
        }
        let now_micros = self.instant_micros(now);
        if matches!(
            self.connection.inner().state(),
            QuicConnectionState::Draining | QuicConnectionState::Closed
        ) {
            self.connection.inner_mut().poll(cx, now_micros)?;
            return Ok(());
        }
        self.connection.inner_mut().on_path_deadline(cx, now_micros);
        let Some(deadline) = self
            .connection
            .inner_mut()
            .pto_deadline_micros(cx, now_micros)?
        else {
            return Ok(());
        };
        if deadline <= now_micros {
            self.connection
                .inner_mut()
                .on_managed_probe_timeout(cx, now_micros)?;
        }
        Ok(())
    }
}

/// Connection configuration after the authenticated transport parameters of
/// both endpoints have been applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundTransportParameters {
    /// Stream counts and the DATAGRAM cap, each the smaller of the configured
    /// value and the negotiated one, and the connection-level limits exactly as
    /// the endpoint that receives has advertised them.
    config: NativeQuicConnectionConfig,
    /// Per-type initial send windows: the peer's `initial_max_stream_data_*`
    /// values (RFC 9000 §18.2). `config.send_window` bounds the bytes queued
    /// here, not the credit.
    send_windows: StreamWindows,
    /// Per-type initial receive windows: this endpoint's
    /// `initial_max_stream_data_*` values. A peer may use all of what was
    /// advertised (RFC 9000 §4.1), whatever `config.recv_window` says.
    recv_windows: StreamWindows,
}

fn peer_source_cid_mismatch() -> NativeQuicUdpConnectionError {
    NativeQuicUdpConnectionError::TransportParameters(
        "peer initial_source_connection_id does not match authenticated peer CID".into(),
    )
}

/// The server's stateless_reset_token (RFC 9000 section 18.2). Only a server
/// may send one, so a server reads none.
fn peer_reset_token(
    role: StreamRole,
    peer_parameters: &TransportParameters,
) -> Result<Option<[u8; STATELESS_RESET_TOKEN_LEN]>, NativeQuicUdpConnectionError> {
    peer_parameters
        .unknown
        .iter()
        .find(|parameter| role == StreamRole::Client && parameter.id == 0x02)
        .map(|parameter| {
            parameter.value.as_slice().try_into().map_err(|_| {
                NativeQuicUdpConnectionError::TransportParameters(format!(
                    "peer stateless_reset_token has {} bytes, not {STATELESS_RESET_TOKEN_LEN}",
                    parameter.value.len()
                ))
            })
        })
        .transpose()
}

/// Say so when this endpoint has advertised a larger receive window than it is
/// configured for. The peer may use what it was told, so the advertised value
/// holds, and more can arrive than the configuration suggests.
fn warn_of_wider_advertisement(
    config: &NativeQuicConnectionConfig,
    advertised: &TransportParameters,
) {
    let stream = [
        advertised.initial_max_stream_data_bidi_local,
        advertised.initial_max_stream_data_bidi_remote,
        advertised.initial_max_stream_data_uni,
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(0);
    let connection = advertised.initial_max_data.unwrap_or(0);
    if stream > config.recv_window || connection > config.connection_recv_limit {
        warn!(
            advertised_stream_window = stream,
            configured_stream_window = config.recv_window,
            advertised_connection_window = connection,
            configured_connection_window = config.connection_recv_limit,
            "QUIC transport parameters advertise a larger receive window than configured; the advertised one holds"
        );
    }
}

/// Bind both endpoints' transport parameters onto the connection configuration.
///
/// Stream windows are kept per stream type. A locally opened bidirectional
/// stream sends against the peer's `initial_max_stream_data_bidi_remote` and
/// receives against the local `initial_max_stream_data_bidi_local`; a
/// peer-opened bidirectional stream uses the mirrored pair; unidirectional
/// streams use `initial_max_stream_data_uni` on their data-carrying side. A
/// parameter an endpoint omits is zero for that type only, so a peer that does
/// not advertise a unidirectional window still gets its full bidirectional
/// windows.
fn bind_transport_parameters(
    mut config: NativeQuicConnectionConfig,
    local: &TransportParameters,
    peer: &TransportParameters,
) -> BoundTransportParameters {
    config.max_local_bidi = config
        .max_local_bidi
        .min(peer.initial_max_streams_bidi.unwrap_or(0));
    config.max_local_uni = config
        .max_local_uni
        .min(peer.initial_max_streams_uni.unwrap_or(0));
    // RFC 9000 §4.1: the sender's initial stream and connection send limits
    // are owned by the peer's advertised transport parameters. Clamping them
    // below what the peer advertised deadlocks against standards-based peers
    // (such as quinn) that wait until their advertised window is partially
    // consumed before issuing MAX_DATA / MAX_STREAM_DATA updates.
    config.connection_send_limit = peer.initial_max_data.unwrap_or(0);
    // The same rule binds this endpoint: a smaller limit than the advertised
    // one closes the connection on a peer that keeps to what it was told.
    config.connection_recv_limit = local.initial_max_data.unwrap_or(0);

    let send_windows = StreamWindows {
        local_bidi: peer.initial_max_stream_data_bidi_remote.unwrap_or(0),
        remote_bidi: peer.initial_max_stream_data_bidi_local.unwrap_or(0),
        uni: peer.initial_max_stream_data_uni.unwrap_or(0),
    };
    let recv_windows = StreamWindows {
        local_bidi: local.initial_max_stream_data_bidi_local.unwrap_or(0),
        remote_bidi: local.initial_max_stream_data_bidi_remote.unwrap_or(0),
        uni: local.initial_max_stream_data_uni.unwrap_or(0),
    };
    BoundTransportParameters {
        config,
        send_windows,
        recv_windows,
    }
}

#[cfg(test)]
#[path = "udp_connection_inline_tests.rs"]
mod tests;
