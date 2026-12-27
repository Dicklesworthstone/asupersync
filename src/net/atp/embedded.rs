//! Experimental: not used by the runtime. Contract: `asupersync-fos-ucr-23-gcl`.
//!
//! ATP transfers that a host service embeds in its own QUIC connections (UCR-23).
//!
//! [`EmbeddedAtpEndpoint`] holds the transfers of one caller and charges all of
//! them to that caller's budget. It owns no socket, starts no task and runs only
//! while the caller drives it: with [`EmbeddedAtpEndpoint::drive`] for one
//! [`QuicConnection`], or with `drive_managed` for all connections of a
//! `ManagedQuicEndpoint` (feature `tls`).
//!
//! # Transport
//!
//! Transfers run on the streams of an established QUIC connection. Repair of
//! lost packets, congestion control, encryption and the identity of the peer
//! come from that connection. One connection carries ATP transfers only: this
//! module consumes the readiness of every stream on it.
//!
//! - Each side opens one unidirectional stream and sends a hello with its
//!   [`ProtocolVersionRange`] and a fresh nonce. No transfer starts, and none is
//!   accepted, before both sides agree on a version.
//! - Each transfer has a bidirectional stream of its own. The sender writes a
//!   signed manifest, the payload and FIN. The receiver answers with an
//!   acknowledgement or a refusal, and FIN.
//! - The signature covers the receiver's nonce and the stream, so a recorded
//!   manifest is worth nothing on another stream or connection.
//!
//! # Limits
//!
//! - The largest transfer follows from the caller's memory budget
//!   ([`CallerTransferBudget::max_accepted_transfer_bytes`]). Every transfer is
//!   checked against the budget and the [`PeerGrant`] before memory is
//!   allocated for it, in both directions. One peer cannot use up another
//!   peer's grant.
//! - A transfer ends with exactly one [`TransferTerminalOutcome`], at the latest
//!   at its deadline. Its capacity comes back when the caller retires it, not
//!   before.
//! - The budget counts payloads and the caller's fixed overhead. It does not
//!   count what QUIC itself holds: receive windows, and sent payload whose
//!   packets the peer has not acknowledged yet.
//! - QUIC keeps a small record of every stream until the connection ends, so
//!   each direction ends after [`MAX_TRANSFERS_PER_CONNECTION`] transfers and
//!   needs a new connection then.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::bytes::Bytes;
use crate::cx::Cx;
use crate::net::quic_core::ConnectionId;
#[cfg(feature = "tls")]
use crate::net::quic_native::{ConnectionRouterError, ManagedQuicEndpoint};
use crate::net::quic_native::{
    ManagedEndpointError, NativeQuicConnectionError, QuicConnection, QuicConnectionState,
    QuicStreamError, StreamDirection, StreamId, StreamTableError,
};
use crate::tracing_compat::debug;
use crate::types::Time;

type HmacSha256 = Hmac<Sha256>;

/// Default embedded ATP protocol version (`v1`).
pub const ATP_EMBEDDED_PROTOCOL_V1: u32 = 1;
/// Largest value of [`CallerTransferBudget::max_chunk_payload_bytes`].
pub const MAX_EMBEDDED_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum signature bytes allowed on the wire.
pub const MAX_SIGNATURE_BYTES: usize = 128;
/// Transfers that one connection carries in each direction.
pub const MAX_TRANSFERS_PER_CONNECTION: u64 = 4096;

const NONCE_BYTES: usize = 16;
const HELLO_MAGIC: [u8; 8] = *b"ATP-EMB\0";
/// Magic, lowest and highest version, nonce.
const HELLO_BYTES: usize = HELLO_MAGIC.len() + 4 + 4 + NONCE_BYTES;
/// Version, payload length, payload digest, signature length.
const MANIFEST_FIXED_BYTES: usize = 4 + 8 + 32 + 2;
const ANSWER_ACKNOWLEDGED: u8 = 1;
const ANSWER_REFUSED: u8 = 2;
/// Tag, received length, digest of what was received.
const ACKNOWLEDGEMENT_BYTES: usize = 1 + 8 + 32;
/// Longest reason a refusal carries.
const MAX_REASON_BYTES: usize = 256;
const MAX_ANSWER_BYTES: usize = 1 + MAX_REASON_BYTES;

/// Application error codes in RESET_STREAM and STOP_SENDING.
const CODE_CANCELLED: u64 = 1;
const CODE_REFUSED: u64 = 2;
const CODE_PROTOCOL: u64 = 3;
const CODE_DEADLINE: u64 = 4;

/// Who drives transfers and retires them once they have ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementOwner {
    /// The caller drives every turn ([`EmbeddedAtpEndpoint::drive`]) and
    /// retires ended transfers with [`EmbeddedAtpEndpoint::retire_outbound`],
    /// [`EmbeddedAtpEndpoint::retire_inbound`] or
    /// [`EmbeddedAtpEndpoint::drain_retired`]. No background task exists, so no
    /// transfer can outlive the caller.
    CallerDriven,
}

/// Inclusive protocol version range supported by one side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolVersionRange {
    /// Minimum accepted protocol version.
    pub min_version: u32,
    /// Maximum accepted protocol version.
    pub max_version: u32,
}

impl Default for ProtocolVersionRange {
    fn default() -> Self {
        Self {
            min_version: ATP_EMBEDDED_PROTOCOL_V1,
            max_version: ATP_EMBEDDED_PROTOCOL_V1,
        }
    }
}

impl ProtocolVersionRange {
    /// Construct a validated inclusive version range.
    pub fn new(min_version: u32, max_version: u32) -> Result<Self, EmbeddedAtpError> {
        if min_version == 0 || min_version > max_version {
            return Err(EmbeddedAtpError::InvalidConfig(format!(
                "invalid protocol version range {min_version}..={max_version}"
            )));
        }
        Ok(Self {
            min_version,
            max_version,
        })
    }

    /// The highest version both sides support, or
    /// [`EmbeddedAtpError::VersionRefused`].
    pub fn negotiate(self, peer: Self) -> Result<u32, EmbeddedAtpError> {
        let low = self.min_version.max(peer.min_version);
        let high = self.max_version.min(peer.max_version);
        if low <= high {
            Ok(high)
        } else {
            Err(EmbeddedAtpError::VersionRefused { local: self, peer })
        }
    }
}

/// Caller-supplied budget for every transfer of an [`EmbeddedAtpEndpoint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerTransferBudget {
    /// Memory for all transfers that are active or not retired yet.
    pub total_memory_budget_bytes: usize,
    /// Fixed overhead charged for each admitted transfer.
    pub per_transfer_overhead_bytes: usize,
    /// Most chunks of admitted outbound transfers that may wait for QUIC to
    /// take them. A manifest counts as one chunk, an empty payload as another.
    pub max_send_queue_depth: usize,
    /// Most transfers, in both directions, that are active or not retired yet.
    pub max_concurrent_transfers: usize,
    /// Largest piece of a payload that is handed to QUIC at once.
    pub max_chunk_payload_bytes: usize,
}

impl CallerTransferBudget {
    /// Validate the caller budget before constructing an endpoint.
    pub fn validate(&self) -> Result<(), EmbeddedAtpError> {
        if self.total_memory_budget_bytes <= self.per_transfer_overhead_bytes {
            return Err(EmbeddedAtpError::InvalidConfig(
                "total_memory_budget_bytes must exceed per_transfer_overhead_bytes".to_owned(),
            ));
        }
        if self.max_send_queue_depth == 0 {
            return Err(EmbeddedAtpError::InvalidConfig(
                "max_send_queue_depth must be > 0".to_owned(),
            ));
        }
        if self.max_concurrent_transfers == 0 {
            return Err(EmbeddedAtpError::InvalidConfig(
                "max_concurrent_transfers must be > 0".to_owned(),
            ));
        }
        if self.max_chunk_payload_bytes == 0
            || self.max_chunk_payload_bytes > MAX_EMBEDDED_CHUNK_BYTES
        {
            return Err(EmbeddedAtpError::InvalidConfig(format!(
                "max_chunk_payload_bytes must be in 1..={MAX_EMBEDDED_CHUNK_BYTES}"
            )));
        }
        Ok(())
    }

    /// Largest accepted payload: the memory budget less the overhead of one
    /// transfer.
    #[must_use]
    pub fn max_accepted_transfer_bytes(&self) -> usize {
        self.total_memory_budget_bytes
            .saturating_sub(self.per_transfer_overhead_bytes)
    }

    /// Bytes charged for an admitted transfer of `payload_bytes`.
    pub fn reservation_for_payload(&self, payload_bytes: usize) -> Option<usize> {
        payload_bytes.checked_add(self.per_transfer_overhead_bytes)
    }
}

/// Capacity of one peer, separate from that of every other peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerGrant {
    /// Maximum reserved bytes this peer may hold simultaneously.
    pub max_bytes: usize,
    /// Maximum active + unretired transfers this peer may hold simultaneously.
    pub max_inflight_transfers: usize,
}

impl PeerGrant {
    /// Validate a peer grant.
    pub fn validate(self) -> Result<(), EmbeddedAtpError> {
        if self.max_bytes == 0 || self.max_inflight_transfers == 0 {
            return Err(EmbeddedAtpError::InvalidConfig(
                "peer grant max_bytes and max_inflight_transfers must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// The caller's name for a peer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct EmbeddedPeerId(pub u32);

/// A transfer that this endpoint sends.
///
/// Numbers are local to one [`EmbeddedAtpEndpoint`] and never used twice, not
/// even after a peer was removed and registered again.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct OutboundTransferId {
    peer: EmbeddedPeerId,
    number: u64,
}

/// A transfer that this endpoint receives.
///
/// Numbers are local to one [`EmbeddedAtpEndpoint`] and never used twice. The
/// sender knows the transfer under a number of its own; the QUIC stream
/// ([`CompletedInboundTransfer::stream_id`]) is the name both sides share.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct InboundTransferId {
    peer: EmbeddedPeerId,
    number: u64,
}

macro_rules! transfer_id_accessors {
    ($($name:ident),+) => {$(
        impl $name {
            /// The peer on the other side.
            #[must_use]
            pub const fn peer(self) -> EmbeddedPeerId {
                self.peer
            }

            /// The number, for logs.
            #[must_use]
            pub const fn number(self) -> u64 {
                self.number
            }
        }
    )+};
}

transfer_id_accessors!(OutboundTransferId, InboundTransferId);

/// A transfer in either direction.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub enum EmbeddedTransferId {
    /// Sent by this endpoint.
    Outbound(OutboundTransferId),
    /// Received by this endpoint.
    Inbound(InboundTransferId),
}

impl fmt::Display for EmbeddedTransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outbound(id) => write!(f, "outbound {} to peer {}", id.number, id.peer.0),
            Self::Inbound(id) => write!(f, "inbound {} from peer {}", id.number, id.peer.0),
        }
    }
}

/// What an [`ExternalTransferSigner`] signs or verifies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferSignatureRequest {
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Random value that the receiver drew for this connection.
    pub receiver_nonce: [u8; NONCE_BYTES],
    /// QUIC stream that carries the transfer.
    pub stream_id: u64,
    /// Exact payload byte length.
    pub payload_len: u64,
    /// SHA-256 digest of the transfer payload.
    pub payload_sha256: [u8; 32],
}

impl TransferSignatureRequest {
    /// The bytes to sign. Every field has a fixed length.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        const CONTEXT: &[u8] = b"atp-embedded-manifest-v1";
        let mut out = Vec::with_capacity(CONTEXT.len() + 4 + NONCE_BYTES + 8 + 8 + 32);
        out.extend_from_slice(CONTEXT);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.receiver_nonce);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        out
    }
}

/// Errors produced by an [`ExternalTransferSigner`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignerError {
    /// Signer explicitly declined to authorize the transfer.
    Declined(String),
    /// Provided signature failed verification.
    InvalidSignature(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declined(reason) => write!(f, "external signer declined transfer: {reason}"),
            Self::InvalidSignature(reason) => write!(f, "manifest signature invalid: {reason}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// Signs outbound manifests and verifies inbound ones.
///
/// Both calls run inside a turn of the caller.
pub trait ExternalTransferSigner {
    /// Stable identifier describing this signer instance.
    fn signer_id(&self) -> &str;

    /// Sign a transfer, or decline it. At most [`MAX_SIGNATURE_BYTES`] bytes.
    fn sign_manifest(&self, request: &TransferSignatureRequest) -> Result<Vec<u8>, SignerError>;

    /// Verify a peer's signature. Nothing is reserved for the transfer before.
    fn verify_manifest(
        &self,
        request: &TransferSignatureRequest,
        signature: &[u8],
    ) -> Result<(), SignerError>;
}

/// Reference HMAC-SHA256 [`ExternalTransferSigner`]. `Debug` hides the key.
pub struct HmacManifestSigner {
    id: String,
    key: [u8; 32],
    decline_all: bool,
    max_signed_payload_bytes: Option<u64>,
}

impl fmt::Debug for HmacManifestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacManifestSigner")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .field("decline_all", &self.decline_all)
            .field("max_signed_payload_bytes", &self.max_signed_payload_bytes)
            .finish()
    }
}

impl HmacManifestSigner {
    /// Construct a new HMAC-SHA256 manifest signer.
    #[must_use]
    pub fn new(id: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            id: id.into(),
            key,
            decline_all: false,
            max_signed_payload_bytes: None,
        }
    }

    /// Construct a signer that deterministically declines every signing request.
    #[must_use]
    pub fn declining(id: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            id: id.into(),
            key,
            decline_all: true,
            max_signed_payload_bytes: None,
        }
    }

    /// Configure a policy ceiling above which this signer declines manifests.
    #[must_use]
    pub fn with_max_signed_payload_bytes(mut self, max_bytes: u64) -> Self {
        self.max_signed_payload_bytes = Some(max_bytes);
        self
    }

    fn mac(&self, request: &TransferSignatureRequest) -> HmacSha256 {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("HMAC accepts 32-byte key");
        mac.update(&request.canonical_bytes());
        mac
    }
}

impl ExternalTransferSigner for HmacManifestSigner {
    fn signer_id(&self) -> &str {
        &self.id
    }

    fn sign_manifest(&self, request: &TransferSignatureRequest) -> Result<Vec<u8>, SignerError> {
        if self.decline_all {
            return Err(SignerError::Declined(
                "signer policy declined authorization".to_owned(),
            ));
        }
        if let Some(limit) = self.max_signed_payload_bytes
            && request.payload_len > limit
        {
            return Err(SignerError::Declined(format!(
                "payload {} exceeds signer policy limit {}",
                request.payload_len, limit
            )));
        }
        Ok(self.mac(request).finalize().into_bytes().to_vec())
    }

    fn verify_manifest(
        &self,
        request: &TransferSignatureRequest,
        signature: &[u8],
    ) -> Result<(), SignerError> {
        self.mac(request)
            .verify_slice(signature)
            .map_err(|_| SignerError::InvalidSignature("HMAC verification failed".to_owned()))
    }
}

/// Errors from embedded ATP operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedAtpError {
    /// The `Cx` was cancelled. No state is lost; the turn can be repeated.
    Cancelled,
    /// Invalid configuration.
    InvalidConfig(String),
    /// Unknown or unregistered peer.
    UnknownPeer(EmbeddedPeerId),
    /// A peer with this id is registered already.
    DuplicatePeer(EmbeddedPeerId),
    /// Another registered peer has this connection.
    DuplicateConnection(ConnectionId),
    /// The two sides have no protocol version in common.
    VersionRefused {
        /// Local supported range.
        local: ProtocolVersionRange,
        /// Offered peer range.
        peer: ProtocolVersionRange,
    },
    /// The peer did not open with a valid hello.
    MalformedHello(EmbeddedPeerId),
    /// The peer's connection has ended. Remove the peer and register it with a
    /// new connection.
    ConnectionLost(EmbeddedPeerId),
    /// The connection has carried [`MAX_TRANSFERS_PER_CONNECTION`] transfers in
    /// this direction.
    ConnectionUsedUp(EmbeddedPeerId),
    /// Transfer payload exceeds the caller-derived maximum accepted size.
    ExceedsCallerCeiling {
        /// Requested payload bytes.
        payload_bytes: usize,
        /// Derived maximum accepted payload bytes.
        max_accepted_bytes: usize,
    },
    /// Transfer exceeds the target peer's isolated grant or available budget.
    BudgetExhausted {
        /// Required reservation bytes.
        required_bytes: usize,
        /// Currently available bytes.
        available_bytes: usize,
    },
    /// Too many chunks wait for QUIC to take them.
    SendQueueFull {
        /// Chunks this transfer needs.
        required_chunks: usize,
        /// Chunks that would still fit.
        available_chunks: usize,
    },
    /// Concurrent transfer slot cap reached (including unretired terminal slots).
    ConcurrentTransferLimitReached {
        /// Configured ceiling.
        limit: usize,
    },
    /// The managed QUIC endpoint refused the turn.
    Endpoint(ManagedEndpointError),
    /// Unknown transfer identifier, or a transfer that is retired already.
    UnknownTransfer(EmbeddedTransferId),
    /// Caller attempted to retire a transfer that has not reached a terminal state.
    TransferStillActive(EmbeddedTransferId),
    /// Endpoint has been shut down.
    ShutDown,
}

impl fmt::Display for EmbeddedAtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::InvalidConfig(msg) => write!(f, "invalid embedded ATP config: {msg}"),
            Self::UnknownPeer(peer) => write!(f, "unknown peer {}", peer.0),
            Self::DuplicatePeer(peer) => write!(f, "duplicate peer {}", peer.0),
            Self::DuplicateConnection(id) => {
                write!(f, "connection {id:?} belongs to another registered peer")
            }
            Self::VersionRefused { local, peer } => write!(
                f,
                "protocol version refused: local {}..={}, peer {}..={}",
                local.min_version, local.max_version, peer.min_version, peer.max_version
            ),
            Self::MalformedHello(peer) => {
                write!(f, "peer {} did not send a valid embedded ATP hello", peer.0)
            }
            Self::ConnectionLost(peer) => {
                write!(f, "the connection of peer {} has ended", peer.0)
            }
            Self::ConnectionUsedUp(peer) => write!(
                f,
                "the connection of peer {} has carried {MAX_TRANSFERS_PER_CONNECTION} transfers",
                peer.0
            ),
            Self::ExceedsCallerCeiling {
                payload_bytes,
                max_accepted_bytes,
            } => write!(
                f,
                "transfer size {payload_bytes} exceeds caller-derived ceiling {max_accepted_bytes}"
            ),
            Self::BudgetExhausted {
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "caller or peer budget exhausted: need {required_bytes} bytes, have {available_bytes}"
            ),
            Self::SendQueueFull {
                required_chunks,
                available_chunks,
            } => write!(
                f,
                "bounded send queue full: need {required_chunks} chunks, have {available_chunks}"
            ),
            Self::ConcurrentTransferLimitReached { limit } => {
                write!(f, "concurrent transfer limit {limit} reached")
            }
            Self::Endpoint(err) => write!(f, "managed QUIC endpoint error: {err}"),
            Self::UnknownTransfer(id) => write!(f, "unknown transfer: {id}"),
            Self::TransferStillActive(id) => {
                write!(f, "transfer is still active and cannot be retired: {id}")
            }
            Self::ShutDown => write!(f, "embedded ATP endpoint is shut down"),
        }
    }
}

impl std::error::Error for EmbeddedAtpError {}

/// What a transfer was waiting for when its deadline passed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferPhase {
    /// The hello of the peer.
    PeerHello,
    /// Permission from the peer to open another stream.
    StreamCredit,
    /// Payload: QUIC taking more of it, or more of it arriving.
    Payload,
    /// The receiver's answer.
    Answer,
}

impl fmt::Display for TransferPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PeerHello => "the peer's hello",
            Self::StreamCredit => "stream credit from the peer",
            Self::Payload => "payload",
            Self::Answer => "the receiver's answer",
        })
    }
}

/// The one way in which an admitted transfer ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferTerminalOutcome {
    /// The receiver holds the whole payload and its digest is right.
    Completed {
        /// Verified payload byte count.
        bytes_transferred: u64,
        /// Verified SHA-256 digest of the payload.
        payload_sha256: [u8; 32],
    },
    /// External signer declined to authorize the manifest after slot reservation.
    DeclinedBySigner {
        /// Human-readable refusal reason.
        reason: String,
    },
    /// The caller, or the sender of an inbound transfer, cancelled it.
    Cancelled {
        /// Cancellation reason.
        reason: String,
    },
    /// Caller dropped its [`TransferCompletionHandle`] before completion.
    DroppedCompletion {
        /// Reason for dropped completion retirement.
        reason: String,
    },
    /// The receiver refused the transfer.
    RejectedByPeer {
        /// The receiver's words.
        reason: String,
    },
    /// The deadline passed first.
    DeadlineExceeded {
        /// What was missing.
        waiting_for: TransferPhase,
    },
    /// The connection ended first.
    ConnectionLost {
        /// Why it ended.
        reason: String,
    },
    /// The peer broke the protocol, or what arrived is not what was announced.
    Failed {
        /// What was wrong.
        reason: String,
    },
}

/// Caller-held completion handle for an admitted outbound transfer.
///
/// A dropped handle ends a transfer that is still active: the next turn gives
/// it the outcome [`TransferTerminalOutcome::DroppedCompletion`]. The capacity
/// stays reserved until the transfer is retired.
#[derive(Debug)]
pub struct TransferCompletionHandle {
    transfer_id: OutboundTransferId,
    dropped_flag: Arc<AtomicBool>,
    disarmed: bool,
}

impl TransferCompletionHandle {
    /// Transfer identifier owned by this handle.
    #[must_use]
    pub fn transfer_id(&self) -> OutboundTransferId {
        self.transfer_id
    }

    /// Target peer identifier.
    #[must_use]
    pub fn peer_id(&self) -> EmbeddedPeerId {
        self.transfer_id.peer
    }

    /// Let the transfer run on without this handle.
    pub fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for TransferCompletionHandle {
    fn drop(&mut self) {
        if !self.disarmed {
            self.dropped_flag.store(true, Ordering::Release);
        }
    }
}

/// Use of the caller's budget at one moment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EndpointBudgetSnapshot {
    /// Total caller-supplied memory budget.
    pub total_budget_bytes: usize,
    /// Derived maximum accepted single-transfer payload size.
    pub max_accepted_transfer_bytes: usize,
    /// Currently reserved bytes (active + awaiting explicit retirement).
    pub reserved_bytes: usize,
    /// Currently available bytes for new admissions.
    pub available_bytes: usize,
    /// Bytes held specifically by terminal transfers waiting for retirement.
    pub pending_retirement_bytes: usize,
    /// Active (non-terminal) admitted transfers.
    pub active_transfers: usize,
    /// Terminal transfers awaiting explicit caller retirement.
    pub pending_retirement_transfers: usize,
    /// Chunks that wait for QUIC to take them.
    pub queued_chunks: usize,
    /// Chunks that may still be queued.
    pub available_chunks: usize,
}

/// Use of one peer's grant at one moment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerBudgetSnapshot {
    /// Peer's configured byte ceiling.
    pub grant_max_bytes: usize,
    /// Peer's configured inflight transfer ceiling.
    pub grant_max_inflight: usize,
    /// Peer's currently reserved bytes (active + unretired).
    pub reserved_bytes: usize,
    /// Peer's currently held transfer slots (active + unretired).
    pub inflight_transfers: usize,
    /// Negotiated protocol version; `None` before the peer's hello arrived.
    pub negotiated_version: Option<u32>,
}

/// What one turn did.
///
/// An outcome is also kept with its transfer until the caller retires it, so
/// ignoring this report loses nothing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DriveTurnReport {
    /// Payload bytes handed to QUIC.
    pub payload_bytes_sent: usize,
    /// Payload bytes received.
    pub payload_bytes_received: usize,
    /// Transfers that ended in this turn.
    pub newly_terminal: Vec<EmbeddedTransferId>,
    /// Transfers of the peer that were refused before anything was reserved.
    pub refused_inbound: usize,
    /// Peers whose connection has ended. See [`EmbeddedAtpEndpoint::remove_peer`].
    pub lost_peers: Vec<EmbeddedPeerId>,
}

impl DriveTurnReport {
    #[cfg(feature = "tls")]
    fn absorb(&mut self, other: Self) {
        self.payload_bytes_sent += other.payload_bytes_sent;
        self.payload_bytes_received += other.payload_bytes_received;
        self.newly_terminal.extend(other.newly_terminal);
        self.refused_inbound += other.refused_inbound;
        self.lost_peers.extend(other.lost_peers);
    }
}

/// A received payload whose length, digest and signature were verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedInboundTransfer {
    /// Transfer identifier.
    pub transfer_id: InboundTransferId,
    /// QUIC stream that carried the transfer, on both sides.
    pub stream_id: StreamId,
    /// Verified payload bytes.
    pub payload: Vec<u8>,
    /// Verified payload SHA-256 digest.
    pub payload_sha256: [u8; 32],
}

/// A transfer whose capacity has come back to the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetiredTransfer {
    /// Transfer identifier.
    pub transfer_id: EmbeddedTransferId,
    /// How the transfer ended.
    pub outcome: TransferTerminalOutcome,
    /// The payload, if the transfer was received and nobody took it before.
    pub unclaimed: Option<CompletedInboundTransfer>,
}

/// First message of each side on a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Hello {
    versions: ProtocolVersionRange,
    nonce: [u8; NONCE_BYTES],
}

impl Hello {
    fn encode(self) -> Bytes {
        let mut out = Vec::with_capacity(HELLO_BYTES);
        out.extend_from_slice(&HELLO_MAGIC);
        out.extend_from_slice(&self.versions.min_version.to_be_bytes());
        out.extend_from_slice(&self.versions.max_version.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        Bytes::from(out)
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let (magic, rest) = raw.split_first_chunk::<8>()?;
        let (min_version, rest) = rest.split_first_chunk::<4>()?;
        let (max_version, rest) = rest.split_first_chunk::<4>()?;
        let nonce: [u8; NONCE_BYTES] = rest.try_into().ok()?;
        if *magic != HELLO_MAGIC {
            return None;
        }
        let versions = ProtocolVersionRange::new(
            u32::from_be_bytes(*min_version),
            u32::from_be_bytes(*max_version),
        )
        .ok()?;
        Some(Self { versions, nonce })
    }
}

/// Head of a transfer, in front of its payload.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Manifest {
    version: u32,
    payload_len: u64,
    payload_sha256: [u8; 32],
    signature: Vec<u8>,
}

impl Manifest {
    /// `None` when the signature is too long for the wire.
    fn encode(&self) -> Option<Bytes> {
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return None;
        }
        let signature_len = u16::try_from(self.signature.len()).ok()?;
        let mut out = Vec::with_capacity(MANIFEST_FIXED_BYTES + self.signature.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        out.extend_from_slice(&signature_len.to_be_bytes());
        out.extend_from_slice(&self.signature);
        Some(Bytes::from(out))
    }

    /// Bytes still missing after `head`; zero when it is complete. `None` when
    /// it announces a signature that is too long.
    fn missing(head: &[u8]) -> Option<usize> {
        if head.len() < MANIFEST_FIXED_BYTES {
            return Some(MANIFEST_FIXED_BYTES - head.len());
        }
        let signature_len = usize::from(u16::from_be_bytes([
            head[MANIFEST_FIXED_BYTES - 2],
            head[MANIFEST_FIXED_BYTES - 1],
        ]));
        (signature_len <= MAX_SIGNATURE_BYTES)
            .then(|| (MANIFEST_FIXED_BYTES + signature_len).saturating_sub(head.len()))
    }

    /// Decode a head that [`Self::missing`] called complete.
    fn decode(head: &[u8]) -> Option<Self> {
        let (version, rest) = head.split_first_chunk::<4>()?;
        let (payload_len, rest) = rest.split_first_chunk::<8>()?;
        let (payload_sha256, rest) = rest.split_first_chunk::<32>()?;
        let (_, signature) = rest.split_first_chunk::<2>()?;
        Some(Self {
            version: u32::from_be_bytes(*version),
            payload_len: u64::from_be_bytes(*payload_len),
            payload_sha256: *payload_sha256,
            signature: signature.to_vec(),
        })
    }
}

/// The receiver's last word on a transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Answer {
    Acknowledged {
        received_bytes: u64,
        received_sha256: [u8; 32],
    },
    Refused {
        reason: String,
    },
}

impl Answer {
    fn refused(reason: impl Into<String>) -> Self {
        Self::Refused {
            reason: reason.into(),
        }
    }

    fn encode(&self) -> Bytes {
        match self {
            Self::Acknowledged {
                received_bytes,
                received_sha256,
            } => {
                let mut out = Vec::with_capacity(ACKNOWLEDGEMENT_BYTES);
                out.push(ANSWER_ACKNOWLEDGED);
                out.extend_from_slice(&received_bytes.to_be_bytes());
                out.extend_from_slice(received_sha256);
                Bytes::from(out)
            }
            Self::Refused { reason } => {
                let mut end = reason.len().min(MAX_REASON_BYTES);
                while !reason.is_char_boundary(end) {
                    end -= 1;
                }
                let mut out = Vec::with_capacity(1 + end);
                out.push(ANSWER_REFUSED);
                out.extend_from_slice(&reason.as_bytes()[..end]);
                Bytes::from(out)
            }
        }
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let (&tag, body) = raw.split_first()?;
        match tag {
            ANSWER_ACKNOWLEDGED => {
                let (received_bytes, digest) = body.split_first_chunk::<8>()?;
                Some(Self::Acknowledged {
                    received_bytes: u64::from_be_bytes(*received_bytes),
                    received_sha256: digest.try_into().ok()?,
                })
            }
            ANSWER_REFUSED if body.len() <= MAX_REASON_BYTES => Some(Self::Refused {
                // The peer's text ends up in the caller's logs.
                reason: String::from_utf8_lossy(body)
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect(),
            }),
            _ => None,
        }
    }
}

/// Bytes and slots of all peers together.
#[derive(Debug, Default)]
struct Ledger {
    reserved_bytes: usize,
    transfers: usize,
}

struct OutboundTransfer {
    reserved_bytes: usize,
    deadline: Time,
    dropped_flag: Arc<AtomicBool>,
    payload: Bytes,
    payload_sha256: [u8; 32],
    /// `None` until the peer's hello is in and it grants a stream.
    stream: Option<StreamId>,
    /// Manifest that QUIC has not taken yet.
    head: Bytes,
    /// Payload bytes that QUIC has taken.
    sent: usize,
    /// QUIC has the whole payload and FIN, or the peer wants no more of it.
    send_done: bool,
    answer: Vec<u8>,
    outcome: Option<TransferTerminalOutcome>,
}

impl OutboundTransfer {
    /// Chunks that QUIC still has to take.
    fn queued_chunks(&self, chunk_bytes: usize) -> usize {
        if self.outcome.is_some() || self.send_done {
            return 0;
        }
        let manifest = usize::from(self.stream.is_none() || !self.head.is_empty());
        manifest + chunks(self.payload.len() - self.sent, chunk_bytes)
    }

    fn waiting_for(&self, remote: &Remote) -> TransferPhase {
        match (self.stream, remote) {
            (None, Remote::Ready { .. }) => TransferPhase::StreamCredit,
            (None, _) => TransferPhase::PeerHello,
            (Some(_), _) if self.send_done => TransferPhase::Answer,
            (Some(_), _) => TransferPhase::Payload,
        }
    }
}

/// Chunks of a payload. An empty one still needs a write for its FIN.
fn chunks(payload_bytes: usize, chunk_bytes: usize) -> usize {
    payload_bytes.div_ceil(chunk_bytes).max(1)
}

struct InboundTransfer {
    reserved_bytes: usize,
    deadline: Time,
    stream: StreamId,
    expected_len: usize,
    expected_sha256: [u8; 32],
    digest: Sha256,
    /// `None` once the caller took it, or the transfer failed.
    payload: Option<Vec<u8>>,
    outcome: Option<TransferTerminalOutcome>,
}

/// A stream of the peer whose manifest is not complete yet. Nothing is
/// reserved for it: at most [`MANIFEST_FIXED_BYTES`] plus a signature are held.
struct PendingInbound {
    head: Vec<u8>,
    deadline: Time,
}

/// A manifest that passed every check, and the memory for its payload.
struct Admission {
    expected_len: usize,
    expected_sha256: [u8; 32],
    reserved_bytes: usize,
    payload: Vec<u8>,
}

/// How one stream is to be brought to its end.
struct StreamEnd {
    code: u64,
    /// The peer may still be sending.
    stop: bool,
    /// Last bytes to write; without them the send side is reset.
    answer: Option<Bytes>,
}

enum Remote {
    /// Bytes of the hello that have arrived.
    Expected(Vec<u8>),
    Ready {
        version: u32,
        nonce: [u8; NONCE_BYTES],
    },
    Refused(EmbeddedAtpError),
}

/// State that belongs to one connection and ends with it.
struct Session {
    nonce: [u8; NONCE_BYTES],
    /// This side's hello.
    hello_out: Option<StreamId>,
    hello_sent: bool,
    /// The peer's hello.
    hello_stream: Option<StreamId>,
    remote: Remote,
    lost: bool,
    /// Streams with something to read, and the code if the peer reset them.
    ready: BTreeMap<StreamId, Option<u64>>,
    pending: BTreeMap<StreamId, PendingInbound>,
    inbound_streams: BTreeMap<StreamId, u64>,
    outbound_streams: BTreeMap<StreamId, u64>,
    ending: BTreeMap<StreamId, StreamEnd>,
    /// Streams of the peer that are over on both sides.
    finished: BTreeSet<StreamId>,
    outbound_started: u64,
    /// Bytes the peer may have in flight on the whole connection.
    receive_window: Option<u64>,
    /// Bytes read since the peer last got credit for them.
    unreported_bytes: u64,
}

impl Session {
    fn new(nonce: [u8; NONCE_BYTES]) -> Self {
        Self {
            nonce,
            hello_out: None,
            hello_sent: false,
            hello_stream: None,
            remote: Remote::Expected(Vec::new()),
            lost: false,
            ready: BTreeMap::new(),
            pending: BTreeMap::new(),
            inbound_streams: BTreeMap::new(),
            outbound_streams: BTreeMap::new(),
            ending: BTreeMap::new(),
            finished: BTreeSet::new(),
            outbound_started: 0,
            receive_window: None,
            unreported_bytes: 0,
        }
    }

    /// Refuse a stream of the peer: stop it, and say why.
    fn refuse(&mut self, stream: StreamId, code: u64, reason: impl Into<String>) {
        self.pending.remove(&stream);
        self.ready.remove(&stream);
        self.ending.insert(
            stream,
            StreamEnd {
                code,
                stop: true,
                answer: Some(Answer::refused(reason).encode()),
            },
        );
    }
}

struct Peer {
    id: EmbeddedPeerId,
    connection_id: ConnectionId,
    grant: PeerGrant,
    reserved_bytes: usize,
    transfers: usize,
    outbound: BTreeMap<u64, OutboundTransfer>,
    inbound: BTreeMap<u64, InboundTransfer>,
    session: Session,
}

impl Peer {
    /// Bytes to reserve for a payload, if the budget and the grant allow it.
    fn check_admission(
        &self,
        budget: &CallerTransferBudget,
        ledger: &Ledger,
        payload_bytes: usize,
    ) -> Result<usize, EmbeddedAtpError> {
        let max_accepted_bytes = budget.max_accepted_transfer_bytes();
        let required_bytes = budget
            .reservation_for_payload(payload_bytes)
            .filter(|_| payload_bytes <= max_accepted_bytes)
            .ok_or(EmbeddedAtpError::ExceedsCallerCeiling {
                payload_bytes,
                max_accepted_bytes,
            })?;
        for (held, limit) in [
            (ledger.transfers, budget.max_concurrent_transfers),
            (self.transfers, self.grant.max_inflight_transfers),
        ] {
            if held >= limit {
                return Err(EmbeddedAtpError::ConcurrentTransferLimitReached { limit });
            }
        }
        for (reserved, limit) in [
            (ledger.reserved_bytes, budget.total_memory_budget_bytes),
            (self.reserved_bytes, self.grant.max_bytes),
        ] {
            let available_bytes = limit.saturating_sub(reserved);
            if required_bytes > available_bytes {
                return Err(EmbeddedAtpError::BudgetExhausted {
                    required_bytes,
                    available_bytes,
                });
            }
        }
        Ok(required_bytes)
    }

    fn reserve(&mut self, ledger: &mut Ledger, bytes: usize) {
        ledger.reserved_bytes += bytes;
        ledger.transfers += 1;
        self.reserved_bytes += bytes;
        self.transfers += 1;
    }

    fn release(&mut self, ledger: &mut Ledger, bytes: usize) {
        ledger.reserved_bytes -= bytes;
        ledger.transfers -= 1;
        self.reserved_bytes -= bytes;
        self.transfers -= 1;
    }

    /// Give an outbound transfer its outcome. Only the first one counts.
    fn finish_outbound(
        &mut self,
        number: u64,
        outcome: TransferTerminalOutcome,
        code: u64,
    ) -> Option<EmbeddedTransferId> {
        let transfer = self.outbound.get_mut(&number)?;
        if transfer.outcome.is_some() {
            return None;
        }
        if let Some(stream) = transfer.stream {
            self.session.outbound_streams.remove(&stream);
            self.session.ready.remove(&stream);
            // The answer ends the receiver's side, FIN ended this one.
            let answered = matches!(
                outcome,
                TransferTerminalOutcome::Completed { .. }
                    | TransferTerminalOutcome::RejectedByPeer { .. }
            );
            if !(answered && transfer.send_done) {
                self.session.ending.insert(
                    stream,
                    StreamEnd {
                        code,
                        stop: !answered,
                        answer: None,
                    },
                );
            }
        }
        debug!(
            peer = self.id.0,
            transfer = number,
            reserved_bytes = transfer.reserved_bytes,
            outcome = ?outcome,
            "embedded ATP: outbound transfer ended"
        );
        transfer.payload = Bytes::new();
        transfer.head = Bytes::new();
        transfer.outcome = Some(outcome);
        Some(EmbeddedTransferId::Outbound(OutboundTransferId {
            peer: self.id,
            number,
        }))
    }

    /// Give an inbound transfer its outcome. Only the first one counts.
    fn finish_inbound(
        &mut self,
        number: u64,
        outcome: TransferTerminalOutcome,
        end: Option<StreamEnd>,
    ) -> Option<EmbeddedTransferId> {
        let transfer = self.inbound.get_mut(&number)?;
        if transfer.outcome.is_some() {
            return None;
        }
        self.session.inbound_streams.remove(&transfer.stream);
        self.session.ready.remove(&transfer.stream);
        if let Some(end) = end {
            self.session.ending.insert(transfer.stream, end);
        }
        debug!(
            peer = self.id.0,
            transfer = number,
            reserved_bytes = transfer.reserved_bytes,
            outcome = ?outcome,
            "embedded ATP: inbound transfer ended"
        );
        if !matches!(outcome, TransferTerminalOutcome::Completed { .. }) {
            transfer.payload = None;
        }
        transfer.outcome = Some(outcome);
        Some(EmbeddedTransferId::Inbound(InboundTransferId {
            peer: self.id,
            number,
        }))
    }

    fn active_outbound(&self) -> Vec<u64> {
        self.outbound
            .iter()
            .filter(|(_, transfer)| transfer.outcome.is_none())
            .map(|(&number, _)| number)
            .collect()
    }

    fn active_inbound(&self) -> Vec<u64> {
        self.inbound
            .iter()
            .filter(|(_, transfer)| transfer.outcome.is_none())
            .map(|(&number, _)| number)
            .collect()
    }

    /// End every active transfer without touching a stream.
    fn finish_all(&mut self, outcome: &TransferTerminalOutcome) -> Vec<EmbeddedTransferId> {
        let mut ended = Vec::new();
        for number in self.active_outbound() {
            ended.extend(self.finish_outbound(number, outcome.clone(), CODE_CANCELLED));
        }
        for number in self.active_inbound() {
            ended.extend(self.finish_inbound(number, outcome.clone(), None));
        }
        ended
    }

    /// The connection is gone, and its streams with it.
    fn lose_connection(&mut self, reason: &str) -> Vec<EmbeddedTransferId> {
        let ended = self.finish_all(&TransferTerminalOutcome::ConnectionLost {
            reason: reason.to_owned(),
        });
        self.session.lost = true;
        self.session.ready.clear();
        self.session.pending.clear();
        self.session.ending.clear();
        ended
    }

    fn retire_outbound(
        &mut self,
        ledger: &mut Ledger,
        number: u64,
    ) -> Result<RetiredTransfer, EmbeddedAtpError> {
        let transfer_id = EmbeddedTransferId::Outbound(OutboundTransferId {
            peer: self.id,
            number,
        });
        let transfer = self
            .outbound
            .get_mut(&number)
            .ok_or(EmbeddedAtpError::UnknownTransfer(transfer_id))?;
        let outcome = transfer
            .outcome
            .take()
            .ok_or(EmbeddedAtpError::TransferStillActive(transfer_id))?;
        let reserved_bytes = transfer.reserved_bytes;
        self.outbound.remove(&number);
        self.release(ledger, reserved_bytes);
        Ok(RetiredTransfer {
            transfer_id,
            outcome,
            unclaimed: None,
        })
    }

    fn retire_inbound(
        &mut self,
        ledger: &mut Ledger,
        number: u64,
    ) -> Result<RetiredTransfer, EmbeddedAtpError> {
        let id = InboundTransferId {
            peer: self.id,
            number,
        };
        let transfer_id = EmbeddedTransferId::Inbound(id);
        let transfer = self
            .inbound
            .get(&number)
            .ok_or(EmbeddedAtpError::UnknownTransfer(transfer_id))?;
        if transfer.outcome.is_none() {
            return Err(EmbeddedAtpError::TransferStillActive(transfer_id));
        }
        let reserved_bytes = transfer.reserved_bytes;
        let unclaimed = self.take_completed(number);
        let outcome = self
            .inbound
            .remove(&number)
            .and_then(|transfer| transfer.outcome)
            .ok_or(EmbeddedAtpError::UnknownTransfer(transfer_id))?;
        self.release(ledger, reserved_bytes);
        Ok(RetiredTransfer {
            transfer_id,
            outcome,
            unclaimed,
        })
    }

    /// The payload of a completed transfer, once.
    fn take_completed(&mut self, number: u64) -> Option<CompletedInboundTransfer> {
        let transfer = self.inbound.get_mut(&number)?;
        // An active transfer still collects its payload.
        transfer.outcome.as_ref()?;
        Some(CompletedInboundTransfer {
            transfer_id: InboundTransferId {
                peer: self.id,
                number,
            },
            stream_id: transfer.stream,
            payload: transfer.payload.take()?,
            payload_sha256: transfer.expected_sha256,
        })
    }

    fn retire_ended(&mut self, ledger: &mut Ledger) -> Vec<RetiredTransfer> {
        let outbound: Vec<u64> = self
            .outbound
            .iter()
            .filter(|(_, transfer)| transfer.outcome.is_some())
            .map(|(&number, _)| number)
            .collect();
        let inbound: Vec<u64> = self
            .inbound
            .iter()
            .filter(|(_, transfer)| transfer.outcome.is_some())
            .map(|(&number, _)| number)
            .collect();
        let mut retired = Vec::with_capacity(outbound.len() + inbound.len());
        for number in outbound {
            retired.extend(self.retire_outbound(ledger, number));
        }
        for number in inbound {
            retired.extend(self.retire_inbound(ledger, number));
        }
        retired
    }
}

type ConnectionResult<T> = Result<T, NativeQuicConnectionError>;

/// Tell an error of one stream (`Ok(None)`) from one of the whole connection.
fn stream_result<T>(result: ConnectionResult<T>) -> ConnectionResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(NativeQuicConnectionError::Stream(_) | NativeQuicConnectionError::StreamTable(_)) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// One turn of one peer over its connection.
///
/// A call that fails because the `Cx` was cancelled leaves the state as it was
/// before that call: a stream stays in `ready` or `ending` until its work is
/// done, so the next turn takes it up again.
struct Turn<'a, S> {
    cx: &'a Cx,
    now: Time,
    signer: &'a S,
    versions: ProtocolVersionRange,
    budget: &'a CallerTransferBudget,
    transfer_timeout: Duration,
    ledger: &'a mut Ledger,
    next_number: &'a mut u64,
    peer: &'a mut Peer,
    connection: &'a mut QuicConnection,
    report: DriveTurnReport,
}

impl<S: ExternalTransferSigner> Turn<'_, S> {
    fn run(mut self) -> Result<DriveTurnReport, EmbeddedAtpError> {
        self.end_abandoned();
        self.end_expired();
        match self.connection.state() {
            QuicConnectionState::Draining | QuicConnectionState::Closed => {
                self.lose_connection("the connection was closed");
            }
            _ if !self.connection.can_send_app_data() => {}
            _ => match self.exchange() {
                Ok(()) => {}
                Err(NativeQuicConnectionError::Cancelled) => {
                    return Err(EmbeddedAtpError::Cancelled);
                }
                Err(error) => self.lose_connection(&error.to_string()),
            },
        }
        Ok(self.report)
    }

    fn exchange(&mut self) -> ConnectionResult<()> {
        self.send_hello()?;
        self.collect_ready()?;
        // The hello decides what happens to every other stream.
        self.read_streams(StreamDirection::Unidirectional)?;
        self.read_streams(StreamDirection::Bidirectional)?;
        // Cancelled payloads leave QUIC before new ones enter it.
        self.end_streams()?;
        self.open_streams()?;
        self.write_payloads()?;
        self.end_streams()?;
        self.renew_credit()
    }

    fn lose_connection(&mut self, reason: &str) {
        self.report
            .newly_terminal
            .extend(self.peer.lose_connection(reason));
        self.report.lost_peers.push(self.peer.id);
    }

    fn end_outbound(&mut self, number: u64, outcome: TransferTerminalOutcome, code: u64) {
        self.report
            .newly_terminal
            .extend(self.peer.finish_outbound(number, outcome, code));
    }

    fn fail_outbound(&mut self, number: u64, reason: impl Into<String>) {
        self.end_outbound(
            number,
            TransferTerminalOutcome::Failed {
                reason: reason.into(),
            },
            CODE_PROTOCOL,
        );
    }

    fn end_inbound(
        &mut self,
        number: u64,
        outcome: TransferTerminalOutcome,
        end: Option<StreamEnd>,
    ) {
        self.report
            .newly_terminal
            .extend(self.peer.finish_inbound(number, outcome, end));
    }

    /// An inbound transfer that is not what its manifest said.
    fn fail_inbound(&mut self, number: u64, reason: String) {
        let answer = Answer::refused(reason.clone()).encode();
        self.end_inbound(
            number,
            TransferTerminalOutcome::Failed { reason },
            Some(StreamEnd {
                code: CODE_PROTOCOL,
                stop: true,
                answer: Some(answer),
            }),
        );
    }

    fn refuse_inbound(&mut self, stream: StreamId, code: u64, reason: impl Into<String>) {
        self.peer.session.refuse(stream, code, reason);
        self.report.refused_inbound += 1;
    }

    fn end_abandoned(&mut self) {
        for number in self.peer.active_outbound() {
            if self.peer.outbound[&number]
                .dropped_flag
                .load(Ordering::Acquire)
            {
                self.end_outbound(
                    number,
                    TransferTerminalOutcome::DroppedCompletion {
                        reason: "caller dropped the completion handle of an active transfer"
                            .to_owned(),
                    },
                    CODE_CANCELLED,
                );
            }
        }
    }

    fn end_expired(&mut self) {
        for number in self.peer.active_outbound() {
            let transfer = &self.peer.outbound[&number];
            if transfer.deadline <= self.now {
                let waiting_for = transfer.waiting_for(&self.peer.session.remote);
                self.end_outbound(
                    number,
                    TransferTerminalOutcome::DeadlineExceeded { waiting_for },
                    CODE_DEADLINE,
                );
            }
        }
        for number in self.peer.active_inbound() {
            if self.peer.inbound[&number].deadline <= self.now {
                self.end_inbound(
                    number,
                    TransferTerminalOutcome::DeadlineExceeded {
                        waiting_for: TransferPhase::Payload,
                    },
                    Some(StreamEnd {
                        code: CODE_DEADLINE,
                        stop: true,
                        answer: Some(
                            Answer::refused("the deadline passed before the payload was complete")
                                .encode(),
                        ),
                    }),
                );
            }
        }
        let late: Vec<StreamId> = self
            .peer
            .session
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= self.now)
            .map(|(&stream, _)| stream)
            .collect();
        for stream in late {
            self.refuse_inbound(
                stream,
                CODE_DEADLINE,
                "the deadline passed before the manifest was complete",
            );
        }
    }

    fn send_hello(&mut self) -> ConnectionResult<()> {
        if self.peer.session.receive_window.is_none() {
            self.peer.session.receive_window = Some(self.connection.connection_receive_window());
        }
        if self.peer.session.hello_sent {
            return Ok(());
        }
        if self.peer.session.hello_out.is_none() {
            // Without credit for a stream the transfers wait, up to their
            // deadline.
            self.peer.session.hello_out = stream_result(self.connection.open_uni_stream(self.cx))?;
        }
        if let Some(stream) = self.peer.session.hello_out {
            let hello = Hello {
                versions: self.versions,
                nonce: self.peer.session.nonce,
            };
            let written = self
                .connection
                .write_stream(self.cx, stream, hello.encode(), true);
            self.peer.session.hello_sent = stream_result(written)?.is_some();
        }
        Ok(())
    }

    /// Take all readiness edges. QUIC reports each of them once.
    fn collect_ready(&mut self) -> ConnectionResult<()> {
        while let Some(edge) = self.connection.next_readable_stream(self.cx)? {
            if let Some((code, _)) = edge.reset {
                self.peer.session.ready.insert(edge.stream_id, Some(code));
            } else if edge.receive_stopped.is_none() {
                self.peer
                    .session
                    .ready
                    .entry(edge.stream_id)
                    .or_insert(None);
            }
        }
        Ok(())
    }

    fn read_streams(&mut self, direction: StreamDirection) -> ConnectionResult<()> {
        let ready: Vec<(StreamId, Option<u64>)> = self
            .peer
            .session
            .ready
            .iter()
            .filter(|(stream, _)| stream.direction() == direction)
            .map(|(&stream, &reset)| (stream, reset))
            .collect();
        for (stream, reset) in ready {
            let local = stream.is_local_for(self.connection.role());
            let done = match (reset, local, direction) {
                (Some(code), _, _) => {
                    self.on_reset(stream, local, direction, code);
                    true
                }
                (None, false, StreamDirection::Unidirectional) => self.read_hello(stream)?,
                (None, true, StreamDirection::Bidirectional) => self.read_answer(stream)?,
                (None, false, StreamDirection::Bidirectional) => self.read_inbound(stream)?,
                // Nobody can write on it.
                (None, true, StreamDirection::Unidirectional) => true,
            };
            if done {
                self.peer.session.ready.remove(&stream);
            }
        }
        Ok(())
    }

    fn read(&mut self, stream: StreamId, max: usize) -> ConnectionResult<Option<Bytes>> {
        let bytes = stream_result(self.connection.read_stream(self.cx, stream, max))?;
        let session = &mut self.peer.session;
        session.unreported_bytes = session
            .unreported_bytes
            .saturating_add(bytes.as_ref().map_or(0, |bytes| bytes.len() as u64));
        Ok(bytes)
    }

    fn at_end(&self, stream: StreamId) -> bool {
        self.connection.is_stream_eof(stream).unwrap_or(false)
    }

    fn on_reset(&mut self, stream: StreamId, local: bool, direction: StreamDirection, code: u64) {
        // The peer's credit for what it had sent comes back.
        self.peer.session.unreported_bytes = u64::MAX;
        if direction == StreamDirection::Unidirectional {
            if matches!(self.peer.session.remote, Remote::Expected(_)) {
                self.refuse_peer(EmbeddedAtpError::MalformedHello(self.peer.id));
            }
            return;
        }
        if local {
            if let Some(&number) = self.peer.session.outbound_streams.get(&stream) {
                self.fail_outbound(
                    number,
                    format!("the receiver reset its answer (code {code})"),
                );
            }
            return;
        }
        if let Some(&number) = self.peer.session.inbound_streams.get(&stream) {
            self.end_inbound(
                number,
                TransferTerminalOutcome::Cancelled {
                    reason: format!("the sender cancelled the transfer (code {code})"),
                },
                None,
            );
        }
        self.peer.session.pending.remove(&stream);
        if !self.peer.session.finished.contains(&stream) {
            self.peer.session.ending.entry(stream).or_insert(StreamEnd {
                code: CODE_CANCELLED,
                stop: false,
                answer: None,
            });
        }
    }

    /// Read the peer's first message. `true`: nothing more to do now.
    fn read_hello(&mut self, stream: StreamId) -> ConnectionResult<bool> {
        let first = *self.peer.session.hello_stream.get_or_insert(stream);
        if first != stream {
            stream_result(
                self.connection
                    .stop_stream_receiving(self.cx, stream, CODE_PROTOCOL),
            )?;
            return Ok(true);
        }
        loop {
            let Remote::Expected(received) = &self.peer.session.remote else {
                return Ok(true);
            };
            let missing = HELLO_BYTES - received.len();
            let bytes = self.read(stream, missing)?.unwrap_or_default();
            if bytes.is_empty() {
                if self.at_end(stream) {
                    self.refuse_peer(EmbeddedAtpError::MalformedHello(self.peer.id));
                }
                return Ok(true);
            }
            let Remote::Expected(received) = &mut self.peer.session.remote else {
                return Ok(true);
            };
            received.extend_from_slice(&bytes);
            if received.len() < HELLO_BYTES {
                continue;
            }
            let negotiated = Hello::decode(received)
                .ok_or(EmbeddedAtpError::MalformedHello(self.peer.id))
                .and_then(|hello| {
                    let version = self.versions.negotiate(hello.versions)?;
                    Ok((version, hello.nonce))
                });
            match negotiated {
                Ok((version, nonce)) => {
                    self.peer.session.remote = Remote::Ready { version, nonce };
                }
                Err(refusal) => self.refuse_peer(refusal),
            }
            return Ok(true);
        }
    }

    /// No transfer can run with this peer.
    fn refuse_peer(&mut self, refusal: EmbeddedAtpError) {
        for number in self.peer.active_outbound() {
            self.fail_outbound(number, refusal.to_string());
        }
        self.peer.session.remote = Remote::Refused(refusal);
    }

    /// Read the receiver's answer to an outbound transfer.
    fn read_answer(&mut self, stream: StreamId) -> ConnectionResult<bool> {
        let Some(&number) = self.peer.session.outbound_streams.get(&stream) else {
            return Ok(true);
        };
        loop {
            let Some(bytes) = self.read(stream, MAX_ANSWER_BYTES + 1)? else {
                self.fail_outbound(number, "the receiver's answer cannot be read");
                return Ok(true);
            };
            if bytes.is_empty() {
                break;
            }
            let Some(transfer) = self.peer.outbound.get_mut(&number) else {
                return Ok(true);
            };
            transfer.answer.extend_from_slice(&bytes);
            if transfer.answer.len() > MAX_ANSWER_BYTES {
                self.fail_outbound(number, "the receiver's answer is too long");
                return Ok(true);
            }
        }
        if !self.at_end(stream) {
            return Ok(true);
        }
        let Some(transfer) = self.peer.outbound.get(&number) else {
            return Ok(true);
        };
        let whole = transfer.send_done && transfer.sent == transfer.payload.len();
        let sent_bytes = transfer.payload.len() as u64;
        let payload_sha256 = transfer.payload_sha256;
        match Answer::decode(&transfer.answer) {
            Some(Answer::Acknowledged {
                received_bytes,
                received_sha256,
            }) if whole && received_bytes == sent_bytes && received_sha256 == payload_sha256 => {
                self.end_outbound(
                    number,
                    TransferTerminalOutcome::Completed {
                        bytes_transferred: sent_bytes,
                        payload_sha256,
                    },
                    CODE_CANCELLED,
                );
            }
            Some(Answer::Acknowledged { .. }) if !whole => self.fail_outbound(
                number,
                "the receiver acknowledged a payload that was not sent completely",
            ),
            Some(Answer::Acknowledged { received_bytes, .. }) => self.fail_outbound(
                number,
                format!(
                    "the receiver acknowledged {received_bytes} bytes that are not the payload \
                     of {sent_bytes} bytes"
                ),
            ),
            Some(Answer::Refused { reason }) => self.end_outbound(
                number,
                TransferTerminalOutcome::RejectedByPeer { reason },
                CODE_REFUSED,
            ),
            None => self.fail_outbound(number, "the receiver's answer is malformed"),
        }
        Ok(true)
    }

    /// Read a stream of the peer: first the manifest, then the payload.
    /// `false`: the stream waits for the peer's hello.
    fn read_inbound(&mut self, stream: StreamId) -> ConnectionResult<bool> {
        if let Some(&number) = self.peer.session.inbound_streams.get(&stream) {
            self.read_payload(stream, number)?;
            return Ok(true);
        }
        let session = &mut self.peer.session;
        if session.finished.contains(&stream) || session.ending.contains_key(&stream) {
            return Ok(true);
        }
        let deadline = deadline_after(self.now, self.transfer_timeout);
        session.pending.entry(stream).or_insert(PendingInbound {
            head: Vec::new(),
            deadline,
        });
        match &session.remote {
            Remote::Expected(_) => return Ok(false),
            Remote::Refused(refusal) => {
                let reason = refusal.to_string();
                self.refuse_inbound(stream, CODE_REFUSED, reason);
                return Ok(true);
            }
            Remote::Ready { .. } => {}
        }
        loop {
            let Some(pending) = self.peer.session.pending.get(&stream) else {
                return Ok(true);
            };
            let missing = match Manifest::missing(&pending.head) {
                Some(0) => break,
                Some(missing) => missing,
                None => {
                    self.refuse_inbound(stream, CODE_PROTOCOL, "the signature is too long");
                    return Ok(true);
                }
            };
            let bytes = self.read(stream, missing)?.unwrap_or_default();
            if bytes.is_empty() {
                if self.at_end(stream) {
                    self.refuse_inbound(
                        stream,
                        CODE_PROTOCOL,
                        "the stream ended inside the manifest",
                    );
                }
                return Ok(true);
            }
            if let Some(pending) = self.peer.session.pending.get_mut(&stream) {
                pending.head.extend_from_slice(&bytes);
            }
        }
        if let Some(number) = self.admit_inbound(stream)? {
            self.read_payload(stream, number)?;
        }
        Ok(true)
    }

    /// Decide on a complete manifest. Checks come before any allocation.
    fn admit_inbound(&mut self, stream: StreamId) -> ConnectionResult<Option<u64>> {
        let Admission {
            expected_len,
            expected_sha256,
            reserved_bytes,
            payload,
        } = match self.check_manifest(stream) {
            Ok(admission) => admission,
            Err(reason) => {
                self.refuse_inbound(stream, CODE_REFUSED, reason);
                return Ok(None);
            }
        };
        self.open_receive_window(stream, expected_len)?;
        // Nothing below can fail: the transfer exists with its reservation.
        let number = *self.next_number;
        *self.next_number += 1;
        self.peer.session.pending.remove(&stream);
        self.peer.session.inbound_streams.insert(stream, number);
        self.peer.reserve(self.ledger, reserved_bytes);
        self.peer.inbound.insert(
            number,
            InboundTransfer {
                reserved_bytes,
                deadline: deadline_after(self.now, self.transfer_timeout),
                stream,
                expected_len,
                expected_sha256,
                digest: Sha256::new(),
                payload: Some(payload),
                outcome: None,
            },
        );
        debug!(
            peer = self.peer.id.0,
            transfer = number,
            stream = stream.0,
            payload_bytes = expected_len,
            reserved_bytes = self.ledger.reserved_bytes,
            "embedded ATP: inbound transfer admitted"
        );
        Ok(Some(number))
    }

    /// The error is what the sender gets to read.
    fn check_manifest(&self, stream: StreamId) -> Result<Admission, String> {
        let Remote::Ready { version, .. } = self.peer.session.remote else {
            return Err("no protocol version was agreed on".to_owned());
        };
        let manifest = self
            .peer
            .session
            .pending
            .get(&stream)
            .and_then(|pending| Manifest::decode(&pending.head))
            .ok_or_else(|| "malformed manifest".to_owned())?;
        if manifest.version != version {
            return Err(format!(
                "manifest of version {}, but version {version} was agreed on",
                manifest.version
            ));
        }
        let expected_len = usize::try_from(manifest.payload_len).unwrap_or(usize::MAX);
        let reserved_bytes = self
            .peer
            .check_admission(self.budget, self.ledger, expected_len)
            .map_err(|refusal| match refusal {
                EmbeddedAtpError::ExceedsCallerCeiling {
                    max_accepted_bytes, ..
                } => format!(
                    "payload of {} bytes exceeds the receiver's ceiling of {max_accepted_bytes}",
                    manifest.payload_len
                ),
                // How much other transfers hold is not the sender's business.
                _ => "the receiver has no capacity for this transfer now".to_owned(),
            })?;
        let request = TransferSignatureRequest {
            protocol_version: version,
            receiver_nonce: self.peer.session.nonce,
            stream_id: stream.0,
            payload_len: manifest.payload_len,
            payload_sha256: manifest.payload_sha256,
        };
        self.signer
            .verify_manifest(&request, &manifest.signature)
            .map_err(|_| "the manifest's signature was refused".to_owned())?;
        // Exact, so that the buffer never grows past the reservation.
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(expected_len)
            .map_err(|_| "the receiver has no memory for this transfer now".to_owned())?;
        Ok(Admission {
            expected_len,
            expected_sha256: manifest.payload_sha256,
            reserved_bytes,
            payload,
        })
    }

    /// Without a window of its own a stream keeps the credit it was opened
    /// with, and a larger payload would stall there.
    fn open_receive_window(
        &mut self,
        stream: StreamId,
        payload_bytes: usize,
    ) -> ConnectionResult<()> {
        let Ok(state) = self.connection.inner().streams().stream(stream) else {
            return Ok(());
        };
        let window = state.recv_credit.limit();
        let needed = state.read_offset.saturating_add(payload_bytes as u64);
        if state.final_size.is_none() && needed > window {
            stream_result(
                self.connection
                    .configure_stream_receive_window(self.cx, stream, window),
            )?;
        }
        Ok(())
    }

    fn read_payload(&mut self, stream: StreamId, number: u64) -> ConnectionResult<()> {
        loop {
            let Some(transfer) = self.peer.inbound.get(&number) else {
                return Ok(());
            };
            let expected = transfer.expected_len;
            let missing = expected - transfer.payload.as_ref().map_or(expected, Vec::len);
            // One byte more than announced is enough to know.
            let want = missing.clamp(1, MAX_EMBEDDED_CHUNK_BYTES);
            let Some(bytes) = self.read(stream, want)? else {
                self.fail_inbound(number, "the stream cannot be read".to_owned());
                return Ok(());
            };
            if bytes.is_empty() {
                if self.at_end(stream) {
                    self.conclude_inbound(number, missing);
                }
                return Ok(());
            }
            if missing == 0 {
                self.fail_inbound(
                    number,
                    format!("the payload is longer than the announced {expected} bytes"),
                );
                return Ok(());
            }
            self.report.payload_bytes_received += bytes.len();
            if let Some(transfer) = self.peer.inbound.get_mut(&number) {
                transfer.digest.update(&bytes);
                if let Some(payload) = &mut transfer.payload {
                    payload.extend_from_slice(&bytes);
                }
            }
        }
    }

    /// The sender has finished its stream.
    fn conclude_inbound(&mut self, number: u64, missing: usize) {
        let Some(transfer) = self.peer.inbound.get_mut(&number) else {
            return;
        };
        let expected = transfer.expected_len;
        let received_sha256: [u8; 32] = std::mem::take(&mut transfer.digest).finalize().into();
        let expected_sha256 = transfer.expected_sha256;
        if missing > 0 {
            self.fail_inbound(
                number,
                format!(
                    "the payload ended after {} of {expected} bytes",
                    expected - missing
                ),
            );
        } else if received_sha256 != expected_sha256 {
            self.fail_inbound(number, "payload digest mismatch".to_owned());
        } else {
            let answer = Answer::Acknowledged {
                received_bytes: expected as u64,
                received_sha256,
            };
            self.end_inbound(
                number,
                TransferTerminalOutcome::Completed {
                    bytes_transferred: expected as u64,
                    payload_sha256: received_sha256,
                },
                Some(StreamEnd {
                    code: CODE_PROTOCOL,
                    stop: false,
                    answer: Some(answer.encode()),
                }),
            );
        }
    }

    /// Give each waiting transfer a stream and a signed manifest, in order.
    fn open_streams(&mut self) -> ConnectionResult<()> {
        let Remote::Ready { version, nonce } = self.peer.session.remote else {
            return Ok(());
        };
        for number in self.peer.active_outbound() {
            let transfer = &self.peer.outbound[&number];
            if transfer.stream.is_some() {
                continue;
            }
            let stream = match self.connection.open_bidi_stream(self.cx) {
                Ok(stream) => stream,
                // The peer grants more streams as it finishes others.
                Err(NativeQuicConnectionError::StreamTable(
                    StreamTableError::StreamLimitExceeded { .. },
                )) => return Ok(()),
                Err(error) => return Err(error),
            };
            let request = TransferSignatureRequest {
                protocol_version: version,
                receiver_nonce: nonce,
                stream_id: stream.0,
                payload_len: transfer.payload.len() as u64,
                payload_sha256: transfer.payload_sha256,
            };
            let head = self
                .signer
                .sign_manifest(&request)
                .map_err(|refusal| TransferTerminalOutcome::DeclinedBySigner {
                    reason: refusal.to_string(),
                })
                .and_then(|signature| {
                    Manifest {
                        version,
                        payload_len: request.payload_len,
                        payload_sha256: request.payload_sha256,
                        signature,
                    }
                    .encode()
                    .ok_or_else(|| TransferTerminalOutcome::Failed {
                        reason: format!("the signature is longer than {MAX_SIGNATURE_BYTES} bytes"),
                    })
                });
            if let Some(transfer) = self.peer.outbound.get_mut(&number) {
                transfer.stream = Some(stream);
                self.peer.session.outbound_streams.insert(stream, number);
                match head {
                    Ok(head) => transfer.head = head,
                    Err(outcome) => self.end_outbound(number, outcome, CODE_CANCELLED),
                }
            }
        }
        Ok(())
    }

    /// Hand QUIC as much as it takes now.
    fn write_payloads(&mut self) -> ConnectionResult<()> {
        for number in self.peer.active_outbound() {
            while self.write_piece(number)? {}
        }
        Ok(())
    }

    /// `true` if another piece may follow in this turn.
    fn write_piece(&mut self, number: u64) -> ConnectionResult<bool> {
        let Some(transfer) = self.peer.outbound.get(&number) else {
            return Ok(false);
        };
        let Some(stream) = transfer.stream.filter(|_| !transfer.send_done) else {
            return Ok(false);
        };
        let capacity = match self.connection.stream_send_capacity(stream) {
            Ok(capacity) => usize::try_from(capacity).unwrap_or(usize::MAX),
            Err(NativeQuicConnectionError::Stream(QuicStreamError::SendStopped { code })) => {
                // RFC 9000 section 3.5: a reset answers STOP_SENDING. The
                // receiver's reason follows on its own side of the stream.
                stream_result(self.connection.reset_stream(self.cx, stream, code))?;
                if let Some(transfer) = self.peer.outbound.get_mut(&number) {
                    transfer.send_done = true;
                }
                return Ok(false);
            }
            Err(error) => {
                let reason = error.to_string();
                stream_result(Err::<(), _>(error))?;
                self.fail_outbound(number, reason);
                return Ok(false);
            }
        };
        let manifest = !transfer.head.is_empty();
        let left = transfer.payload.len() - transfer.sent;
        let (piece, fin) = if manifest {
            (transfer.head.clone(), false)
        } else {
            let take = left.min(self.budget.max_chunk_payload_bytes).min(capacity);
            let piece = transfer.payload.slice(transfer.sent..transfer.sent + take);
            (piece, take == left)
        };
        let written = piece.len();
        if written > capacity || (written == 0 && !fin) {
            return Ok(false);
        }
        if stream_result(self.connection.write_stream(self.cx, stream, piece, fin))?.is_none() {
            return Ok(false);
        }
        if let Some(transfer) = self.peer.outbound.get_mut(&number) {
            if manifest {
                transfer.head = Bytes::new();
            } else {
                transfer.sent += written;
                transfer.send_done = fin;
                self.report.payload_bytes_sent += written;
            }
        }
        Ok(!fin)
    }

    /// Write answers and bring abandoned streams to their end.
    fn end_streams(&mut self) -> ConnectionResult<()> {
        let streams: Vec<StreamId> = self.peer.session.ending.keys().copied().collect();
        for stream in streams {
            let Some(end) = self.peer.session.ending.get_mut(&stream) else {
                continue;
            };
            let code = end.code;
            if end.stop {
                stream_result(self.connection.stop_stream_receiving(self.cx, stream, code))?;
                end.stop = false;
                self.peer.session.unreported_bytes = u64::MAX;
            }
            let Some(end) = self.peer.session.ending.get(&stream) else {
                continue;
            };
            if let Some(answer) = &end.answer {
                match stream_result(self.connection.stream_send_capacity(stream))? {
                    // The answer waits for credit.
                    Some(capacity) if capacity < answer.len() as u64 => continue,
                    Some(_) => {
                        stream_result(self.connection.write_stream(
                            self.cx,
                            stream,
                            answer.clone(),
                            true,
                        ))?;
                    }
                    // The peer does not want it.
                    None => {
                        stream_result(self.connection.reset_stream(self.cx, stream, code))?;
                    }
                }
            } else {
                stream_result(self.connection.reset_stream(self.cx, stream, code))?;
            }
            self.peer.session.ending.remove(&stream);
            if !stream.is_local_for(self.connection.role()) {
                self.peer.session.finished.insert(stream);
            }
        }
        Ok(())
    }

    /// Let the peer send as much, and open as many streams, as it has used up.
    fn renew_credit(&mut self) -> ConnectionResult<()> {
        let session = &mut self.peer.session;
        let streams = (session.finished.len() as u64)
            .saturating_add(self.peer.grant.max_inflight_transfers as u64)
            .min(MAX_TRANSFERS_PER_CONNECTION);
        self.connection.raise_remote_stream_limits(streams, 1);
        let window = session.receive_window.unwrap_or(0);
        if session.unreported_bytes > 0 && session.unreported_bytes >= window / 16 {
            self.connection
                .extend_connection_receive_limit(self.cx, window)?;
            session.unreported_bytes = 0;
        }
        Ok(())
    }
}

fn deadline_after(now: Time, timeout: Duration) -> Time {
    now.saturating_add_nanos(u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX))
}

/// All transfers of one caller, in both directions and with all of its peers.
///
/// **Experimental:** not used by the runtime. See the [module](self) for the
/// protocol and the limits.
///
/// Register each peer with its connection, then drive the endpoint whenever a
/// connection made progress, a transfer was started or cancelled, or
/// [`Self::next_deadline`] has come. A turn never waits.
pub struct EmbeddedAtpEndpoint<S: ExternalTransferSigner> {
    signer: S,
    versions: ProtocolVersionRange,
    budget: CallerTransferBudget,
    transfer_timeout: Duration,
    peers: BTreeMap<EmbeddedPeerId, Peer>,
    ledger: Ledger,
    next_number: u64,
    shut_down: bool,
}

impl<S: ExternalTransferSigner> EmbeddedAtpEndpoint<S> {
    /// `transfer_timeout` is the longest time that a transfer may stay active,
    /// in either direction, counted from its admission. A peer that opens a
    /// stream gets the same time to send its manifest.
    pub fn new(
        signer: S,
        versions: ProtocolVersionRange,
        budget: CallerTransferBudget,
        transfer_timeout: Duration,
    ) -> Result<Self, EmbeddedAtpError> {
        budget.validate()?;
        if transfer_timeout.is_zero() {
            return Err(EmbeddedAtpError::InvalidConfig(
                "transfer_timeout must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            signer,
            versions: ProtocolVersionRange::new(versions.min_version, versions.max_version)?,
            budget,
            transfer_timeout,
            peers: BTreeMap::new(),
            ledger: Ledger::default(),
            next_number: 1,
            shut_down: false,
        })
    }

    /// Explicitly reports who drives and retires transfers.
    #[must_use]
    pub const fn retirement_owner(&self) -> RetirementOwner {
        RetirementOwner::CallerDriven
    }

    /// Borrow the external manifest signer.
    #[must_use]
    pub fn signer(&self) -> &S {
        &self.signer
    }

    /// Maximum single-transfer payload size derived strictly from the caller's
    /// budget.
    #[must_use]
    pub fn max_accepted_transfer_bytes(&self) -> usize {
        self.budget.max_accepted_transfer_bytes()
    }

    /// Register a peer under the caller's name for it.
    ///
    /// `connection_id` is the local connection ID of the peer's established
    /// connection. Which peer a connection belongs to is the caller's decision,
    /// from what the handshake authenticated. The version is agreed on in the
    /// first turns; see [`PeerBudgetSnapshot::negotiated_version`].
    pub fn register_peer(
        &mut self,
        cx: &Cx,
        peer_id: EmbeddedPeerId,
        connection_id: ConnectionId,
        grant: PeerGrant,
    ) -> Result<(), EmbeddedAtpError> {
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }
        grant.validate()?;
        if self.peers.contains_key(&peer_id) {
            return Err(EmbeddedAtpError::DuplicatePeer(peer_id));
        }
        if self
            .peers
            .values()
            .any(|peer| peer.connection_id == connection_id)
        {
            return Err(EmbeddedAtpError::DuplicateConnection(connection_id));
        }
        let mut nonce = [0; NONCE_BYTES];
        cx.random_bytes(&mut nonce);
        self.peers.insert(
            peer_id,
            Peer {
                id: peer_id,
                connection_id,
                grant,
                reserved_bytes: 0,
                transfers: 0,
                outbound: BTreeMap::new(),
                inbound: BTreeMap::new(),
                session: Session::new(nonce),
            },
        );
        Ok(())
    }

    /// End a peer, for example because its connection is lost or replaced.
    ///
    /// Its active transfers end as [`TransferTerminalOutcome::Cancelled`], all
    /// of its transfers are retired and returned, and `peer_id` can be
    /// registered again. The streams are not touched: close the connection.
    pub fn remove_peer(
        &mut self,
        peer_id: EmbeddedPeerId,
    ) -> Result<Vec<RetiredTransfer>, EmbeddedAtpError> {
        let mut peer = self
            .peers
            .remove(&peer_id)
            .ok_or(EmbeddedAtpError::UnknownPeer(peer_id))?;
        peer.finish_all(&TransferTerminalOutcome::Cancelled {
            reason: "the peer was removed".to_owned(),
        });
        Ok(peer.retire_ended(&mut self.ledger))
    }

    /// Snapshot global caller budget and send-queue utilization.
    #[must_use]
    pub fn budget_snapshot(&self) -> EndpointBudgetSnapshot {
        let mut active_transfers = 0;
        let mut pending_retirement_transfers = 0;
        let mut pending_retirement_bytes = 0;
        for peer in self.peers.values() {
            let outbound = peer
                .outbound
                .values()
                .map(|transfer| (transfer.outcome.is_some(), transfer.reserved_bytes));
            let inbound = peer
                .inbound
                .values()
                .map(|transfer| (transfer.outcome.is_some(), transfer.reserved_bytes));
            for (ended, reserved_bytes) in outbound.chain(inbound) {
                if ended {
                    pending_retirement_transfers += 1;
                    pending_retirement_bytes += reserved_bytes;
                } else {
                    active_transfers += 1;
                }
            }
        }
        let queued_chunks = self.queued_chunks();
        EndpointBudgetSnapshot {
            total_budget_bytes: self.budget.total_memory_budget_bytes,
            max_accepted_transfer_bytes: self.budget.max_accepted_transfer_bytes(),
            reserved_bytes: self.ledger.reserved_bytes,
            available_bytes: self
                .budget
                .total_memory_budget_bytes
                .saturating_sub(self.ledger.reserved_bytes),
            pending_retirement_bytes,
            active_transfers,
            pending_retirement_transfers,
            queued_chunks,
            available_chunks: self
                .budget
                .max_send_queue_depth
                .saturating_sub(queued_chunks),
        }
    }

    fn queued_chunks(&self) -> usize {
        self.peers
            .values()
            .flat_map(|peer| peer.outbound.values())
            .map(|transfer| transfer.queued_chunks(self.budget.max_chunk_payload_bytes))
            .sum()
    }

    /// Snapshot isolated grant accounting for one peer.
    #[must_use]
    pub fn peer_budget_snapshot(&self, peer_id: EmbeddedPeerId) -> Option<PeerBudgetSnapshot> {
        self.peers.get(&peer_id).map(|peer| PeerBudgetSnapshot {
            grant_max_bytes: peer.grant.max_bytes,
            grant_max_inflight: peer.grant.max_inflight_transfers,
            reserved_bytes: peer.reserved_bytes,
            inflight_transfers: peer.transfers,
            negotiated_version: match peer.session.remote {
                Remote::Ready { version, .. } => Some(version),
                Remote::Expected(_) | Remote::Refused(_) => None,
            },
        })
    }

    /// The earliest time at which a turn has a deadline to enforce.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Time> {
        self.peers
            .values()
            .flat_map(|peer| {
                let outbound = peer
                    .outbound
                    .values()
                    .filter(|transfer| transfer.outcome.is_none())
                    .map(|transfer| transfer.deadline);
                let inbound = peer
                    .inbound
                    .values()
                    .filter(|transfer| transfer.outcome.is_none())
                    .map(|transfer| transfer.deadline);
                let pending = peer
                    .session
                    .pending
                    .values()
                    .map(|pending| pending.deadline);
                outbound.chain(inbound).chain(pending)
            })
            .min()
    }

    /// Admit an outbound transfer. The next turns carry it.
    ///
    /// A payload above the ceiling, an exhausted budget or grant, and a full
    /// send queue are refused before anything is reserved. An admitted transfer
    /// is signed once its stream is known; if the signer declines, it ends as
    /// [`TransferTerminalOutcome::DeclinedBySigner`] and nothing of it was sent.
    pub fn start_send(
        &mut self,
        cx: &Cx,
        peer_id: EmbeddedPeerId,
        payload: Bytes,
    ) -> Result<TransferCompletionHandle, EmbeddedAtpError> {
        self.start_send_at(cx, cx.now(), peer_id, payload)
    }

    fn start_send_at(
        &mut self,
        cx: &Cx,
        now: Time,
        peer_id: EmbeddedPeerId,
        payload: Bytes,
    ) -> Result<TransferCompletionHandle, EmbeddedAtpError> {
        cx.checkpoint().map_err(|_| EmbeddedAtpError::Cancelled)?;
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }
        let available_chunks = self
            .budget
            .max_send_queue_depth
            .saturating_sub(self.queued_chunks());
        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(EmbeddedAtpError::UnknownPeer(peer_id))?;
        if peer.session.lost {
            return Err(EmbeddedAtpError::ConnectionLost(peer_id));
        }
        if let Remote::Refused(refusal) = &peer.session.remote {
            return Err(refusal.clone());
        }
        if peer.session.outbound_started >= MAX_TRANSFERS_PER_CONNECTION {
            return Err(EmbeddedAtpError::ConnectionUsedUp(peer_id));
        }
        let reserved_bytes = peer.check_admission(&self.budget, &self.ledger, payload.len())?;
        let required_chunks = 1 + chunks(payload.len(), self.budget.max_chunk_payload_bytes);
        if required_chunks > available_chunks {
            return Err(EmbeddedAtpError::SendQueueFull {
                required_chunks,
                available_chunks,
            });
        }

        let number = self.next_number;
        self.next_number += 1;
        let dropped_flag = Arc::new(AtomicBool::new(false));
        let payload_sha256: [u8; 32] = Sha256::digest(&payload).into();
        peer.reserve(&mut self.ledger, reserved_bytes);
        peer.session.outbound_started += 1;
        debug!(
            peer = peer_id.0,
            transfer = number,
            payload_bytes = payload.len(),
            reserved_bytes = self.ledger.reserved_bytes,
            "embedded ATP: outbound transfer admitted"
        );
        peer.outbound.insert(
            number,
            OutboundTransfer {
                reserved_bytes,
                deadline: deadline_after(now, self.transfer_timeout),
                dropped_flag: Arc::clone(&dropped_flag),
                payload,
                payload_sha256,
                stream: None,
                head: Bytes::new(),
                sent: 0,
                send_done: false,
                answer: Vec::new(),
                outcome: None,
            },
        );
        Ok(TransferCompletionHandle {
            transfer_id: OutboundTransferId {
                peer: peer_id,
                number,
            },
            dropped_flag,
            disarmed: false,
        })
    }

    /// Cancel an outbound transfer. The next turn stops its stream.
    ///
    /// A transfer that has ended already keeps its outcome.
    pub fn cancel_outbound(
        &mut self,
        id: OutboundTransferId,
        reason: impl Into<String>,
    ) -> Result<(), EmbeddedAtpError> {
        let peer = self
            .peers
            .get_mut(&id.peer)
            .filter(|peer| peer.outbound.contains_key(&id.number))
            .ok_or(EmbeddedAtpError::UnknownTransfer(
                EmbeddedTransferId::Outbound(id),
            ))?;
        peer.finish_outbound(
            id.number,
            TransferTerminalOutcome::Cancelled {
                reason: reason.into(),
            },
            CODE_CANCELLED,
        );
        Ok(())
    }

    /// Cancel an inbound transfer. The next turn stops its stream; the sender
    /// sees [`TransferTerminalOutcome::RejectedByPeer`] with `reason`.
    ///
    /// A transfer that has ended already keeps its outcome.
    pub fn cancel_inbound(
        &mut self,
        id: InboundTransferId,
        reason: impl Into<String>,
    ) -> Result<(), EmbeddedAtpError> {
        let peer = self
            .peers
            .get_mut(&id.peer)
            .filter(|peer| peer.inbound.contains_key(&id.number))
            .ok_or(EmbeddedAtpError::UnknownTransfer(
                EmbeddedTransferId::Inbound(id),
            ))?;
        let reason = reason.into();
        let answer = Answer::refused(reason.clone()).encode();
        peer.finish_inbound(
            id.number,
            TransferTerminalOutcome::Cancelled { reason },
            Some(StreamEnd {
                code: CODE_CANCELLED,
                stop: true,
                answer: Some(answer),
            }),
        );
        Ok(())
    }

    /// How an outbound transfer ended. `None` while it is active, and after it
    /// was retired.
    #[must_use]
    pub fn outbound_outcome(&self, id: OutboundTransferId) -> Option<&TransferTerminalOutcome> {
        self.peers
            .get(&id.peer)?
            .outbound
            .get(&id.number)?
            .outcome
            .as_ref()
    }

    /// How an inbound transfer ended. `None` while it is active, and after it
    /// was retired.
    #[must_use]
    pub fn inbound_outcome(&self, id: InboundTransferId) -> Option<&TransferTerminalOutcome> {
        self.peers
            .get(&id.peer)?
            .inbound
            .get(&id.number)?
            .outcome
            .as_ref()
    }

    /// Completed inbound transfers whose payload nobody has taken yet.
    #[must_use]
    pub fn completed_inbound_ids(&self) -> Vec<InboundTransferId> {
        self.peers
            .iter()
            .flat_map(|(&peer, state)| {
                state
                    .inbound
                    .iter()
                    .filter(|(_, transfer)| {
                        transfer.outcome.is_some() && transfer.payload.is_some()
                    })
                    .map(move |(&number, _)| InboundTransferId { peer, number })
            })
            .collect()
    }

    /// Take the verified payload of a completed inbound transfer, once. Its
    /// capacity stays reserved until the transfer is retired.
    pub fn take_completed_inbound(
        &mut self,
        id: InboundTransferId,
    ) -> Option<CompletedInboundTransfer> {
        self.peers.get_mut(&id.peer)?.take_completed(id.number)
    }

    /// Run one turn for one peer over its connection.
    ///
    /// `connection` must be the one the peer was registered with. The turn
    /// takes in what QUIC has received, hands it what may be sent and never
    /// waits. Moving packets is the job of the connection's own driver.
    ///
    /// # Errors
    ///
    /// [`EmbeddedAtpError::Cancelled`] when `cx` is cancelled; the turn can be
    /// repeated later. A connection that has ended is not an error: its
    /// transfers end as [`TransferTerminalOutcome::ConnectionLost`].
    pub fn drive(
        &mut self,
        cx: &Cx,
        peer_id: EmbeddedPeerId,
        connection: &mut QuicConnection,
    ) -> Result<DriveTurnReport, EmbeddedAtpError> {
        self.drive_at(cx, cx.now(), peer_id, connection)
    }

    fn drive_at(
        &mut self,
        cx: &Cx,
        now: Time,
        peer_id: EmbeddedPeerId,
        connection: &mut QuicConnection,
    ) -> Result<DriveTurnReport, EmbeddedAtpError> {
        cx.checkpoint().map_err(|_| EmbeddedAtpError::Cancelled)?;
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }
        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(EmbeddedAtpError::UnknownPeer(peer_id))?;
        if peer.session.lost {
            return Ok(DriveTurnReport::default());
        }
        Turn {
            cx,
            now,
            signer: &self.signer,
            versions: self.versions,
            budget: &self.budget,
            transfer_timeout: self.transfer_timeout,
            ledger: &mut self.ledger,
            next_number: &mut self.next_number,
            peer,
            connection,
            report: DriveTurnReport::default(),
        }
        .run()
    }

    /// Run one turn for every registered peer over the connections of a
    /// managed endpoint.
    ///
    /// Call it from the application callback of
    /// [`ManagedQuicEndpoint::run_event_loop_with_application`], which sends
    /// what the turn has queued. The peers must be registered with the
    /// connection IDs of that endpoint. A connection that the endpoint no
    /// longer has counts as lost.
    ///
    /// # Errors
    ///
    /// As [`Self::drive`], and [`EmbeddedAtpError::Endpoint`] when the endpoint
    /// refuses access to a connection. Transfers that ended before the error
    /// keep their outcome; see [`Self::drain_retired`].
    #[cfg(feature = "tls")]
    pub fn drive_managed(
        &mut self,
        cx: &Cx,
        endpoint: &mut ManagedQuicEndpoint,
    ) -> Result<DriveTurnReport, EmbeddedAtpError> {
        let connections: Vec<(EmbeddedPeerId, ConnectionId)> = self
            .peers
            .values()
            .filter(|peer| !peer.session.lost)
            .map(|peer| (peer.id, peer.connection_id))
            .collect();
        let mut total = DriveTurnReport::default();
        for (peer_id, connection_id) in connections {
            let turn = endpoint.with_connection_mut(cx, connection_id, |connection| {
                self.drive(cx, peer_id, connection)
            });
            match turn {
                Ok(report) => total.absorb(report?),
                Err(ManagedEndpointError::ConnectionRouter(
                    ConnectionRouterError::ConnectionNotFound(_),
                )) => {
                    if let Some(peer) = self.peers.get_mut(&peer_id) {
                        total.newly_terminal.extend(
                            peer.lose_connection("the endpoint no longer has this connection"),
                        );
                        total.lost_peers.push(peer_id);
                    }
                }
                Err(
                    ManagedEndpointError::Cancelled
                    | ManagedEndpointError::ConnectionRouter(ConnectionRouterError::Cancelled),
                ) => return Err(EmbeddedAtpError::Cancelled),
                Err(error) => return Err(EmbeddedAtpError::Endpoint(error)),
            }
        }
        Ok(total)
    }

    /// Retire an outbound transfer that has ended: its capacity comes back.
    pub fn retire_outbound(
        &mut self,
        id: OutboundTransferId,
    ) -> Result<RetiredTransfer, EmbeddedAtpError> {
        self.peers
            .get_mut(&id.peer)
            .ok_or(EmbeddedAtpError::UnknownTransfer(
                EmbeddedTransferId::Outbound(id),
            ))?
            .retire_outbound(&mut self.ledger, id.number)
    }

    /// Retire an inbound transfer that has ended: its capacity comes back. A
    /// payload that nobody took is handed out here.
    pub fn retire_inbound(
        &mut self,
        id: InboundTransferId,
    ) -> Result<RetiredTransfer, EmbeddedAtpError> {
        self.peers
            .get_mut(&id.peer)
            .ok_or(EmbeddedAtpError::UnknownTransfer(
                EmbeddedTransferId::Inbound(id),
            ))?
            .retire_inbound(&mut self.ledger, id.number)
    }

    /// Retire every transfer that has ended, in both directions.
    pub fn drain_retired(&mut self) -> Vec<RetiredTransfer> {
        let ledger = &mut self.ledger;
        self.peers
            .values_mut()
            .flat_map(|peer| peer.retire_ended(ledger))
            .collect()
    }

    /// End all transfers and retire them. Nothing can be started or driven
    /// afterwards. Closing the connections is up to the caller.
    pub fn shutdown(&mut self) -> Vec<RetiredTransfer> {
        self.shut_down = true;
        for peer in self.peers.values_mut() {
            peer.finish_all(&TransferTerminalOutcome::Cancelled {
                reason: "endpoint shutdown".to_owned(),
            });
        }
        self.drain_retired()
    }
}

#[cfg(test)]
#[path = "embedded_inline_tests.rs"]
mod tests;
