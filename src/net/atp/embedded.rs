//! Experimental: not used by the runtime. Open defects: `asupersync-bi2462.199`.
//!
//! Embeddable, caller-budgeted ATP transfers over [`ManagedQuicEndpoint`] (UCR-23).
//!
//! This module exports embeddable ATP transfer entry points and an external
//! manifest signer designed for host services that share one
//! [`ManagedQuicEndpoint`] across multiple peers and charge all transfer state
//! directly to the caller's budget:
//!
//! - **Caller-derived acceptance ceiling:** [`CallerTransferBudget::max_accepted_transfer_bytes`]
//!   derives the maximum accepted transfer size strictly from the caller's
//!   memory budget (`total_memory_budget_bytes - per_transfer_overhead_bytes`).
//!   Oversize requests are rejected before allocating buffers or consuming any
//!   peer's grant.
//! - **Bounded send admission & per-peer grant isolation:** each registered
//!   peer receives an explicit [`PeerGrant`], and send admission is bounded by
//!   `max_send_queue_depth` and `max_concurrent_transfers`. One peer's refused
//!   or oversize request cannot consume another peer's grant.
//! - **Protocol version negotiation:** [`ProtocolVersionRange::negotiate`]
//!   refuses incompatible protocol versions fail-closed before allocation.
//! - **External signer:** [`ExternalTransferSigner`] decouples manifest
//!   signing/verification from embedded transfer execution; a declined
//!   signature transitions the admitted transfer to a single terminal outcome
//!   without releasing its capacity until retirement.
//! - **Caller-driven packet processing & explicit retirement ownership:**
//!   packet transmission and reception execute strictly when the caller drives
//!   [`EmbeddedAtpEndpoint::drive_once`] over the shared [`ManagedQuicEndpoint`]
//!   (zero autonomous background packet pumps). Capacity reserved by completed,
//!   dropped-completion, signature-declined, or cancelled transfers returns
//!   **only** after the caller retires them via [`EmbeddedAtpEndpoint::retire_transfer`]
//!   or [`EmbeddedAtpEndpoint::drain_retired`], and every transfer produces
//!   strictly **one** [`TransferTerminalOutcome`].
//!
//! Transport confidentiality and joint TCP-control + UDP-symbol AEAD are
//! provided separately under [`crate::net::atp::crypto`] (UCR-34).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::cx::Cx;
use crate::net::quic_core::ConnectionId;
use crate::net::quic_native::{
    ManagedEndpointError, ManagedQuicEndpoint, OutgoingPacket, ReceivedPacket,
};

type HmacSha256 = Hmac<Sha256>;

/// Wire magic identifying UCR-23 embedded ATP packets carried on a shared
/// [`ManagedQuicEndpoint`].
pub const EMBEDDED_ATP_WIRE_MAGIC: [u8; 4] = *b"AE23";
/// Default embedded ATP protocol version (`v1`).
pub const ATP_EMBEDDED_PROTOCOL_V1: u32 = 1;
/// Maximum payload bytes per single UDP datagram chunk.
pub const MAX_EMBEDDED_CHUNK_BYTES: usize = 1024;
/// Maximum signature bytes allowed on the wire.
pub const MAX_SIGNATURE_BYTES: usize = 128;

/// Who owns draining queued packet work and retiring terminal transfer state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementOwner {
    /// The caller explicitly drives packet turns via
    /// [`EmbeddedAtpEndpoint::drive_once`] and retires terminal transfers via
    /// [`EmbeddedAtpEndpoint::retire_transfer`] or
    /// [`EmbeddedAtpEndpoint::drain_retired`]. No autonomous background pump is
    /// spawned, so no transfer task can outlive the caller.
    CallerDriven,
}

/// Inclusive protocol version range supported by a local endpoint or peer.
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

    /// Negotiate the highest mutually supported protocol version, or fail
    /// closed with [`EmbeddedAtpError::VersionRefused`] before any allocation.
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

/// Caller-supplied resource budget governing every transfer admitted on an
/// [`EmbeddedAtpEndpoint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerTransferBudget {
    /// Total caller-owned memory budget across all active and unretired transfers.
    pub total_memory_budget_bytes: usize,
    /// Fixed metadata/framing overhead charged per admitted transfer.
    pub per_transfer_overhead_bytes: usize,
    /// Maximum number of outbound packets buffered in the send admission queue.
    pub max_send_queue_depth: usize,
    /// Maximum simultaneous admitted (active + unretired) transfers.
    pub max_concurrent_transfers: usize,
    /// Maximum data payload bytes packed into one UDP datagram chunk.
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

    /// Derive the maximum accepted transfer payload size strictly from the
    /// caller's memory budget (`total_memory_budget_bytes - per_transfer_overhead_bytes`).
    #[must_use]
    pub fn max_accepted_transfer_bytes(&self) -> usize {
        self.total_memory_budget_bytes
            .saturating_sub(self.per_transfer_overhead_bytes)
    }

    /// Exact caller budget reservation charged for an admitted transfer of
    /// `payload_bytes`.
    pub fn reservation_for_payload(&self, payload_bytes: usize) -> Option<usize> {
        payload_bytes.checked_add(self.per_transfer_overhead_bytes)
    }
}

/// Isolated per-peer capacity grant on a shared [`EmbeddedAtpEndpoint`].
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

/// Typed identifier for a registered peer sharing a [`ManagedQuicEndpoint`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct EmbeddedPeerId(pub u32);

/// Typed identifier for an embedded ATP transfer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct EmbeddedTransferId(pub u64);

/// Canonical manifest payload presented to an [`ExternalTransferSigner`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferSignatureRequest {
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Unique transfer identifier.
    pub transfer_id: EmbeddedTransferId,
    /// Peer connection identifier on the shared endpoint.
    pub peer_cid: Vec<u8>,
    /// Exact payload byte length.
    pub payload_len: u64,
    /// Total chunk count.
    pub chunk_count: u32,
    /// SHA-256 digest of the transfer payload.
    pub payload_sha256: [u8; 32],
}

impl TransferSignatureRequest {
    /// Deterministic canonical byte encoding signed by [`ExternalTransferSigner`].
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + 8 + 1 + self.peer_cid.len() + 8 + 4 + 32);
        out.extend_from_slice(b"atp-ucr23-manifest-v1");
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.transfer_id.0.to_be_bytes());
        out.push(self.peer_cid.len().min(255) as u8);
        out.extend_from_slice(&self.peer_cid[..self.peer_cid.len().min(255)]);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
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

/// External manifest signing and verification boundary exported for embedded
/// ATP callers (UCR-23).
pub trait ExternalTransferSigner {
    /// Stable identifier describing this signer instance.
    fn signer_id(&self) -> &str;

    /// Sign a canonical manifest request, or decline it fail-closed.
    fn sign_manifest(&self, request: &TransferSignatureRequest) -> Result<Vec<u8>, SignerError>;

    /// Verify a peer's manifest signature before admitting inbound transfer state.
    fn verify_manifest(
        &self,
        request: &TransferSignatureRequest,
        signature: &[u8],
    ) -> Result<(), SignerError>;
}

/// Reference HMAC-SHA256 [`ExternalTransferSigner`] with zero key disclosure in
/// `Debug` output and optional policy decline predicate.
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

    fn compute_mac(&self, request: &TransferSignatureRequest) -> [u8; 32] {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("HMAC accepts 32-byte key");
        mac.update(&request.canonical_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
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
        Ok(self.compute_mac(request).to_vec())
    }

    fn verify_manifest(
        &self,
        request: &TransferSignatureRequest,
        signature: &[u8],
    ) -> Result<(), SignerError> {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("HMAC accepts 32-byte key");
        mac.update(&request.canonical_bytes());
        mac.verify_slice(signature)
            .map_err(|_| SignerError::InvalidSignature("HMAC verification failed".to_owned()))
    }
}

/// Errors from embedded ATP operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedAtpError {
    /// Invalid configuration.
    InvalidConfig(String),
    /// Unknown or unregistered peer.
    UnknownPeer(EmbeddedPeerId),
    /// Duplicate peer registration.
    DuplicatePeer(EmbeddedPeerId),
    /// Protocol version negotiation failed before allocating state.
    VersionRefused {
        /// Local supported range.
        local: ProtocolVersionRange,
        /// Offered peer range.
        peer: ProtocolVersionRange,
    },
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
    /// Bounded outbound send admission queue is full.
    SendQueueFull {
        /// Packets required for admission.
        required_packets: usize,
        /// Available queue slots.
        available_slots: usize,
    },
    /// Concurrent transfer slot cap reached (including unretired terminal slots).
    ConcurrentTransferLimitReached {
        /// Configured ceiling.
        limit: usize,
    },
    /// Underlying [`ManagedQuicEndpoint`] error.
    Endpoint(ManagedEndpointError),
    /// Unknown transfer identifier.
    UnknownTransfer(EmbeddedTransferId),
    /// Caller attempted to retire a transfer that has not reached a terminal state.
    TransferStillActive(EmbeddedTransferId),
    /// Wire framing or integrity error.
    MalformedWireFrame(String),
    /// Endpoint has been shut down.
    ShutDown,
}

impl From<ManagedEndpointError> for EmbeddedAtpError {
    fn from(err: ManagedEndpointError) -> Self {
        Self::Endpoint(err)
    }
}

impl fmt::Display for EmbeddedAtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid embedded ATP config: {msg}"),
            Self::UnknownPeer(peer) => write!(f, "unknown peer {}", peer.0),
            Self::DuplicatePeer(peer) => write!(f, "duplicate peer {}", peer.0),
            Self::VersionRefused { local, peer } => write!(
                f,
                "protocol version refused: local {}..={}, peer {}..={}",
                local.min_version, local.max_version, peer.min_version, peer.max_version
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
                required_packets,
                available_slots,
            } => write!(
                f,
                "bounded send queue full: need {required_packets} slots, have {available_slots}"
            ),
            Self::ConcurrentTransferLimitReached { limit } => {
                write!(f, "concurrent transfer limit {limit} reached")
            }
            Self::Endpoint(err) => write!(f, "managed QUIC endpoint error: {err}"),
            Self::UnknownTransfer(id) => write!(f, "unknown transfer {}", id.0),
            Self::TransferStillActive(id) => {
                write!(f, "transfer {} is still active and cannot be retired", id.0)
            }
            Self::MalformedWireFrame(msg) => write!(f, "malformed embedded ATP frame: {msg}"),
            Self::ShutDown => write!(f, "embedded ATP endpoint is shut down"),
        }
    }
}

impl std::error::Error for EmbeddedAtpError {}

/// Single terminal outcome recorded once per admitted transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferTerminalOutcome {
    /// Transfer completed end-to-end and was acknowledged / verified.
    Completed {
        /// Verified payload byte count.
        bytes_transferred: u64,
        /// Delivered chunk count.
        chunks_delivered: u32,
        /// Verified SHA-256 digest of the payload.
        payload_sha256: [u8; 32],
    },
    /// External signer declined to authorize the manifest after slot reservation.
    DeclinedBySigner {
        /// Human-readable refusal reason.
        reason: String,
    },
    /// Caller explicitly cancelled the transfer or cancelled `Cx`.
    Cancelled {
        /// Cancellation reason.
        reason: String,
    },
    /// Caller dropped its [`TransferCompletionHandle`] before completion.
    DroppedCompletion {
        /// Reason for dropped completion retirement.
        reason: String,
    },
    /// Remote peer rejected the transfer (e.g., version, ceiling, or signature).
    RejectedByPeer {
        /// Rejection detail.
        reason: String,
    },
}

/// Caller-held completion handle for an admitted outbound transfer.
///
/// Dropping this handle without marking it consumed notifies the endpoint that
/// the caller abandoned completion so the next caller turn transitions the
/// transfer into [`TransferTerminalOutcome::DroppedCompletion`] while keeping
/// its reserved capacity held until explicit retirement!
#[derive(Debug)]
pub struct TransferCompletionHandle {
    transfer_id: EmbeddedTransferId,
    peer_id: EmbeddedPeerId,
    dropped_flag: Arc<AtomicBool>,
    disarmed: bool,
}

impl TransferCompletionHandle {
    /// Transfer identifier owned by this handle.
    #[must_use]
    pub fn transfer_id(&self) -> EmbeddedTransferId {
        self.transfer_id
    }

    /// Target peer identifier.
    #[must_use]
    pub fn peer_id(&self) -> EmbeddedPeerId {
        self.peer_id
    }

    /// Disarm drop-abandonment tracking once the caller has observed the
    /// transfer's terminal outcome (or explicitly retired it).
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

/// Live accounting snapshot proving caller budget & per-peer grant isolation.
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
    /// Current packets buffered in the bounded send queue.
    pub queued_send_packets: usize,
    /// Remaining capacity in the bounded send queue.
    pub available_send_slots: usize,
}

/// Per-peer live grant usage snapshot.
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
    /// Negotiated protocol version for this peer.
    pub negotiated_version: u32,
}

/// Progress summary returned from one caller-driven [`EmbeddedAtpEndpoint::drive_once`] turn.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DriveTurnReport {
    /// Outbound packets transmitted through [`ManagedQuicEndpoint`].
    pub packets_sent: usize,
    /// Inbound packets read from [`ManagedQuicEndpoint`].
    pub packets_received: usize,
    /// Newly completed or faulted transfers that entered pending-retirement.
    pub newly_terminal: usize,
}

/// Completed inbound payload verified against the external signer and SHA-256.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedInboundTransfer {
    /// Transfer identifier.
    pub transfer_id: EmbeddedTransferId,
    /// Source peer identifier.
    pub peer_id: EmbeddedPeerId,
    /// Verified payload bytes.
    pub payload: Vec<u8>,
    /// Verified payload SHA-256 digest.
    pub payload_sha256: [u8; 32],
}

/// Wire frame variants carried over [`ManagedQuicEndpoint`] UDP packets.
#[derive(Clone, Debug, Eq, PartialEq)]
enum WireFrame {
    Manifest {
        version: u32,
        transfer_id: EmbeddedTransferId,
        peer_cid: Vec<u8>,
        payload_len: u64,
        chunk_count: u32,
        payload_sha256: [u8; 32],
        signature: Vec<u8>,
    },
    Chunk {
        version: u32,
        transfer_id: EmbeddedTransferId,
        chunk_index: u32,
        data: Vec<u8>,
    },
    Ack {
        version: u32,
        transfer_id: EmbeddedTransferId,
        verified_bytes: u64,
        chunks_delivered: u32,
        payload_sha256: [u8; 32],
    },
    Reject {
        version: u32,
        transfer_id: EmbeddedTransferId,
        reason: String,
    },
}

const FRAME_TAG_MANIFEST: u8 = 1;
const FRAME_TAG_CHUNK: u8 = 2;
const FRAME_TAG_ACK: u8 = 3;
const FRAME_TAG_REJECT: u8 = 4;

impl WireFrame {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&EMBEDDED_ATP_WIRE_MAGIC);
        match self {
            Self::Manifest {
                version,
                transfer_id,
                peer_cid,
                payload_len,
                chunk_count,
                payload_sha256,
                signature,
            } => {
                out.push(FRAME_TAG_MANIFEST);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&transfer_id.0.to_be_bytes());
                out.push(peer_cid.len().min(255) as u8);
                out.extend_from_slice(&peer_cid[..peer_cid.len().min(255)]);
                out.extend_from_slice(&payload_len.to_be_bytes());
                out.extend_from_slice(&chunk_count.to_be_bytes());
                out.extend_from_slice(payload_sha256);
                let sig_len = signature.len().min(MAX_SIGNATURE_BYTES) as u16;
                out.extend_from_slice(&sig_len.to_be_bytes());
                out.extend_from_slice(&signature[..usize::from(sig_len)]);
            }
            Self::Chunk {
                version,
                transfer_id,
                chunk_index,
                data,
            } => {
                out.push(FRAME_TAG_CHUNK);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&transfer_id.0.to_be_bytes());
                out.extend_from_slice(&chunk_index.to_be_bytes());
                let len = data.len() as u16;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Ack {
                version,
                transfer_id,
                verified_bytes,
                chunks_delivered,
                payload_sha256,
            } => {
                out.push(FRAME_TAG_ACK);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&transfer_id.0.to_be_bytes());
                out.extend_from_slice(&verified_bytes.to_be_bytes());
                out.extend_from_slice(&chunks_delivered.to_be_bytes());
                out.extend_from_slice(payload_sha256);
            }
            Self::Reject {
                version,
                transfer_id,
                reason,
            } => {
                out.push(FRAME_TAG_REJECT);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&transfer_id.0.to_be_bytes());
                let bytes = reason.as_bytes();
                let len = bytes.len().min(256) as u16;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&bytes[..usize::from(len)]);
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, EmbeddedAtpError> {
        if raw.len() < 4 + 1 + 4 + 8 || raw[..4] != EMBEDDED_ATP_WIRE_MAGIC {
            return Err(EmbeddedAtpError::MalformedWireFrame(
                "missing or truncated AE23 header".to_owned(),
            ));
        }
        let tag = raw[4];
        let version = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        let transfer_id = EmbeddedTransferId(u64::from_be_bytes([
            raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15], raw[16],
        ]));
        let mut cursor = 17usize;
        match tag {
            FRAME_TAG_MANIFEST => {
                if cursor >= raw.len() {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "truncated cid length".to_owned(),
                    ));
                }
                let cid_len = usize::from(raw[cursor]);
                cursor += 1;
                if raw.len() < cursor + cid_len + 8 + 4 + 32 + 2 {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "truncated manifest fields".to_owned(),
                    ));
                }
                let peer_cid = raw[cursor..cursor + cid_len].to_vec();
                cursor += cid_len;
                let payload_len = u64::from_be_bytes(
                    raw[cursor..cursor + 8]
                        .try_into()
                        .expect("8-byte payload_len"),
                );
                cursor += 8;
                let chunk_count = u32::from_be_bytes(
                    raw[cursor..cursor + 4]
                        .try_into()
                        .expect("4-byte chunk_count"),
                );
                cursor += 4;
                let mut payload_sha256 = [0u8; 32];
                payload_sha256.copy_from_slice(&raw[cursor..cursor + 32]);
                cursor += 32;
                let sig_len = usize::from(u16::from_be_bytes([raw[cursor], raw[cursor + 1]]));
                cursor += 2;
                if sig_len > MAX_SIGNATURE_BYTES || raw.len() != cursor + sig_len {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "invalid manifest signature length".to_owned(),
                    ));
                }
                let signature = raw[cursor..cursor + sig_len].to_vec();
                Ok(Self::Manifest {
                    version,
                    transfer_id,
                    peer_cid,
                    payload_len,
                    chunk_count,
                    payload_sha256,
                    signature,
                })
            }
            FRAME_TAG_CHUNK => {
                if raw.len() < cursor + 6 {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "truncated chunk header".to_owned(),
                    ));
                }
                let chunk_index = u32::from_be_bytes(
                    raw[cursor..cursor + 4]
                        .try_into()
                        .expect("4-byte chunk_index"),
                );
                cursor += 4;
                let data_len = usize::from(u16::from_be_bytes([raw[cursor], raw[cursor + 1]]));
                cursor += 2;
                if data_len > MAX_EMBEDDED_CHUNK_BYTES || raw.len() != cursor + data_len {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "invalid chunk payload length".to_owned(),
                    ));
                }
                let data = raw[cursor..cursor + data_len].to_vec();
                Ok(Self::Chunk {
                    version,
                    transfer_id,
                    chunk_index,
                    data,
                })
            }
            FRAME_TAG_ACK => {
                if raw.len() != cursor + 8 + 4 + 32 {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "invalid ack frame length".to_owned(),
                    ));
                }
                let verified_bytes = u64::from_be_bytes(
                    raw[cursor..cursor + 8]
                        .try_into()
                        .expect("8-byte verified_bytes"),
                );
                cursor += 8;
                let chunks_delivered = u32::from_be_bytes(
                    raw[cursor..cursor + 4]
                        .try_into()
                        .expect("4-byte chunks_delivered"),
                );
                cursor += 4;
                let mut payload_sha256 = [0u8; 32];
                payload_sha256.copy_from_slice(&raw[cursor..cursor + 32]);
                Ok(Self::Ack {
                    version,
                    transfer_id,
                    verified_bytes,
                    chunks_delivered,
                    payload_sha256,
                })
            }
            FRAME_TAG_REJECT => {
                if raw.len() < cursor + 2 {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "truncated reject frame".to_owned(),
                    ));
                }
                let len = usize::from(u16::from_be_bytes([raw[cursor], raw[cursor + 1]]));
                cursor += 2;
                if raw.len() != cursor + len {
                    return Err(EmbeddedAtpError::MalformedWireFrame(
                        "invalid reject reason length".to_owned(),
                    ));
                }
                let reason = String::from_utf8_lossy(&raw[cursor..cursor + len]).into_owned();
                Ok(Self::Reject {
                    version,
                    transfer_id,
                    reason,
                })
            }
            _ => Err(EmbeddedAtpError::MalformedWireFrame(format!(
                "unknown frame tag {tag}"
            ))),
        }
    }
}

struct RegisteredPeer {
    connection_id: ConnectionId,
    peer_addr: SocketAddr,
    negotiated_version: u32,
    grant: PeerGrant,
    reserved_bytes: usize,
    inflight_transfers: usize,
}

struct QueuedPacket {
    transfer_id: EmbeddedTransferId,
    packet: OutgoingPacket,
}

enum TransferState {
    Active,
    TerminalPendingRetirement,
}

struct OutboundTransferRecord {
    peer_id: EmbeddedPeerId,
    reserved_bytes: usize,
    state: TransferState,
    dropped_flag: Arc<AtomicBool>,
    terminal_outcome: Option<TransferTerminalOutcome>,
    terminal_outcome_count: u32,
}

struct InboundTransferRecord {
    peer_id: EmbeddedPeerId,
    reserved_bytes: usize,
    expected_payload_len: usize,
    expected_chunk_count: u32,
    expected_sha256: [u8; 32],
    received_chunks: BTreeMap<u32, Vec<u8>>,
    state: TransferState,
    terminal_outcome: Option<TransferTerminalOutcome>,
    terminal_outcome_count: u32,
    completed_payload: Option<CompletedInboundTransfer>,
}

/// Embeddable, caller-budgeted ATP transfer endpoint layered directly over a
/// shared [`ManagedQuicEndpoint`].
///
/// **Experimental:** not used by the runtime. See the [module](crate::net::atp::embedded).
pub struct EmbeddedAtpEndpoint<S: ExternalTransferSigner> {
    endpoint: ManagedQuicEndpoint,
    signer: S,
    version_range: ProtocolVersionRange,
    budget: CallerTransferBudget,
    peers: BTreeMap<EmbeddedPeerId, RegisteredPeer>,
    addr_to_peer: BTreeMap<SocketAddr, EmbeddedPeerId>,
    send_queue: VecDeque<QueuedPacket>,
    outbound: BTreeMap<EmbeddedTransferId, OutboundTransferRecord>,
    inbound: BTreeMap<EmbeddedTransferId, InboundTransferRecord>,
    retired_outcomes: BTreeMap<EmbeddedTransferId, (TransferTerminalOutcome, u32)>,
    total_reserved_bytes: usize,
    next_transfer_id: u64,
    shut_down: bool,
}

impl<S: ExternalTransferSigner> EmbeddedAtpEndpoint<S> {
    /// Construct an embedded ATP transfer endpoint bound to an existing
    /// [`ManagedQuicEndpoint`] and external signer.
    pub fn new(
        endpoint: ManagedQuicEndpoint,
        signer: S,
        version_range: ProtocolVersionRange,
        budget: CallerTransferBudget,
    ) -> Result<Self, EmbeddedAtpError> {
        budget.validate()?;
        Ok(Self {
            endpoint,
            signer,
            version_range,
            budget,
            peers: BTreeMap::new(),
            addr_to_peer: BTreeMap::new(),
            send_queue: VecDeque::new(),
            outbound: BTreeMap::new(),
            inbound: BTreeMap::new(),
            retired_outcomes: BTreeMap::new(),
            total_reserved_bytes: 0,
            next_transfer_id: 1,
            shut_down: false,
        })
    }

    /// Explicitly reports who drains packet work and retires terminal transfers.
    #[must_use]
    pub const fn retirement_owner(&self) -> RetirementOwner {
        RetirementOwner::CallerDriven
    }

    /// Local socket address of the shared [`ManagedQuicEndpoint`].
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    /// Borrow the underlying [`ManagedQuicEndpoint`].
    #[must_use]
    pub fn managed_endpoint(&self) -> &ManagedQuicEndpoint {
        &self.endpoint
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

    /// Register a peer on the shared [`ManagedQuicEndpoint`] after negotiating
    /// protocol version and validating its isolated [`PeerGrant`].
    ///
    /// A refused protocol version fails closed **before** registering a route
    /// or reserving any state.
    pub async fn register_peer(
        &mut self,
        cx: &Cx,
        peer_id: EmbeddedPeerId,
        connection_id: ConnectionId,
        peer_addr: SocketAddr,
        peer_versions: ProtocolVersionRange,
        grant: PeerGrant,
    ) -> Result<u32, EmbeddedAtpError> {
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }
        if self.peers.contains_key(&peer_id) {
            return Err(EmbeddedAtpError::DuplicatePeer(peer_id));
        }
        grant.validate()?;
        let negotiated_version = self.version_range.negotiate(peer_versions)?;
        self.endpoint
            .register_peer_route(cx, connection_id, peer_addr)
            .await?;
        self.peers.insert(
            peer_id,
            RegisteredPeer {
                connection_id,
                peer_addr,
                negotiated_version,
                grant,
                reserved_bytes: 0,
                inflight_transfers: 0,
            },
        );
        self.addr_to_peer.insert(peer_addr, peer_id);
        Ok(negotiated_version)
    }

    /// Snapshot global caller budget and send-queue utilization.
    #[must_use]
    pub fn budget_snapshot(&self) -> EndpointBudgetSnapshot {
        let mut active_transfers = 0usize;
        let mut pending_retirement_transfers = 0usize;
        let mut pending_retirement_bytes = 0usize;
        for rec in self.outbound.values() {
            match rec.state {
                TransferState::Active => active_transfers += 1,
                TransferState::TerminalPendingRetirement => {
                    pending_retirement_transfers += 1;
                    pending_retirement_bytes += rec.reserved_bytes;
                }
            }
        }
        for rec in self.inbound.values() {
            match rec.state {
                TransferState::Active => active_transfers += 1,
                TransferState::TerminalPendingRetirement => {
                    pending_retirement_transfers += 1;
                    pending_retirement_bytes += rec.reserved_bytes;
                }
            }
        }
        EndpointBudgetSnapshot {
            total_budget_bytes: self.budget.total_memory_budget_bytes,
            max_accepted_transfer_bytes: self.budget.max_accepted_transfer_bytes(),
            reserved_bytes: self.total_reserved_bytes,
            available_bytes: self
                .budget
                .total_memory_budget_bytes
                .saturating_sub(self.total_reserved_bytes),
            pending_retirement_bytes,
            active_transfers,
            pending_retirement_transfers,
            queued_send_packets: self.send_queue.len(),
            available_send_slots: self
                .budget
                .max_send_queue_depth
                .saturating_sub(self.send_queue.len()),
        }
    }

    /// Snapshot isolated grant accounting for one peer.
    #[must_use]
    pub fn peer_budget_snapshot(&self, peer_id: EmbeddedPeerId) -> Option<PeerBudgetSnapshot> {
        self.peers.get(&peer_id).map(|p| PeerBudgetSnapshot {
            grant_max_bytes: p.grant.max_bytes,
            grant_max_inflight: p.grant.max_inflight_transfers,
            reserved_bytes: p.reserved_bytes,
            inflight_transfers: p.inflight_transfers,
            negotiated_version: p.negotiated_version,
        })
    }

    /// Admit an outbound transfer for `peer_id` against the caller's budget,
    /// the peer's isolated grant, and the bounded send admission queue.
    ///
    /// - Rejects oversize payloads (`> max_accepted_transfer_bytes()`),
    ///   exhausted caller/peer grants, or a full send queue **before**
    ///   allocating any transfer buffer or mutating any peer's grant.
    /// - Once admitted, invokes [`ExternalTransferSigner::sign_manifest`]. If
    ///   the signer declines, the transfer transitions to
    ///   [`TransferTerminalOutcome::DeclinedBySigner`] and holds its reserved
    ///   capacity until the caller explicitly retires it.
    pub fn start_send(
        &mut self,
        cx: &Cx,
        peer_id: EmbeddedPeerId,
        payload: &[u8],
    ) -> Result<TransferCompletionHandle, EmbeddedAtpError> {
        if cx.checkpoint().is_err() {
            return Err(EmbeddedAtpError::Endpoint(ManagedEndpointError::Cancelled));
        }
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }

        // Enforce caller-derived maximum accepted transfer size FIRST (zero allocation).
        let max_accepted = self.budget.max_accepted_transfer_bytes();
        if payload.len() > max_accepted {
            return Err(EmbeddedAtpError::ExceedsCallerCeiling {
                payload_bytes: payload.len(),
                max_accepted_bytes: max_accepted,
            });
        }

        let reservation = self.budget.reservation_for_payload(payload.len()).ok_or(
            EmbeddedAtpError::ExceedsCallerCeiling {
                payload_bytes: payload.len(),
                max_accepted_bytes: max_accepted,
            },
        )?;

        let total_inflight = self.outbound.len() + self.inbound.len();
        if total_inflight >= self.budget.max_concurrent_transfers {
            return Err(EmbeddedAtpError::ConcurrentTransferLimitReached {
                limit: self.budget.max_concurrent_transfers,
            });
        }

        let global_available = self
            .budget
            .total_memory_budget_bytes
            .saturating_sub(self.total_reserved_bytes);
        if reservation > global_available {
            return Err(EmbeddedAtpError::BudgetExhausted {
                required_bytes: reservation,
                available_bytes: global_available,
            });
        }

        let peer = self
            .peers
            .get(&peer_id)
            .ok_or(EmbeddedAtpError::UnknownPeer(peer_id))?;
        let peer_available = peer.grant.max_bytes.saturating_sub(peer.reserved_bytes);
        if reservation > peer_available {
            return Err(EmbeddedAtpError::BudgetExhausted {
                required_bytes: reservation,
                available_bytes: peer_available,
            });
        }
        if peer.inflight_transfers >= peer.grant.max_inflight_transfers {
            return Err(EmbeddedAtpError::ConcurrentTransferLimitReached {
                limit: peer.grant.max_inflight_transfers,
            });
        }

        let chunk_count = if payload.is_empty() {
            1usize
        } else {
            payload.len().div_ceil(self.budget.max_chunk_payload_bytes)
        };
        let required_packets = 1usize + chunk_count;
        let available_slots = self
            .budget
            .max_send_queue_depth
            .saturating_sub(self.send_queue.len());
        if required_packets > available_slots {
            return Err(EmbeddedAtpError::SendQueueFull {
                required_packets,
                available_slots,
            });
        }

        // All admission checks passed: commit reservation under caller + peer grants.
        let transfer_id = EmbeddedTransferId(self.next_transfer_id);
        self.next_transfer_id += 1;

        let peer_cid = peer.connection_id.as_bytes().to_vec();
        let peer_addr = peer.peer_addr;
        let negotiated_version = peer.negotiated_version;

        self.total_reserved_bytes += reservation;
        if let Some(peer_mut) = self.peers.get_mut(&peer_id) {
            peer_mut.reserved_bytes += reservation;
            peer_mut.inflight_transfers += 1;
        }

        let dropped_flag = Arc::new(AtomicBool::new(false));
        let payload_sha256: [u8; 32] = Sha256::digest(payload).into();
        let sign_req = TransferSignatureRequest {
            protocol_version: negotiated_version,
            transfer_id,
            peer_cid: peer_cid.clone(),
            payload_len: payload.len() as u64,
            chunk_count: chunk_count as u32,
            payload_sha256,
        };

        // Invoke external signer AFTER admission so a declined signature produces
        // a tracked terminal outcome whose capacity returns ONLY after retirement.
        match self.signer.sign_manifest(&sign_req) {
            Ok(signature) => {
                let manifest_frame = WireFrame::Manifest {
                    version: negotiated_version,
                    transfer_id,
                    peer_cid,
                    payload_len: payload.len() as u64,
                    chunk_count: chunk_count as u32,
                    payload_sha256,
                    signature,
                };
                self.send_queue.push_back(QueuedPacket {
                    transfer_id,
                    packet: OutgoingPacket {
                        dst_addr: peer_addr,
                        data: manifest_frame.encode(),
                        send_time: None,
                    },
                });
                if payload.is_empty() {
                    let chunk_frame = WireFrame::Chunk {
                        version: negotiated_version,
                        transfer_id,
                        chunk_index: 0,
                        data: Vec::new(),
                    };
                    self.send_queue.push_back(QueuedPacket {
                        transfer_id,
                        packet: OutgoingPacket {
                            dst_addr: peer_addr,
                            data: chunk_frame.encode(),
                            send_time: None,
                        },
                    });
                } else {
                    for (idx, chunk) in payload
                        .chunks(self.budget.max_chunk_payload_bytes)
                        .enumerate()
                    {
                        let chunk_frame = WireFrame::Chunk {
                            version: negotiated_version,
                            transfer_id,
                            chunk_index: idx as u32,
                            data: chunk.to_vec(),
                        };
                        self.send_queue.push_back(QueuedPacket {
                            transfer_id,
                            packet: OutgoingPacket {
                                dst_addr: peer_addr,
                                data: chunk_frame.encode(),
                                send_time: None,
                            },
                        });
                    }
                }
                self.outbound.insert(
                    transfer_id,
                    OutboundTransferRecord {
                        peer_id,
                        reserved_bytes: reservation,
                        state: TransferState::Active,
                        dropped_flag: Arc::clone(&dropped_flag),
                        terminal_outcome: None,
                        terminal_outcome_count: 0,
                    },
                );
            }
            Err(err) => {
                self.outbound.insert(
                    transfer_id,
                    OutboundTransferRecord {
                        peer_id,
                        reserved_bytes: reservation,
                        state: TransferState::TerminalPendingRetirement,
                        dropped_flag: Arc::clone(&dropped_flag),
                        terminal_outcome: Some(TransferTerminalOutcome::DeclinedBySigner {
                            reason: err.to_string(),
                        }),
                        terminal_outcome_count: 1,
                    },
                );
            }
        }

        Ok(TransferCompletionHandle {
            transfer_id,
            peer_id,
            dropped_flag,
            disarmed: false,
        })
    }

    /// Explicitly cancel an admitted outbound transfer.
    ///
    /// Purges unsent packets belonging only to `transfer_id` from the bounded
    /// send queue and transitions the transfer to a single
    /// [`TransferTerminalOutcome::Cancelled`] (if not already terminal).
    /// Reserved capacity stays held until explicit retirement.
    pub fn cancel_transfer(
        &mut self,
        transfer_id: EmbeddedTransferId,
        reason: impl Into<String>,
    ) -> Result<(), EmbeddedAtpError> {
        let rec = self
            .outbound
            .get_mut(&transfer_id)
            .ok_or(EmbeddedAtpError::UnknownTransfer(transfer_id))?;
        self.send_queue.retain(|q| q.transfer_id != transfer_id);
        if matches!(rec.state, TransferState::Active) {
            rec.state = TransferState::TerminalPendingRetirement;
            rec.terminal_outcome = Some(TransferTerminalOutcome::Cancelled {
                reason: reason.into(),
            });
            rec.terminal_outcome_count += 1;
        }
        Ok(())
    }

    /// Inspect the single terminal outcome of an active/unretired/retired
    /// transfer (if it has reached one).
    #[must_use]
    pub fn transfer_outcome(
        &self,
        transfer_id: EmbeddedTransferId,
    ) -> Option<&TransferTerminalOutcome> {
        if let Some(rec) = self.outbound.get(&transfer_id) {
            return rec.terminal_outcome.as_ref();
        }
        if let Some(rec) = self.inbound.get(&transfer_id) {
            return rec.terminal_outcome.as_ref();
        }
        self.retired_outcomes
            .get(&transfer_id)
            .map(|(outcome, _)| outcome)
    }

    /// Exact number of terminal outcomes ever recorded for `transfer_id`
    /// (must be `0` while active and strictly `1` once terminal/retired).
    #[must_use]
    pub fn terminal_outcome_count(&self, transfer_id: EmbeddedTransferId) -> u32 {
        if let Some(rec) = self.outbound.get(&transfer_id) {
            return rec.terminal_outcome_count;
        }
        if let Some(rec) = self.inbound.get(&transfer_id) {
            return rec.terminal_outcome_count;
        }
        self.retired_outcomes
            .get(&transfer_id)
            .map_or(0, |(_, count)| *count)
    }

    /// Take the verified inbound payload for a completed inbound transfer
    /// (capacity remains held until [`Self::retire_transfer`] / [`Self::drain_retired`]).
    pub fn take_completed_inbound(
        &mut self,
        transfer_id: EmbeddedTransferId,
    ) -> Option<CompletedInboundTransfer> {
        self.inbound
            .get_mut(&transfer_id)
            .and_then(|rec| rec.completed_payload.take())
    }

    /// List inbound transfer identifiers that have completed and are ready for
    /// caller consumption / retirement.
    #[must_use]
    pub fn completed_inbound_ids(&self) -> Vec<EmbeddedTransferId> {
        self.inbound
            .iter()
            .filter_map(|(&id, rec)| {
                matches!(
                    rec.terminal_outcome,
                    Some(TransferTerminalOutcome::Completed { .. })
                )
                .then_some(id)
            })
            .collect()
    }

    /// Execute one caller-driven packet processing turn on the shared
    /// [`ManagedQuicEndpoint`]:
    /// 1. Detect any dropped [`TransferCompletionHandle`]s and transition them
    ///    to [`TransferTerminalOutcome::DroppedCompletion`] (holding capacity
    ///    until retirement).
    /// 2. Transmit up to `max_send_packets` queued datagrams via
    ///    [`ManagedQuicEndpoint::send_packets_batch`].
    /// 3. Non-blockingly receive up to `max_recv_packets` datagrams via
    ///    [`ManagedQuicEndpoint::try_receive_packets_batch`] and process wire
    ///    frames against caller budgets, peer grants, protocol version, and
    ///    external signer verification.
    pub async fn drive_once(
        &mut self,
        cx: &Cx,
        max_send_packets: usize,
        max_recv_packets: usize,
    ) -> Result<DriveTurnReport, EmbeddedAtpError> {
        if cx.checkpoint().is_err() {
            return Err(EmbeddedAtpError::Endpoint(ManagedEndpointError::Cancelled));
        }
        if self.shut_down {
            return Err(EmbeddedAtpError::ShutDown);
        }

        let mut report = DriveTurnReport::default();

        // 1. Observe dropped completion handles before flushing sends so
        // abandoned transfers do not transmit further unsent packets.
        let mut newly_dropped = Vec::new();
        for (&tid, rec) in &mut self.outbound {
            if matches!(rec.state, TransferState::Active)
                && rec.dropped_flag.load(Ordering::Acquire)
            {
                rec.state = TransferState::TerminalPendingRetirement;
                rec.terminal_outcome = Some(TransferTerminalOutcome::DroppedCompletion {
                    reason: "caller dropped completion handle prior to retirement".to_owned(),
                });
                rec.terminal_outcome_count += 1;
                newly_dropped.push(tid);
                report.newly_terminal += 1;
            }
        }
        if !newly_dropped.is_empty() {
            self.send_queue
                .retain(|q| !newly_dropped.contains(&q.transfer_id));
        }

        // 2. Transmit bounded outbound batch over ManagedQuicEndpoint.
        let send_n = max_send_packets.min(self.send_queue.len());
        if send_n > 0 {
            let mut to_send = Vec::with_capacity(send_n);
            for _ in 0..send_n {
                if let Some(item) = self.send_queue.pop_front() {
                    to_send.push(item.packet);
                }
            }
            let batch_res = self.endpoint.send_packets_batch(cx, &to_send).await?;
            report.packets_sent = batch_res.packets_processed;
        }

        // 3. Receive ready datagrams from ManagedQuicEndpoint and process them.
        if max_recv_packets > 0 {
            let received = self
                .endpoint
                .try_receive_packets_batch(cx, max_recv_packets)?;
            report.packets_received = received.len();
            for pkt in received {
                if self.handle_received_packet(pkt) {
                    report.newly_terminal += 1;
                }
            }
        }

        Ok(report)
    }

    fn handle_received_packet(&mut self, pkt: ReceivedPacket) -> bool {
        let Ok(frame) = WireFrame::decode(&pkt.data) else {
            return false;
        };
        let Some(&peer_id) = self.addr_to_peer.get(&pkt.src_addr) else {
            return false;
        };
        match frame {
            WireFrame::Manifest {
                version,
                transfer_id,
                peer_cid,
                payload_len,
                chunk_count,
                payload_sha256,
                signature,
            } => self.handle_inbound_manifest(
                peer_id,
                pkt.src_addr,
                version,
                transfer_id,
                peer_cid,
                payload_len,
                chunk_count,
                payload_sha256,
                signature,
            ),
            WireFrame::Chunk {
                version,
                transfer_id,
                chunk_index,
                data,
            } => self.handle_inbound_chunk(
                peer_id,
                pkt.src_addr,
                version,
                transfer_id,
                chunk_index,
                data,
            ),
            WireFrame::Ack {
                version,
                transfer_id,
                verified_bytes,
                chunks_delivered,
                payload_sha256,
            } => self.handle_outbound_ack(
                peer_id,
                version,
                transfer_id,
                verified_bytes,
                chunks_delivered,
                payload_sha256,
            ),
            WireFrame::Reject {
                version,
                transfer_id,
                reason,
            } => self.handle_outbound_reject(peer_id, version, transfer_id, reason),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_inbound_manifest(
        &mut self,
        peer_id: EmbeddedPeerId,
        peer_addr: SocketAddr,
        version: u32,
        transfer_id: EmbeddedTransferId,
        peer_cid: Vec<u8>,
        payload_len: u64,
        chunk_count: u32,
        payload_sha256: [u8; 32],
        signature: Vec<u8>,
    ) -> bool {
        if self.inbound.contains_key(&transfer_id) {
            return false;
        }
        let Some(peer) = self.peers.get(&peer_id) else {
            return false;
        };
        if version != peer.negotiated_version {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                peer.negotiated_version,
                format!("version {version} refused"),
            );
            return false;
        }
        let Ok(payload_usize) = usize::try_from(payload_len) else {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                "payload exceeds caller ceiling".to_owned(),
            );
            return false;
        };
        let max_accepted = self.budget.max_accepted_transfer_bytes();
        if payload_usize > max_accepted {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                format!("payload {payload_usize} exceeds caller ceiling {max_accepted}"),
            );
            return false;
        }
        let Some(reservation) = self.budget.reservation_for_payload(payload_usize) else {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                "payload reservation overflow".to_owned(),
            );
            return false;
        };
        let total_inflight = self.outbound.len() + self.inbound.len();
        let global_available = self
            .budget
            .total_memory_budget_bytes
            .saturating_sub(self.total_reserved_bytes);
        let peer_available = peer.grant.max_bytes.saturating_sub(peer.reserved_bytes);
        if total_inflight >= self.budget.max_concurrent_transfers
            || reservation > global_available
            || reservation > peer_available
            || peer.inflight_transfers >= peer.grant.max_inflight_transfers
        {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                "caller or peer grant exhausted".to_owned(),
            );
            return false;
        }

        let verify_req = TransferSignatureRequest {
            protocol_version: version,
            transfer_id,
            peer_cid,
            payload_len,
            chunk_count,
            payload_sha256,
        };
        if let Err(err) = self.signer.verify_manifest(&verify_req, &signature) {
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                format!("signature verification failed: {err}"),
            );
            return false;
        }

        // Admitted under caller + peer grants.
        self.total_reserved_bytes += reservation;
        if let Some(peer_mut) = self.peers.get_mut(&peer_id) {
            peer_mut.reserved_bytes += reservation;
            peer_mut.inflight_transfers += 1;
        }
        self.inbound.insert(
            transfer_id,
            InboundTransferRecord {
                peer_id,
                reserved_bytes: reservation,
                expected_payload_len: payload_usize,
                expected_chunk_count: chunk_count,
                expected_sha256: payload_sha256,
                received_chunks: BTreeMap::new(),
                state: TransferState::Active,
                terminal_outcome: None,
                terminal_outcome_count: 0,
                completed_payload: None,
            },
        );
        false
    }

    fn handle_inbound_chunk(
        &mut self,
        peer_id: EmbeddedPeerId,
        peer_addr: SocketAddr,
        version: u32,
        transfer_id: EmbeddedTransferId,
        chunk_index: u32,
        data: Vec<u8>,
    ) -> bool {
        let Some(rec) = self.inbound.get_mut(&transfer_id) else {
            return false;
        };
        if rec.peer_id != peer_id || !matches!(rec.state, TransferState::Active) {
            return false;
        }
        if chunk_index >= rec.expected_chunk_count {
            return false;
        }
        rec.received_chunks.entry(chunk_index).or_insert(data);
        if rec.received_chunks.len() as u32 != rec.expected_chunk_count {
            return false;
        }

        // Reassemble and verify exact byte length + SHA-256 before acknowledging.
        let mut assembled = Vec::with_capacity(rec.expected_payload_len);
        for idx in 0..rec.expected_chunk_count {
            if let Some(chunk) = rec.received_chunks.get(&idx) {
                assembled.extend_from_slice(chunk);
            }
        }
        let actual_digest: [u8; 32] = Sha256::digest(&assembled).into();
        if assembled.len() != rec.expected_payload_len || actual_digest != rec.expected_sha256 {
            rec.state = TransferState::TerminalPendingRetirement;
            rec.terminal_outcome = Some(TransferTerminalOutcome::RejectedByPeer {
                reason: "payload digest mismatch".to_owned(),
            });
            rec.terminal_outcome_count += 1;
            self.enqueue_control_reject(
                transfer_id,
                peer_addr,
                version,
                "payload digest mismatch".to_owned(),
            );
            return true;
        }

        let verified_bytes = assembled.len() as u64;
        let chunks_delivered = rec.expected_chunk_count;
        rec.state = TransferState::TerminalPendingRetirement;
        rec.terminal_outcome = Some(TransferTerminalOutcome::Completed {
            bytes_transferred: verified_bytes,
            chunks_delivered,
            payload_sha256: actual_digest,
        });
        rec.terminal_outcome_count += 1;
        rec.completed_payload = Some(CompletedInboundTransfer {
            transfer_id,
            peer_id,
            payload: assembled,
            payload_sha256: actual_digest,
        });

        let ack = WireFrame::Ack {
            version,
            transfer_id,
            verified_bytes,
            chunks_delivered,
            payload_sha256: actual_digest,
        };
        if self.send_queue.len() < self.budget.max_send_queue_depth {
            self.send_queue.push_back(QueuedPacket {
                transfer_id,
                packet: OutgoingPacket {
                    dst_addr: peer_addr,
                    data: ack.encode(),
                    send_time: None,
                },
            });
        }
        true
    }

    fn handle_outbound_ack(
        &mut self,
        peer_id: EmbeddedPeerId,
        version: u32,
        transfer_id: EmbeddedTransferId,
        verified_bytes: u64,
        chunks_delivered: u32,
        payload_sha256: [u8; 32],
    ) -> bool {
        let Some(peer) = self.peers.get(&peer_id) else {
            return false;
        };
        if version != peer.negotiated_version {
            return false;
        }
        let Some(rec) = self.outbound.get_mut(&transfer_id) else {
            return false;
        };
        if rec.peer_id != peer_id || !matches!(rec.state, TransferState::Active) {
            return false;
        }
        rec.state = TransferState::TerminalPendingRetirement;
        rec.terminal_outcome = Some(TransferTerminalOutcome::Completed {
            bytes_transferred: verified_bytes,
            chunks_delivered,
            payload_sha256,
        });
        rec.terminal_outcome_count += 1;
        true
    }

    fn handle_outbound_reject(
        &mut self,
        peer_id: EmbeddedPeerId,
        version: u32,
        transfer_id: EmbeddedTransferId,
        reason: String,
    ) -> bool {
        let Some(peer) = self.peers.get(&peer_id) else {
            return false;
        };
        if version != peer.negotiated_version {
            return false;
        }
        let Some(rec) = self.outbound.get_mut(&transfer_id) else {
            return false;
        };
        if rec.peer_id != peer_id || !matches!(rec.state, TransferState::Active) {
            return false;
        }
        self.send_queue.retain(|q| q.transfer_id != transfer_id);
        rec.state = TransferState::TerminalPendingRetirement;
        rec.terminal_outcome = Some(TransferTerminalOutcome::RejectedByPeer { reason });
        rec.terminal_outcome_count += 1;
        true
    }

    fn enqueue_control_reject(
        &mut self,
        transfer_id: EmbeddedTransferId,
        peer_addr: SocketAddr,
        version: u32,
        reason: String,
    ) {
        if self.send_queue.len() < self.budget.max_send_queue_depth {
            let reject = WireFrame::Reject {
                version,
                transfer_id,
                reason,
            };
            self.send_queue.push_back(QueuedPacket {
                transfer_id,
                packet: OutgoingPacket {
                    dst_addr: peer_addr,
                    data: reject.encode(),
                    send_time: None,
                },
            });
        }
    }

    /// Explicitly retire one terminal transfer, returning its reserved caller
    /// budget and peer grant capacity and returning its single
    /// [`TransferTerminalOutcome`].
    pub fn retire_transfer(
        &mut self,
        transfer_id: EmbeddedTransferId,
    ) -> Result<TransferTerminalOutcome, EmbeddedAtpError> {
        if let Some(rec) = self.outbound.get(&transfer_id) {
            if matches!(rec.state, TransferState::Active) {
                return Err(EmbeddedAtpError::TransferStillActive(transfer_id));
            }
            let removed = self
                .outbound
                .remove(&transfer_id)
                .expect("checked outbound entry");
            self.release_capacity(removed.peer_id, removed.reserved_bytes);
            self.send_queue.retain(|q| q.transfer_id != transfer_id);
            let outcome = removed
                .terminal_outcome
                .expect("terminal transfer must hold one outcome");
            self.retired_outcomes.insert(
                transfer_id,
                (outcome.clone(), removed.terminal_outcome_count),
            );
            return Ok(outcome);
        }
        if let Some(rec) = self.inbound.get(&transfer_id) {
            if matches!(rec.state, TransferState::Active) {
                return Err(EmbeddedAtpError::TransferStillActive(transfer_id));
            }
            let removed = self
                .inbound
                .remove(&transfer_id)
                .expect("checked inbound entry");
            self.release_capacity(removed.peer_id, removed.reserved_bytes);
            let outcome = removed
                .terminal_outcome
                .expect("terminal inbound transfer must hold one outcome");
            self.retired_outcomes.insert(
                transfer_id,
                (outcome.clone(), removed.terminal_outcome_count),
            );
            return Ok(outcome);
        }
        Err(EmbeddedAtpError::UnknownTransfer(transfer_id))
    }

    /// Explicitly retire every currently terminal transfer (both outbound and
    /// inbound), returning their `(transfer_id, outcome)` pairs and releasing
    /// their reserved capacity.
    pub fn drain_retired(&mut self) -> Vec<(EmbeddedTransferId, TransferTerminalOutcome)> {
        let mut ready = Vec::new();
        for (&tid, rec) in &self.outbound {
            if matches!(rec.state, TransferState::TerminalPendingRetirement) {
                ready.push(tid);
            }
        }
        for (&tid, rec) in &self.inbound {
            if matches!(rec.state, TransferState::TerminalPendingRetirement) {
                ready.push(tid);
            }
        }
        let mut retired = Vec::with_capacity(ready.len());
        for tid in ready {
            if let Ok(outcome) = self.retire_transfer(tid) {
                retired.push((tid, outcome));
            }
        }
        retired
    }

    fn release_capacity(&mut self, peer_id: EmbeddedPeerId, reserved_bytes: usize) {
        self.total_reserved_bytes = self.total_reserved_bytes.saturating_sub(reserved_bytes);
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.reserved_bytes = peer.reserved_bytes.saturating_sub(reserved_bytes);
            peer.inflight_transfers = peer.inflight_transfers.saturating_sub(1);
        }
    }

    /// Gracefully shut down this embedded endpoint: cancels any still-active
    /// transfers with a single terminal outcome, retires all terminal work so
    /// zero caller budget leaks, and shuts down the shared [`ManagedQuicEndpoint`].
    pub async fn shutdown(
        &mut self,
        cx: &Cx,
    ) -> Result<Vec<(EmbeddedTransferId, TransferTerminalOutcome)>, EmbeddedAtpError> {
        self.shut_down = true;
        self.send_queue.clear();
        for rec in self.outbound.values_mut() {
            if matches!(rec.state, TransferState::Active) {
                rec.state = TransferState::TerminalPendingRetirement;
                rec.terminal_outcome = Some(TransferTerminalOutcome::Cancelled {
                    reason: "endpoint shutdown".to_owned(),
                });
                rec.terminal_outcome_count += 1;
            }
        }
        for rec in self.inbound.values_mut() {
            if matches!(rec.state, TransferState::Active) {
                rec.state = TransferState::TerminalPendingRetirement;
                rec.terminal_outcome = Some(TransferTerminalOutcome::Cancelled {
                    reason: "endpoint shutdown".to_owned(),
                });
                rec.terminal_outcome_count += 1;
            }
        }
        let retired = self.drain_retired();
        self.endpoint.shutdown(cx).await?;
        Ok(retired)
    }
}
