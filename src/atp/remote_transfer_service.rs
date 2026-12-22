//! Live ATP relay, deferred mailbox, and multi-donor swarm transfer service.
//!
//! Connects the relay, mailbox, and swarm modes to real socket-backed
//! multi-process services and the `asupersync atp` CLI with explicit mode
//! negotiation, per-transfer identities, expiry, quota, cancellation,
//! metadata-visibility boundaries, recipient authorization, durable
//! intermediary acceptance distinct from recipient delivery/verified commit,
//! crash+resume recovery, and reuse of the #99 budget and #100
//! [`JointTransportSession`] AEAD authentication and final SHA-256 verification
//! rules.

#![forbid(unsafe_code)]

use crate::net::atp::crypto::transport_session::{
    ATP_JOINT_CRYPTO_VERSION_V1, JointTransportSession, ProtectedPayloadKind, ProtectedWirePacket,
    SessionRole, SessionRootKey, TransportChannel, TransportCipherSuite, TransportProtectionPolicy,
};
use crate::net::atp::relay::{ProofTag, RelayReservationId, RelayTransport};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Wire protocol version for the live ATP remote transfer service.
pub const REMOTE_TRANSFER_PROTOCOL_VERSION: u32 = 1;
/// Schema version for durable state, receipts, and CLI JSON outputs.
pub const REMOTE_TRANSFER_SCHEMA_VERSION: &str = "atp-remote-transfer-v1";

const AUTH_MAC_DOMAIN: &[u8] = b"asupersync:atp:remote-transfer-auth:v1\0";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_CHUNK_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_RECORDS_PER_EPOCH: u64 = 1_048_576;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Transfer execution mode negotiated between endpoints and intermediaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteTransferMode {
    /// Local direct endpoint-to-endpoint transfer (NOT valid remote-mode evidence).
    Direct,
    /// Live opaque relay forwarding between separate endpoints.
    Relay,
    /// Deferred store-and-forward mailbox for disconnected/asynchronous recipients.
    DeferredMailbox,
    /// Multi-donor piece-verified swarm retrieval.
    Swarm,
}

impl RemoteTransferMode {
    /// Stable wire/CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::DeferredMailbox => "deferred_mailbox",
            Self::Swarm => "swarm",
        }
    }

    /// Parse mode label from CLI/config strings.
    pub fn parse_label(raw: &str) -> Result<Self, RemoteTransferError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct),
            "relay" => Ok(Self::Relay),
            "mailbox" | "deferred_mailbox" | "deferred-mailbox" => Ok(Self::DeferredMailbox),
            "swarm" => Ok(Self::Swarm),
            other => Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "unknown remote transfer mode '{other}' (expected direct, relay, mailbox, or swarm)"
                ),
            }),
        }
    }
}

/// Service capability profile advertised by a live intermediary or donor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteServiceProfile {
    /// Supports live opaque relay transfers only.
    RelayOnly,
    /// Supports deferred mailbox transfers only.
    MailboxOnly,
    /// Supports both live relay and deferred mailbox transfers.
    RelayAndMailbox,
    /// Supports authenticated swarm donor piece serving only.
    SwarmDonor,
}

impl RemoteServiceProfile {
    /// Stable profile label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RelayOnly => "relay_only",
            Self::MailboxOnly => "mailbox_only",
            Self::RelayAndMailbox => "relay_and_mailbox",
            Self::SwarmDonor => "swarm_donor",
        }
    }

    /// Parse profile label from CLI/config strings.
    pub fn parse_label(raw: &str) -> Result<Self, RemoteTransferError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "relay" | "relay-only" | "relay_only" => Ok(Self::RelayOnly),
            "mailbox" | "mailbox-only" | "mailbox_only" => Ok(Self::MailboxOnly),
            "relay-mailbox" | "relay_and_mailbox" | "both" | "full" => Ok(Self::RelayAndMailbox),
            "swarm" | "swarm-donor" | "swarm_donor" => Ok(Self::SwarmDonor),
            other => Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "unknown service profile '{other}' (expected relay, mailbox, relay-mailbox, or swarm-donor)"
                ),
            }),
        }
    }

    /// Modes supported by this profile.
    #[must_use]
    pub fn supported_modes(self) -> Vec<RemoteTransferMode> {
        match self {
            Self::RelayOnly => vec![RemoteTransferMode::Relay],
            Self::MailboxOnly => vec![RemoteTransferMode::DeferredMailbox],
            Self::RelayAndMailbox => {
                vec![RemoteTransferMode::Relay, RemoteTransferMode::DeferredMailbox]
            }
            Self::SwarmDonor => vec![RemoteTransferMode::Swarm],
        }
    }

    /// Modes visibly unavailable on this profile with explicit reasons.
    #[must_use]
    pub fn unavailable_modes(self) -> Vec<UnavailableModeRecord> {
        let supported = self.supported_modes();
        let all = [
            RemoteTransferMode::Direct,
            RemoteTransferMode::Relay,
            RemoteTransferMode::DeferredMailbox,
            RemoteTransferMode::Swarm,
        ];
        all.into_iter()
            .filter(|mode| !supported.contains(mode))
            .map(|mode| UnavailableModeRecord {
                mode,
                reason: match (self, mode) {
                    (_, RemoteTransferMode::Direct) => {
                        "direct_transfer_not_served_by_intermediary_or_donor".to_owned()
                    }
                    (Self::RelayOnly, RemoteTransferMode::DeferredMailbox) => {
                        "profile_relay_only_does_not_enable_deferred_mailbox".to_owned()
                    }
                    (Self::MailboxOnly, RemoteTransferMode::Relay) => {
                        "profile_mailbox_only_does_not_enable_live_relay".to_owned()
                    }
                    (Self::SwarmDonor, RemoteTransferMode::Relay) => {
                        "profile_swarm_donor_does_not_enable_live_relay".to_owned()
                    }
                    (Self::SwarmDonor, RemoteTransferMode::DeferredMailbox) => {
                        "profile_swarm_donor_does_not_enable_deferred_mailbox".to_owned()
                    }
                    (_, RemoteTransferMode::Swarm) => {
                        "intermediary_profile_does_not_serve_swarm_donor_pieces".to_owned()
                    }
                    _ => "mode_not_supported_by_profile".to_owned(),
                },
            })
            .collect()
    }
}

/// Explicitly reported unavailable mode on a live endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableModeRecord {
    /// Mode that is unavailable.
    pub mode: RemoteTransferMode,
    /// Machine-readable refusal reason.
    pub reason: String,
}

/// Metadata visibility contract between endpoints and the intermediary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataVisibility {
    /// Intermediary observes only routing/quota metadata (`transfer_id`,
    /// `sender_peer`, `recipient_peer`, ciphertext byte counts, chunk count,
    /// expiry). Plaintext bytes, original filename, and plaintext SHA-256
    /// remain inside the end-to-end `#100` AEAD envelope.
    IntermediaryOpaque,
}

/// Explicit provenance proving which execution path produced a transfer receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransferEvidenceProvenance {
    /// Local direct endpoint-to-endpoint transfer (rejected as remote-mode evidence).
    LocalDirectLoopback {
        /// Local target address.
        target_addr: String,
    },
    /// Transfer traversed a live opaque relay process.
    LiveRelayIntermediary {
        /// Relay listening address.
        relay_addr: String,
        /// OS PID of the relay process that accepted the ciphertext.
        intermediary_pid: u32,
        /// OS PID of the sender process.
        sender_pid: u32,
        /// OS PID of the receiver process that verified and committed the payload.
        receiver_pid: u32,
    },
    /// Transfer traversed a durable deferred mailbox process while recipient was offline.
    LiveDeferredMailbox {
        /// Mailbox listening address.
        mailbox_addr: String,
        /// OS PID of the mailbox process at acceptance.
        intermediary_accept_pid: u32,
        /// OS PID of the mailbox process at recipient pickup (may differ after crash+restart).
        intermediary_deliver_pid: u32,
        /// OS PID of the sender process.
        sender_pid: u32,
        /// OS PID of the receiver process.
        receiver_pid: u32,
    },
    /// Transfer assembled and verified from one or more independent swarm donor processes.
    LiveMultiDonorSwarm {
        /// Donor addresses queried during retrieval.
        donor_addrs: Vec<String>,
        /// Donor OS PIDs that contributed verified chunks.
        verified_donor_pids: Vec<u32>,
        /// OS PID of the receiver process.
        receiver_pid: u32,
    },
}

/// Lifecycle stage of a transfer, separating durable intermediary acceptance
/// from recipient delivery and final verified commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteTransferStage {
    /// Transfer reservation created on intermediary; chunks still uploading.
    UploadingToIntermediary,
    /// Intermediary durably persisted all opaque ciphertext chunks.
    /// NOT delivered to recipient and NOT verified/committed by recipient.
    IntermediaryAccepted,
    /// Recipient fetched a subset of chunks into durable staging (resumable).
    RecipientPartialStaging,
    /// Recipient authenticated all chunks, verified full plaintext SHA-256,
    /// and atomically published the destination file.
    RecipientVerifiedCommit,
    /// Cancelled before verified commit; intermediary storage reclaimed.
    Cancelled,
    /// Expired past `expires_at_unix_ms`; intermediary storage reclaimed.
    Expired,
}

/// Registered principal credential for HMAC-authenticated RPCs.
///
/// Custom `Debug` redacts `auth_token` so secrets never leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePeerAccount {
    /// Canonical peer identity label (e.g. `"alice"`, `"bob"`).
    pub peer_id: String,
    /// Shared authentication secret for RPC authentication.
    pub auth_token: String,
}

impl fmt::Debug for RemotePeerAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemotePeerAccount")
            .field("peer_id", &self.peer_id)
            .field("auth_token", &"<redacted>")
            .finish()
    }
}

/// Quota policy enforced by a live relay/mailbox intermediary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediaryQuotaPolicy {
    /// Maximum total ciphertext bytes stored across all active transfers.
    pub max_total_bytes: u64,
    /// Maximum number of concurrent active transfers.
    pub max_active_transfers: usize,
    /// Maximum ciphertext bytes stored for any single recipient.
    pub max_per_recipient_bytes: u64,
    /// Maximum single transfer TTL in milliseconds.
    pub max_ttl_ms: u64,
}

impl Default for IntermediaryQuotaPolicy {
    fn default() -> Self {
        Self {
            max_total_bytes: 64 * 1024 * 1024,
            max_active_transfers: 256,
            max_per_recipient_bytes: 32 * 1024 * 1024,
            max_ttl_ms: 86_400_000,
        }
    }
}

/// Bounded retry and resource budget for `#99` transfer admission and `#106` swarm pulls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTransferBudget {
    /// Maximum permitted plaintext payload size in bytes.
    pub max_payload_bytes: u64,
    /// Maximum chunk fetch retries per individual chunk.
    pub max_retries_per_chunk: u32,
    /// Maximum total chunk pull attempts across all donors.
    pub max_total_attempts: u32,
    /// Socket read/write timeout per request in milliseconds.
    pub request_timeout_ms: u64,
}

impl Default for RemoteTransferBudget {
    fn default() -> Self {
        Self {
            max_payload_bytes: 64 * 1024 * 1024,
            max_retries_per_chunk: 4,
            max_total_attempts: 256,
            request_timeout_ms: 3_000,
        }
    }
}

/// Client mode-negotiation offer sent before any transfer operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeNegotiationOffer {
    /// Desired transfer mode.
    pub requested_mode: RemoteTransferMode,
    /// Offered `#100` AEAD suites (empty or unprotected is refused).
    pub cipher_suites: Vec<String>,
    /// Required metadata visibility level.
    pub metadata_visibility: MetadataVisibility,
    /// Whether plaintext downgrade is requested (always refused).
    pub allow_plaintext: bool,
}

impl ModeNegotiationOffer {
    /// Construct a standard AEAD-protected offer for `requested_mode`.
    #[must_use]
    pub fn protected(requested_mode: RemoteTransferMode) -> Self {
        Self {
            requested_mode,
            cipher_suites: vec![
                "chacha20_poly1305".to_owned(),
                "aes256_gcm".to_owned(),
            ],
            metadata_visibility: MetadataVisibility::IntermediaryOpaque,
            allow_plaintext: false,
        }
    }
}

/// Explicit negotiation receipt returned by a live intermediary or donor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeNegotiationDecision {
    /// Protocol version.
    pub protocol_version: u32,
    /// Service profile running on the remote endpoint.
    pub service_profile: RemoteServiceProfile,
    /// Negotiated transfer mode.
    pub negotiated_mode: RemoteTransferMode,
    /// Negotiated `#100` AEAD cipher suite label.
    pub negotiated_cipher_suite: String,
    /// Enforced metadata visibility contract.
    pub metadata_visibility: MetadataVisibility,
    /// Modes supported by this endpoint.
    pub supported_modes: Vec<RemoteTransferMode>,
    /// Modes visibly unavailable on this endpoint.
    pub unavailable_modes: Vec<UnavailableModeRecord>,
    /// Confirms intermediary acceptance is distinct from delivery & verified commit.
    pub durable_acceptance_distinct_from_commit: bool,
    /// OS PID of the remote service answering the negotiation.
    pub remote_pid: u32,
}

/// Durable receipt issued when an intermediary accepts ciphertext.
///
/// Explicitly distinguishes durable intermediary acceptance from recipient
/// delivery and end-to-end verified commit (`delivered_to_recipient == false`,
/// `verified_commit == false`, `verified_bytes == 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediaryAcceptanceReceipt {
    /// Schema version.
    pub schema_version: String,
    /// Unique per-transfer identifier.
    pub transfer_id: String,
    /// Hex-encoded 128-bit relay reservation identifier (`RelayReservationId`).
    pub reservation_id: String,
    /// Negotiated remote mode (`Relay` or `DeferredMailbox`).
    pub mode: RemoteTransferMode,
    /// Relay transport code (`atp_relay_tcp_tls_443`).
    pub relay_transport_code: String,
    /// Authenticated sender identity.
    pub sender_peer: String,
    /// Authorized recipient identity.
    pub recipient_peer: String,
    /// Lifecycle stage (`IntermediaryAccepted`).
    pub stage: RemoteTransferStage,
    /// Intermediary address that durably stored the encrypted chunks.
    pub intermediary_addr: String,
    /// OS PID of the intermediary at acceptance.
    pub intermediary_pid: u32,
    /// Durable acceptance identifier carried into final recipient receipt.
    pub acceptance_id: String,
    /// Number of opaque encrypted chunks persisted.
    pub total_chunks: u32,
    /// Total opaque ciphertext bytes persisted (includes AEAD framing).
    pub accepted_ciphertext_bytes: u64,
    /// Metadata visibility enforced by the intermediary.
    pub metadata_visibility: MetadataVisibility,
    /// Explicit proof that intermediary acceptance is NOT delivery.
    pub delivered_to_recipient: bool,
    /// Explicit proof that intermediary acceptance is NOT verified commit.
    pub verified_commit: bool,
    /// Bytes verified by the recipient (always `0` at intermediary acceptance).
    pub verified_bytes: u64,
    /// Acceptance timestamp (Unix ms).
    pub accepted_at_unix_ms: u64,
    /// Expiration deadline (Unix ms).
    pub expires_at_unix_ms: u64,
}

/// Status view of a transfer held by a live intermediary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediaryTransferSummary {
    /// Unique transfer ID.
    pub transfer_id: String,
    /// Hex-encoded 128-bit reservation ID (`RelayReservationId`).
    pub reservation_id: String,
    /// Durable acceptance ID (present once all chunks are accepted).
    pub acceptance_id: Option<String>,
    /// Negotiated mode.
    pub mode: RemoteTransferMode,
    /// Sender peer ID.
    pub sender_peer: String,
    /// Authorized recipient peer ID.
    pub recipient_peer: String,
    /// Current stage on the intermediary.
    pub stage: RemoteTransferStage,
    /// Metadata visibility policy.
    pub metadata_visibility: MetadataVisibility,
    /// Total chunks declared.
    pub total_chunks: u32,
    /// Chunks durably persisted on the intermediary.
    pub stored_chunks: u32,
    /// Ciphertext bytes durably persisted on the intermediary.
    pub stored_ciphertext_bytes: u64,
    /// Whether the recipient has acknowledged verified commit.
    pub recipient_commit_acknowledged: bool,
    /// Created timestamp (Unix ms).
    pub created_at_unix_ms: u64,
    /// Expiration timestamp (Unix ms).
    pub expires_at_unix_ms: u64,
    /// Whether plaintext metadata is hidden from the intermediary.
    pub plaintext_hidden_from_intermediary: bool,
}

/// Intermediary quota & expiry accounting snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediaryStatusSnapshot {
    /// Service profile.
    pub service_profile: RemoteServiceProfile,
    /// OS PID of the intermediary process.
    pub pid: u32,
    /// Active non-terminal transfers.
    pub active_transfers: usize,
    /// Ciphertext bytes currently charged against quota.
    pub used_bytes: u64,
    /// Configured total quota limit.
    pub max_total_bytes: u64,
    /// Number of transfers expired & cleaned up since creation (persisted).
    pub expired_cleaned_count: u64,
    /// Number of transfers cancelled & cleaned up since creation (persisted).
    pub cancelled_cleaned_count: u64,
    /// Number of transfers whose verified commit was acknowledged by recipient.
    pub committed_count: u64,
    /// Whether intermediary restarted from prior durable disk state.
    pub recovered_from_disk: bool,
}

/// Final end-to-end verified commit receipt minted ONLY by the recipient after
/// full AEAD decryption, SHA-256 verification, fsync, and atomic publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTransferReceipt {
    /// Schema version.
    pub schema_version: String,
    /// Transfer identifier.
    pub transfer_id: String,
    /// Mode used to retrieve the transfer.
    pub mode: RemoteTransferMode,
    /// Authenticated sender identity.
    pub sender_peer: String,
    /// Authenticated recipient identity.
    pub recipient_peer: String,
    /// Final lifecycle stage (`RecipientVerifiedCommit`).
    pub stage: RemoteTransferStage,
    /// Durable intermediary acceptance ID carried forward for receipt continuity
    /// (`Some` for relay/mailbox, `None` for swarm/direct).
    pub intermediary_acceptance_id: Option<String>,
    /// Final atomically published output path.
    pub destination_path: String,
    /// Original logical filename decoded from the AEAD-protected manifest.
    pub logical_filename: String,
    /// Verified plaintext byte length.
    pub verified_bytes: u64,
    /// Hex-encoded SHA-256 of the verified plaintext payload.
    pub plaintext_sha256: String,
    /// Total chunks verified.
    pub verified_chunks: u32,
    /// Chunks recovered from prior durable staging checkpoint on resume.
    pub resumed_chunks: u32,
    /// Duplicate chunk deliveries safely ignored without double-counting.
    pub duplicate_chunks_ignored: u64,
    /// Corrupt/inconsistent chunk deliveries rejected by AEAD/SHA-256.
    pub corrupt_chunks_rejected: u64,
    /// Late/timed-out chunk attempts retried within budget.
    pub timeout_retries: u64,
    /// Total chunk pull attempts executed across all donors/intermediary.
    pub total_chunk_attempts: u64,
    /// Negotiated `#100` AEAD cipher suite.
    pub negotiated_cipher_suite: String,
    /// Explicit execution provenance separating local direct vs live remote modes.
    pub evidence_provenance: TransferEvidenceProvenance,
    /// Timestamp when recipient verified and atomically committed (Unix ms).
    pub committed_at_unix_ms: u64,
}

/// Typed failure modes for remote ATP transfers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteTransferError {
    /// Invalid caller input or malformed path/ID.
    InvalidArgument { detail: String },
    /// Requested mode/profile/security combination is visibly unavailable.
    UnsupportedCombination {
        requested_mode: RemoteTransferMode,
        service_profile: RemoteServiceProfile,
        reason: String,
    },
    /// Unprotected/plaintext downgrade refused (`#100` policy).
    UnprotectedDowngradeDenied { detail: String },
    /// Peer authentication failed or caller is not the authorized recipient/sender.
    Unauthorized { detail: String },
    /// Transfer expired before completion.
    TransferExpired {
        transfer_id: String,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    },
    /// Transfer was explicitly cancelled.
    TransferCancelled { transfer_id: String },
    /// Intermediary quota limit exceeded.
    QuotaExceeded {
        requested_bytes: u64,
        used_bytes: u64,
        limit_bytes: u64,
    },
    /// `#99` payload/retry budget exhausted.
    BudgetExhausted { detail: String },
    /// `#100` AEAD decryption or SHA-256 verification failed.
    IntegrityVerificationFailed { detail: String },
    /// Transfer ID was not found on intermediary or donor.
    NotFound { transfer_id: String },
    /// Evidence check rejected a local direct transfer or mismatched mode receipt.
    InvalidModeEvidence {
        expected_mode: RemoteTransferMode,
        detail: String,
    },
    /// Transport or filesystem I/O failure.
    Io { detail: String },
}

impl fmt::Display for RemoteTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument { detail } => write!(f, "invalid argument: {detail}"),
            Self::UnsupportedCombination {
                requested_mode,
                service_profile,
                reason,
            } => write!(
                f,
                "unsupported mode combination: mode '{}' is unavailable on profile '{}' ({reason})",
                requested_mode.as_str(),
                service_profile.as_str()
            ),
            Self::UnprotectedDowngradeDenied { detail } => {
                write!(f, "unprotected downgrade denied: {detail}")
            }
            Self::Unauthorized { detail } => write!(f, "unauthorized: {detail}"),
            Self::TransferExpired {
                transfer_id,
                expires_at_unix_ms,
                now_unix_ms,
            } => write!(
                f,
                "transfer '{transfer_id}' expired at {expires_at_unix_ms} (now {now_unix_ms})"
            ),
            Self::TransferCancelled { transfer_id } => {
                write!(f, "transfer '{transfer_id}' was cancelled")
            }
            Self::QuotaExceeded {
                requested_bytes,
                used_bytes,
                limit_bytes,
            } => write!(
                f,
                "quota exceeded: requested {requested_bytes} bytes with {used_bytes}/{limit_bytes} used"
            ),
            Self::BudgetExhausted { detail } => write!(f, "transfer budget exhausted: {detail}"),
            Self::IntegrityVerificationFailed { detail } => {
                write!(f, "integrity verification failed: {detail}")
            }
            Self::NotFound { transfer_id } => write!(f, "transfer '{transfer_id}' not found"),
            Self::InvalidModeEvidence {
                expected_mode,
                detail,
            } => write!(
                f,
                "invalid evidence for remote mode '{}': {detail}",
                expected_mode.as_str()
            ),
            Self::Io { detail } => write!(f, "I/O error: {detail}"),
        }
    }
}

impl std::error::Error for RemoteTransferError {}

/// Verify that `receipt` is admissible evidence for `expected_mode`.
///
/// Explicitly rejects `TransferEvidenceProvenance::LocalDirectLoopback` and any
/// mode/provenance mismatch so a local direct transfer can NEVER be counted as
/// evidence for `Relay`, `DeferredMailbox`, or `Swarm`.
pub fn verify_remote_mode_evidence(
    expected_mode: RemoteTransferMode,
    receipt: &RemoteTransferReceipt,
) -> Result<(), RemoteTransferError> {
    if expected_mode == RemoteTransferMode::Direct {
        return Err(RemoteTransferError::InvalidModeEvidence {
            expected_mode,
            detail: "expected_mode must be a remote mode (relay, deferred_mailbox, or swarm)"
                .to_owned(),
        });
    }
    if receipt.stage != RemoteTransferStage::RecipientVerifiedCommit {
        return Err(RemoteTransferError::InvalidModeEvidence {
            expected_mode,
            detail: format!(
                "receipt stage is {:?}, not RecipientVerifiedCommit",
                receipt.stage
            ),
        });
    }
    if receipt.mode != expected_mode {
        return Err(RemoteTransferError::InvalidModeEvidence {
            expected_mode,
            detail: format!(
                "receipt recorded mode '{}' instead of '{}'",
                receipt.mode.as_str(),
                expected_mode.as_str()
            ),
        });
    }
    match (expected_mode, &receipt.evidence_provenance) {
        (_, TransferEvidenceProvenance::LocalDirectLoopback { target_addr }) => {
            Err(RemoteTransferError::InvalidModeEvidence {
                expected_mode,
                detail: format!(
                    "local direct loopback transfer to '{target_addr}' cannot be counted as evidence for remote mode '{}'",
                    expected_mode.as_str()
                ),
            })
        }
        (
            RemoteTransferMode::Relay,
            TransferEvidenceProvenance::LiveRelayIntermediary {
                intermediary_pid,
                sender_pid,
                receiver_pid,
                ..
            },
        ) => {
            if *intermediary_pid == 0 || *sender_pid == 0 || *receiver_pid == 0 {
                return Err(RemoteTransferError::InvalidModeEvidence {
                    expected_mode,
                    detail: "relay provenance missing live process IDs".to_owned(),
                });
            }
            if receipt.intermediary_acceptance_id.is_none() {
                return Err(RemoteTransferError::InvalidModeEvidence {
                    expected_mode,
                    detail: "relay receipt missing durable intermediary_acceptance_id".to_owned(),
                });
            }
            Ok(())
        }
        (
            RemoteTransferMode::DeferredMailbox,
            TransferEvidenceProvenance::LiveDeferredMailbox {
                intermediary_accept_pid,
                intermediary_deliver_pid,
                sender_pid,
                receiver_pid,
                ..
            },
        ) => {
            if *intermediary_accept_pid == 0
                || *intermediary_deliver_pid == 0
                || *sender_pid == 0
                || *receiver_pid == 0
            {
                return Err(RemoteTransferError::InvalidModeEvidence {
                    expected_mode,
                    detail: "mailbox provenance missing live process IDs".to_owned(),
                });
            }
            if receipt.intermediary_acceptance_id.is_none() {
                return Err(RemoteTransferError::InvalidModeEvidence {
                    expected_mode,
                    detail: "mailbox receipt missing durable intermediary_acceptance_id".to_owned(),
                });
            }
            Ok(())
        }
        (
            RemoteTransferMode::Swarm,
            TransferEvidenceProvenance::LiveMultiDonorSwarm {
                verified_donor_pids,
                receiver_pid,
                ..
            },
        ) => {
            if verified_donor_pids.is_empty() || *receiver_pid == 0 {
                return Err(RemoteTransferError::InvalidModeEvidence {
                    expected_mode,
                    detail: "swarm provenance missing live donor or receiver PIDs".to_owned(),
                });
            }
            Ok(())
        }
        _ => Err(RemoteTransferError::InvalidModeEvidence {
            expected_mode,
            detail: format!(
                "provenance {:?} does not match expected remote mode '{}'",
                receipt.evidence_provenance,
                expected_mode.as_str()
            ),
        }),
    }
}

/// Build a `LocalDirectLoopback` receipt for negative evidence tests (or direct
/// CLI transfers) so callers can explicitly distinguish direct transfers from
/// remote modes.
#[must_use]
pub fn direct_transfer_receipt(
    transfer_id: impl Into<String>,
    sender_peer: impl Into<String>,
    recipient_peer: impl Into<String>,
    target_addr: impl Into<String>,
    destination_path: impl Into<String>,
    logical_filename: impl Into<String>,
    verified_bytes: u64,
    plaintext_sha256: impl Into<String>,
) -> RemoteTransferReceipt {
    RemoteTransferReceipt {
        schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
        transfer_id: transfer_id.into(),
        mode: RemoteTransferMode::Direct,
        sender_peer: sender_peer.into(),
        recipient_peer: recipient_peer.into(),
        stage: RemoteTransferStage::RecipientVerifiedCommit,
        intermediary_acceptance_id: None,
        destination_path: destination_path.into(),
        logical_filename: logical_filename.into(),
        verified_bytes,
        plaintext_sha256: plaintext_sha256.into(),
        verified_chunks: 1,
        resumed_chunks: 0,
        duplicate_chunks_ignored: 0,
        corrupt_chunks_rejected: 0,
        timeout_retries: 0,
        total_chunk_attempts: 1,
        negotiated_cipher_suite: "direct_unwrapped".to_owned(),
        evidence_provenance: TransferEvidenceProvenance::LocalDirectLoopback {
            target_addr: target_addr.into(),
        },
        committed_at_unix_ms: now_unix_ms(),
    }
}

// ---------------------------------------------------------------------------
// Internal end-to-end AEAD manifest & chunk helpers (#100 JointTransportSession)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedEndToEndManifest {
    transfer_id: String,
    logical_filename: String,
    plaintext_len: u64,
    plaintext_sha256: String,
    chunk_size: usize,
    chunk_sha256s: Vec<String>,
    sender_pid: u32,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

fn generate_transfer_id() -> Result<String, RemoteTransferError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|err| RemoteTransferError::Io {
        detail: format!("entropy unavailable for transfer ID: {err}"),
    })?;
    Ok(format!("atp-xfer-{}", hex::encode(raw)))
}

fn generate_reservation_id() -> Result<RelayReservationId, RemoteTransferError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|err| RemoteTransferError::Io {
        detail: format!("entropy unavailable for reservation ID: {err}"),
    })?;
    let val = u128::from_be_bytes(raw) | 1;
    RelayReservationId::new(val).map_err(|err| RemoteTransferError::Io {
        detail: format!("invalid reservation ID: {err}"),
    })
}

fn derive_session_id(transfer_id: &str) -> [u8; 16] {
    let digest = Sha256::digest(format!("asupersync:atp:remote:session:{transfer_id}").as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn derive_e2e_root_key(
    shared_secret: &[u8],
    transfer_id: &str,
) -> Result<SessionRootKey, RemoteTransferError> {
    let mut h = Sha256::new();
    h.update(b"asupersync:atp:remote:e2e-root:v1\0");
    h.update(shared_secret);
    h.update(b"\0");
    h.update(transfer_id.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&h.finalize());
    SessionRootKey::new(key).map_err(|err| RemoteTransferError::IntegrityVerificationFailed {
        detail: format!("invalid E2E session root key: {err}"),
    })
}

fn parse_cipher_suite(label: &str) -> Result<TransportCipherSuite, RemoteTransferError> {
    match label.trim().to_ascii_lowercase().as_str() {
        "chacha20_poly1305" | "chacha20-poly1305" => Ok(TransportCipherSuite::ChaCha20Poly1305),
        "aes256_gcm" | "aes-256-gcm" => Ok(TransportCipherSuite::Aes256Gcm),
        other => Err(RemoteTransferError::UnprotectedDowngradeDenied {
            detail: format!("unsupported or unprotected cipher suite '{other}'"),
        }),
    }
}

fn cipher_suite_label(suite: TransportCipherSuite) -> &'static str {
    match suite {
        TransportCipherSuite::ChaCha20Poly1305 => "chacha20_poly1305",
        TransportCipherSuite::Aes256Gcm => "aes256_gcm",
    }
}

fn negotiate_aead_suite(
    offer: &ModeNegotiationOffer,
) -> Result<TransportCipherSuite, RemoteTransferError> {
    if offer.allow_plaintext {
        return Err(RemoteTransferError::UnprotectedDowngradeDenied {
            detail: "plaintext downgrade is forbidden for remote ATP transfers".to_owned(),
        });
    }
    if offer.cipher_suites.is_empty() {
        return Err(RemoteTransferError::UnprotectedDowngradeDenied {
            detail: "empty cipher suite list refused".to_owned(),
        });
    }
    let mut offered = Vec::with_capacity(offer.cipher_suites.len());
    for label in &offer.cipher_suites {
        offered.push(parse_cipher_suite(label)?);
    }
    for &preferred in &[
        TransportCipherSuite::ChaCha20Poly1305,
        TransportCipherSuite::Aes256Gcm,
    ] {
        if offered.contains(&preferred) {
            let policy = TransportProtectionPolicy {
                required_suite: preferred,
                min_version: ATP_JOINT_CRYPTO_VERSION_V1,
                max_version: ATP_JOINT_CRYPTO_VERSION_V1,
                max_records_per_epoch: DEFAULT_MAX_RECORDS_PER_EPOCH,
                max_packet_payload_bytes: MAX_FRAME_BYTES,
            };
            let (_ver, suite) = policy
                .negotiate(ATP_JOINT_CRYPTO_VERSION_V1, Some(preferred))
                .map_err(|err| RemoteTransferError::UnprotectedDowngradeDenied {
                    detail: format!("AEAD cipher negotiation failed: {err}"),
                })?;
            return Ok(suite);
        }
    }
    Err(RemoteTransferError::UnprotectedDowngradeDenied {
        detail: "no mutually supported AEAD cipher suite".to_owned(),
    })
}

/// Seal a single chunk or manifest packet using a chunk-scoped `#100`
/// `JointTransportSession` so chunks can be retrieved in arbitrary order
/// (including across multi-donor swarm peers and crash+resume boundaries)
/// while still enforcing strict AEAD confidentiality, AAD binding, and
/// tamper-proof key separation per `(transfer_id, chunk_index)`.
fn seal_e2e_packet(
    shared_secret: &[u8],
    transfer_id: &str,
    suite: TransportCipherSuite,
    chunk_scope: &str,
    payload_kind: ProtectedPayloadKind,
    plaintext: &[u8],
) -> Result<Vec<u8>, RemoteTransferError> {
    let scoped_id = format!("{transfer_id}:{chunk_scope}");
    let root = derive_e2e_root_key(shared_secret, &scoped_id)?;
    let policy = TransportProtectionPolicy {
        required_suite: suite,
        min_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_records_per_epoch: DEFAULT_MAX_RECORDS_PER_EPOCH,
        max_packet_payload_bytes: MAX_FRAME_BYTES,
    };
    let mut session = JointTransportSession::establish(
        SessionRole::Initiator,
        derive_session_id(&scoped_id),
        scoped_id,
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(suite),
        policy,
        &root,
    )
    .map_err(|err| RemoteTransferError::IntegrityVerificationFailed {
        detail: format!("AEAD session establish failed: {err}"),
    })?;
    let channel = match payload_kind {
        ProtectedPayloadKind::DataSymbol => TransportChannel::UdpSymbols,
        _ => TransportChannel::TcpControl,
    };
    let pkt = session.seal(channel, payload_kind, plaintext).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("AEAD seal failed: {err}"),
        }
    })?;
    Ok(pkt.to_bytes())
}

fn open_e2e_packet(
    shared_secret: &[u8],
    transfer_id: &str,
    suite: TransportCipherSuite,
    chunk_scope: &str,
    expected_kind: ProtectedPayloadKind,
    sealed_packet: &[u8],
) -> Result<Vec<u8>, RemoteTransferError> {
    let scoped_id = format!("{transfer_id}:{chunk_scope}");
    let root = derive_e2e_root_key(shared_secret, &scoped_id)?;
    let policy = TransportProtectionPolicy {
        required_suite: suite,
        min_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_version: ATP_JOINT_CRYPTO_VERSION_V1,
        max_records_per_epoch: DEFAULT_MAX_RECORDS_PER_EPOCH,
        max_packet_payload_bytes: MAX_FRAME_BYTES,
    };
    let mut session = JointTransportSession::establish(
        SessionRole::Responder,
        derive_session_id(&scoped_id),
        scoped_id,
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(suite),
        policy,
        &root,
    )
    .map_err(|err| RemoteTransferError::IntegrityVerificationFailed {
        detail: format!("AEAD responder establish failed: {err}"),
    })?;
    let wire_pkt = ProtectedWirePacket::from_bytes(sealed_packet).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("malformed AEAD wire packet for {chunk_scope}: {err}"),
        }
    })?;
    if wire_pkt.payload_kind != expected_kind {
        return Err(RemoteTransferError::IntegrityVerificationFailed {
            detail: format!(
                "unexpected payload kind {:?} (expected {expected_kind:?}) for {chunk_scope}",
                wire_pkt.payload_kind
            ),
        });
    }
    let channel = match expected_kind {
        ProtectedPayloadKind::DataSymbol => TransportChannel::UdpSymbols,
        _ => TransportChannel::TcpControl,
    };
    session.open(channel, &wire_pkt).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("AEAD verification failed for {chunk_scope}: {err}"),
        }
    })
}

fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), RemoteTransferError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| RemoteTransferError::Io {
            detail: format!("create parent dir '{}': {err}", parent.display()),
        })?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("create temp file '{}': {err}", tmp.display()),
            })?;
        f.write_all(data).map_err(|err| RemoteTransferError::Io {
            detail: format!("write temp file '{}': {err}", tmp.display()),
        })?;
        f.sync_all().map_err(|err| RemoteTransferError::Io {
            detail: format!("fsync temp file '{}': {err}", tmp.display()),
        })?;
    }
    fs::rename(&tmp, path).map_err(|err| RemoteTransferError::Io {
        detail: format!("atomic rename '{}' -> '{}': {err}", tmp.display(), path.display()),
    })
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), RemoteTransferError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| RemoteTransferError::Io {
        detail: format!("serialize JSON: {err}"),
    })?;
    atomic_write_bytes(path, &bytes)
}

fn compute_auth_mac(
    auth_token: &str,
    caller_peer: &str,
    nonce: &str,
    payload_bytes: &[u8],
) -> String {
    let mut mac = HmacSha256::new_from_slice(auth_token.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(AUTH_MAC_DOMAIN);
    mac.update(caller_peer.as_bytes());
    mac.update(b"\0");
    mac.update(nonce.as_bytes());
    mac.update(b"\0");
    mac.update(payload_bytes);
    hex::encode(mac.finalize().into_bytes())
}

fn verify_auth_mac(
    auth_token: &str,
    caller_peer: &str,
    nonce: &str,
    payload_bytes: &[u8],
    provided_hex: &str,
) -> bool {
    let Ok(provided) = hex::decode(provided_hex) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(auth_token.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(AUTH_MAC_DOMAIN);
    mac.update(caller_peer.as_bytes());
    mac.update(b"\0");
    mac.update(nonce.as_bytes());
    mac.update(b"\0");
    mac.update(payload_bytes);
    mac.verify_slice(&provided).is_ok()
}

fn write_framed_json<T: Serialize>(
    stream: &mut TcpStream,
    value: &T,
) -> Result<(), RemoteTransferError> {
    let payload = serde_json::to_vec(value).map_err(|err| RemoteTransferError::Io {
        detail: format!("encode RPC frame: {err}"),
    })?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(RemoteTransferError::BudgetExhausted {
            detail: format!("RPC frame size {} exceeds max {MAX_FRAME_BYTES}", payload.len()),
        });
    }
    let len_be = u32::try_from(payload.len())
        .map_err(|_| RemoteTransferError::BudgetExhausted {
            detail: "RPC frame exceeds u32".to_owned(),
        })?
        .to_be_bytes();
    stream
        .write_all(&len_be)
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("write RPC frame: {err}"),
        })
}

fn read_framed_json<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
) -> Result<T, RemoteTransferError> {
    let mut len_be = [0u8; 4];
    stream
        .read_exact(&mut len_be)
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("read RPC frame length: {err}"),
        })?;
    let len = usize::try_from(u32::from_be_bytes(len_be)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(RemoteTransferError::Io {
            detail: format!("invalid RPC frame length {len}"),
        });
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("read RPC frame body: {err}"),
        })?;
    serde_json::from_slice(&buf).map_err(|err| RemoteTransferError::Io {
        detail: format!("decode RPC frame JSON: {err}"),
    })
}

// ---------------------------------------------------------------------------
// Wire RPC protocol
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedRpcEnvelope {
    protocol_version: u32,
    caller_peer: String,
    nonce: String,
    payload_json: String,
    auth_mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RemoteRpcRequest {
    Negotiate {
        offer: ModeNegotiationOffer,
    },
    Status,
    BeginIntermediaryTransfer {
        transfer_id: String,
        mode: RemoteTransferMode,
        recipient_peer: String,
        negotiated_cipher_suite: String,
        metadata_visibility: MetadataVisibility,
        total_chunks: u32,
        declared_ciphertext_bytes: u64,
        ttl_ms: u64,
        sender_pid: u32,
        sealed_manifest_hex: String,
    },
    PutOpaqueChunk {
        transfer_id: String,
        chunk_index: u32,
        sealed_chunk_hex: String,
        proof_tag_hex: String,
    },
    FinalizeIntermediaryAcceptance {
        transfer_id: String,
    },
    ListRecipientTransfers {
        mode: Option<RemoteTransferMode>,
    },
    GetTransferMetadata {
        transfer_id: String,
    },
    FetchOpaqueChunk {
        transfer_id: String,
        chunk_index: u32,
    },
    AckVerifiedCommit {
        transfer_id: String,
        receiver_pid: u32,
        committed_at_unix_ms: u64,
    },
    CancelTransfer {
        transfer_id: String,
    },
    CleanupExpired,
    /// Swarm donor RPC: fetch transfer envelope info (authorized recipient + expiry checked).
    SwarmDescribe {
        transfer_id: String,
    },
    /// Swarm donor RPC: fetch a single sealed chunk.
    SwarmFetchChunk {
        transfer_id: String,
        chunk_index: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum RemoteRpcResponse {
    Negotiated {
        decision: ModeNegotiationDecision,
    },
    Status {
        snapshot: IntermediaryStatusSnapshot,
    },
    TransferBegun {
        transfer_id: String,
        reservation_id: String,
        expires_at_unix_ms: u64,
        intermediary_pid: u32,
    },
    ChunkStored {
        transfer_id: String,
        chunk_index: u32,
        stored_chunks: u32,
        stored_ciphertext_bytes: u64,
    },
    Accepted {
        receipt: IntermediaryAcceptanceReceipt,
    },
    TransferList {
        transfers: Vec<IntermediaryTransferSummary>,
    },
    TransferMetadata {
        summary: IntermediaryTransferSummary,
        negotiated_cipher_suite: String,
        sender_pid: u32,
        intermediary_accept_pid: u32,
        intermediary_deliver_pid: u32,
        sealed_manifest_hex: String,
    },
    OpaqueChunk {
        transfer_id: String,
        chunk_index: u32,
        sealed_chunk_hex: String,
        proof_tag_hex: String,
        intermediary_pid: u32,
    },
    CommitAcknowledged {
        transfer_id: String,
        stage: RemoteTransferStage,
    },
    Cancelled {
        transfer_id: String,
        reclaimed_bytes: u64,
    },
    CleanupDone {
        expired_cleaned: u64,
        reclaimed_bytes: u64,
    },
    SwarmDescribed {
        transfer_id: String,
        sender_peer: String,
        recipient_peer: String,
        negotiated_cipher_suite: String,
        total_chunks: u32,
        expires_at_unix_ms: u64,
        donor_pid: u32,
        sealed_manifest_hex: String,
        available_chunks: Vec<u32>,
    },
    SwarmChunk {
        transfer_id: String,
        requested_chunk_index: u32,
        returned_chunk_index: u32,
        sealed_chunk_hex: String,
        donor_pid: u32,
    },
    Error {
        error: RemoteTransferError,
    },
}

// ---------------------------------------------------------------------------
// Durable Intermediary State (Relay + Deferred Mailbox)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DurableIntermediaryRecord {
    transfer_id: String,
    reservation_id: String,
    acceptance_id: Option<String>,
    mode: RemoteTransferMode,
    sender_peer: String,
    recipient_peer: String,
    negotiated_cipher_suite: String,
    metadata_visibility: MetadataVisibility,
    stage: RemoteTransferStage,
    total_chunks: u32,
    declared_ciphertext_bytes: u64,
    stored_chunk_indices: BTreeSet<u32>,
    stored_ciphertext_bytes: u64,
    created_at_unix_ms: u64,
    accepted_at_unix_ms: Option<u64>,
    expires_at_unix_ms: u64,
    sender_pid: u32,
    intermediary_accept_pid: u32,
    sealed_manifest_hex: String,
    chunk_proof_tags_hex: BTreeMap<u32, String>,
    recipient_commit_acknowledged: bool,
    recipient_committed_at_unix_ms: Option<u64>,
}

impl DurableIntermediaryRecord {
    fn to_summary(&self) -> IntermediaryTransferSummary {
        IntermediaryTransferSummary {
            transfer_id: self.transfer_id.clone(),
            reservation_id: self.reservation_id.clone(),
            acceptance_id: self.acceptance_id.clone(),
            mode: self.mode,
            sender_peer: self.sender_peer.clone(),
            recipient_peer: self.recipient_peer.clone(),
            stage: self.stage,
            metadata_visibility: self.metadata_visibility,
            total_chunks: self.total_chunks,
            stored_chunks: u32::try_from(self.stored_chunk_indices.len()).unwrap_or(u32::MAX),
            stored_ciphertext_bytes: self.stored_ciphertext_bytes,
            recipient_commit_acknowledged: self.recipient_commit_acknowledged,
            created_at_unix_ms: self.created_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
            plaintext_hidden_from_intermediary: self.metadata_visibility
                == MetadataVisibility::IntermediaryOpaque,
        }
    }

    fn is_quota_active(&self) -> bool {
        matches!(
            self.stage,
            RemoteTransferStage::UploadingToIntermediary
                | RemoteTransferStage::IntermediaryAccepted
                | RemoteTransferStage::RecipientPartialStaging
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DurableIntermediaryJournal {
    schema_version: String,
    records: BTreeMap<String, DurableIntermediaryRecord>,
    expired_cleaned_count: u64,
    cancelled_cleaned_count: u64,
    committed_count: u64,
}

struct IntermediaryState {
    profile: RemoteServiceProfile,
    data_dir: PathBuf,
    listen_addr: SocketAddr,
    quota: IntermediaryQuotaPolicy,
    accounts: BTreeMap<String, RemotePeerAccount>,
    journal: DurableIntermediaryJournal,
    recovered_from_disk: bool,
}

impl IntermediaryState {
    fn load_or_create(
        profile: RemoteServiceProfile,
        data_dir: PathBuf,
        listen_addr: SocketAddr,
        quota: IntermediaryQuotaPolicy,
        accounts: Vec<RemotePeerAccount>,
    ) -> Result<Self, RemoteTransferError> {
        fs::create_dir_all(data_dir.join("chunks")).map_err(|err| RemoteTransferError::Io {
            detail: format!("create intermediary data dir: {err}"),
        })?;
        let journal_path = data_dir.join("intermediary_state.json");
        let (journal, recovered_from_disk) = if journal_path.exists() {
            let bytes = fs::read(&journal_path).map_err(|err| RemoteTransferError::Io {
                detail: format!("read intermediary state '{}': {err}", journal_path.display()),
            })?;
            let mut parsed: DurableIntermediaryJournal =
                serde_json::from_slice(&bytes).map_err(|err| RemoteTransferError::Io {
                    detail: format!("parse intermediary state: {err}"),
                })?;
            if parsed.schema_version.is_empty() {
                parsed.schema_version = REMOTE_TRANSFER_SCHEMA_VERSION.to_owned();
            }
            (parsed, true)
        } else {
            (
                DurableIntermediaryJournal {
                    schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                    ..DurableIntermediaryJournal::default()
                },
                false,
            )
        };
        let mut account_map = BTreeMap::new();
        for acc in accounts {
            account_map.insert(acc.peer_id.clone(), acc);
        }
        let state = Self {
            profile,
            data_dir,
            listen_addr,
            quota,
            accounts: account_map,
            journal,
            recovered_from_disk,
        };
        state.persist()?;
        Ok(state)
    }

    fn journal_path(&self) -> PathBuf {
        self.data_dir.join("intermediary_state.json")
    }

    fn chunk_path(&self, transfer_id: &str, chunk_index: u32) -> PathBuf {
        self.data_dir
            .join("chunks")
            .join(transfer_id)
            .join(format!("chunk_{chunk_index:08}.sealed"))
    }

    fn persist(&self) -> Result<(), RemoteTransferError> {
        write_json_atomic(&self.journal_path(), &self.journal)
    }

    fn current_used_bytes(&self) -> u64 {
        self.journal
            .records
            .values()
            .filter(|rec| rec.is_quota_active())
            .map(|rec| rec.declared_ciphertext_bytes.max(rec.stored_ciphertext_bytes))
            .fold(0u64, u64::saturating_add)
    }

    fn current_recipient_bytes(&self, recipient: &str) -> u64 {
        self.journal
            .records
            .values()
            .filter(|rec| rec.is_quota_active() && rec.recipient_peer == recipient)
            .map(|rec| rec.declared_ciphertext_bytes.max(rec.stored_ciphertext_bytes))
            .fold(0u64, u64::saturating_add)
    }

    fn active_transfer_count(&self) -> usize {
        self.journal
            .records
            .values()
            .filter(|rec| rec.is_quota_active())
            .count()
    }

    fn remove_transfer_chunks(&self, transfer_id: &str) {
        let dir = self.data_dir.join("chunks").join(transfer_id);
        let _ = fs::remove_dir_all(&dir);
    }

    fn sweep_expired(&mut self, now: u64) -> Result<(u64, u64), RemoteTransferError> {
        let expired_ids: Vec<String> = self
            .journal
            .records
            .values()
            .filter(|rec| rec.is_quota_active() && now >= rec.expires_at_unix_ms)
            .map(|rec| rec.transfer_id.clone())
            .collect();
        if expired_ids.is_empty() {
            return Ok((0, 0));
        }
        let mut reclaimed_bytes = 0u64;
        for id in &expired_ids {
            if let Some(rec) = self.journal.records.get_mut(id) {
                reclaimed_bytes = reclaimed_bytes
                    .saturating_add(rec.declared_ciphertext_bytes.max(rec.stored_ciphertext_bytes));
                rec.stage = RemoteTransferStage::Expired;
                rec.stored_chunk_indices.clear();
                rec.stored_ciphertext_bytes = 0;
            }
            self.remove_transfer_chunks(id);
            self.journal.expired_cleaned_count =
                self.journal.expired_cleaned_count.saturating_add(1);
        }
        self.persist()?;
        Ok((u64::try_from(expired_ids.len()).unwrap_or(u64::MAX), reclaimed_bytes))
    }

    fn handle_request(
        &mut self,
        caller_peer: &str,
        req: RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
        let now = now_unix_ms();
        match req {
            RemoteRpcRequest::Negotiate { offer } => {
                let suite = negotiate_aead_suite(&offer)?;
                let supported = self.profile.supported_modes();
                if !supported.contains(&offer.requested_mode) {
                    let reason = self
                        .profile
                        .unavailable_modes()
                        .into_iter()
                        .find(|u| u.mode == offer.requested_mode)
                        .map_or_else(|| "mode_not_supported".to_owned(), |u| u.reason);
                    return Err(RemoteTransferError::UnsupportedCombination {
                        requested_mode: offer.requested_mode,
                        service_profile: self.profile,
                        reason,
                    });
                }
                Ok(RemoteRpcResponse::Negotiated {
                    decision: ModeNegotiationDecision {
                        protocol_version: REMOTE_TRANSFER_PROTOCOL_VERSION,
                        service_profile: self.profile,
                        negotiated_mode: offer.requested_mode,
                        negotiated_cipher_suite: cipher_suite_label(suite).to_owned(),
                        metadata_visibility: offer.metadata_visibility,
                        supported_modes: supported,
                        unavailable_modes: self.profile.unavailable_modes(),
                        durable_acceptance_distinct_from_commit: true,
                        remote_pid: std::process::id(),
                    },
                })
            }
            RemoteRpcRequest::Status => {
                let _ = self.sweep_expired(now)?;
                Ok(RemoteRpcResponse::Status {
                    snapshot: IntermediaryStatusSnapshot {
                        service_profile: self.profile,
                        pid: std::process::id(),
                        active_transfers: self.active_transfer_count(),
                        used_bytes: self.current_used_bytes(),
                        max_total_bytes: self.quota.max_total_bytes,
                        expired_cleaned_count: self.journal.expired_cleaned_count,
                        cancelled_cleaned_count: self.journal.cancelled_cleaned_count,
                        committed_count: self.journal.committed_count,
                        recovered_from_disk: self.recovered_from_disk,
                    },
                })
            }
            RemoteRpcRequest::BeginIntermediaryTransfer {
                transfer_id,
                mode,
                recipient_peer,
                negotiated_cipher_suite,
                metadata_visibility,
                total_chunks,
                declared_ciphertext_bytes,
                ttl_ms,
                sender_pid,
                sealed_manifest_hex,
            } => {
                let _ = self.sweep_expired(now)?;
                if !self.profile.supported_modes().contains(&mode) {
                    return Err(RemoteTransferError::UnsupportedCombination {
                        requested_mode: mode,
                        service_profile: self.profile,
                        reason: "mode_not_enabled_on_intermediary".to_owned(),
                    });
                }
                let _ = parse_cipher_suite(&negotiated_cipher_suite)?;
                if transfer_id.is_empty()
                    || transfer_id.contains('/')
                    || transfer_id.contains("..")
                    || total_chunks == 0
                {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: "invalid transfer_id or zero total_chunks".to_owned(),
                    });
                }
                if !self.accounts.contains_key(&recipient_peer) {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!("unknown recipient peer '{recipient_peer}'"),
                    });
                }
                if ttl_ms == 0 || ttl_ms > self.quota.max_ttl_ms {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "ttl_ms {ttl_ms} outside allowed range 1..={}",
                            self.quota.max_ttl_ms
                        ),
                    });
                }
                if self.journal.records.contains_key(&transfer_id) {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!("duplicate transfer_id '{transfer_id}'"),
                    });
                }
                let used = self.current_used_bytes();
                if used.saturating_add(declared_ciphertext_bytes) > self.quota.max_total_bytes {
                    return Err(RemoteTransferError::QuotaExceeded {
                        requested_bytes: declared_ciphertext_bytes,
                        used_bytes: used,
                        limit_bytes: self.quota.max_total_bytes,
                    });
                }
                let recipient_used = self.current_recipient_bytes(&recipient_peer);
                if recipient_used.saturating_add(declared_ciphertext_bytes)
                    > self.quota.max_per_recipient_bytes
                {
                    return Err(RemoteTransferError::QuotaExceeded {
                        requested_bytes: declared_ciphertext_bytes,
                        used_bytes: recipient_used,
                        limit_bytes: self.quota.max_per_recipient_bytes,
                    });
                }
                if self.active_transfer_count() >= self.quota.max_active_transfers {
                    return Err(RemoteTransferError::QuotaExceeded {
                        requested_bytes: declared_ciphertext_bytes,
                        used_bytes: u64::try_from(self.active_transfer_count()).unwrap_or(u64::MAX),
                        limit_bytes: u64::try_from(self.quota.max_active_transfers)
                            .unwrap_or(u64::MAX),
                    });
                }
                let reservation = generate_reservation_id()?;
                let reservation_hex = format!("{:032x}", reservation.get());
                let expires_at = now.saturating_add(ttl_ms);
                let rec = DurableIntermediaryRecord {
                    transfer_id: transfer_id.clone(),
                    reservation_id: reservation_hex.clone(),
                    acceptance_id: None,
                    mode,
                    sender_peer: caller_peer.to_owned(),
                    recipient_peer,
                    negotiated_cipher_suite,
                    metadata_visibility,
                    stage: RemoteTransferStage::UploadingToIntermediary,
                    total_chunks,
                    declared_ciphertext_bytes,
                    stored_chunk_indices: BTreeSet::new(),
                    stored_ciphertext_bytes: 0,
                    created_at_unix_ms: now,
                    accepted_at_unix_ms: None,
                    expires_at_unix_ms: expires_at,
                    sender_pid,
                    intermediary_accept_pid: std::process::id(),
                    sealed_manifest_hex,
                    chunk_proof_tags_hex: BTreeMap::new(),
                    recipient_commit_acknowledged: false,
                    recipient_committed_at_unix_ms: None,
                };
                self.journal.records.insert(transfer_id.clone(), rec);
                self.persist()?;
                Ok(RemoteRpcResponse::TransferBegun {
                    transfer_id,
                    reservation_id: reservation_hex,
                    expires_at_unix_ms: expires_at,
                    intermediary_pid: std::process::id(),
                })
            }
            RemoteRpcRequest::PutOpaqueChunk {
                transfer_id,
                chunk_index,
                sealed_chunk_hex,
                proof_tag_hex,
            } => {
                let _ = self.sweep_expired(now)?;
                let chunk_bytes =
                    hex::decode(&sealed_chunk_hex).map_err(|err| RemoteTransferError::InvalidArgument {
                        detail: format!("invalid chunk hex: {err}"),
                    })?;
                let tag_raw =
                    hex::decode(&proof_tag_hex).map_err(|err| RemoteTransferError::InvalidArgument {
                        detail: format!("invalid proof tag hex: {err}"),
                    })?;
                if tag_raw.len() != 32 {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: "proof tag must be 32 bytes".to_owned(),
                    });
                }
                let mut tag_arr = [0u8; 32];
                tag_arr.copy_from_slice(&tag_raw);
                let _ = ProofTag::new(tag_arr).map_err(|err| RemoteTransferError::InvalidArgument {
                    detail: format!("invalid relay ProofTag: {err}"),
                })?;

                let (sender, stage, total_chunks, expires_at, declared_bytes, current_stored, already_has) = {
                    let rec = self.journal.records.get(&transfer_id).ok_or_else(|| {
                        RemoteTransferError::NotFound {
                            transfer_id: transfer_id.clone(),
                        }
                    })?;
                    (
                        rec.sender_peer.clone(),
                        rec.stage,
                        rec.total_chunks,
                        rec.expires_at_unix_ms,
                        rec.declared_ciphertext_bytes,
                        rec.stored_ciphertext_bytes,
                        rec.stored_chunk_indices.contains(&chunk_index),
                    )
                };
                if sender != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not sender of transfer '{transfer_id}'"
                        ),
                    });
                }
                if stage == RemoteTransferStage::Cancelled {
                    return Err(RemoteTransferError::TransferCancelled { transfer_id });
                }
                if stage == RemoteTransferStage::Expired || now >= expires_at {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: expires_at,
                        now_unix_ms: now,
                    });
                }
                if chunk_index >= total_chunks {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "chunk_index {chunk_index} out of bounds for total_chunks {total_chunks}"
                        ),
                    });
                }
                let added = if already_has {
                    0u64
                } else {
                    u64::try_from(chunk_bytes.len()).unwrap_or(u64::MAX)
                };
                if current_stored.saturating_add(added) > declared_bytes {
                    return Err(RemoteTransferError::QuotaExceeded {
                        requested_bytes: current_stored.saturating_add(added),
                        used_bytes: current_stored,
                        limit_bytes: declared_bytes,
                    });
                }
                let path = self.chunk_path(&transfer_id, chunk_index);
                atomic_write_bytes(&path, &chunk_bytes)?;
                let rec = self
                    .journal
                    .records
                    .get_mut(&transfer_id)
                    .expect("record exists");
                if rec.stored_chunk_indices.insert(chunk_index) {
                    rec.stored_ciphertext_bytes = rec.stored_ciphertext_bytes.saturating_add(added);
                }
                rec.chunk_proof_tags_hex.insert(chunk_index, proof_tag_hex);
                let stored_chunks =
                    u32::try_from(rec.stored_chunk_indices.len()).unwrap_or(u32::MAX);
                let stored_bytes = rec.stored_ciphertext_bytes;
                self.persist()?;
                Ok(RemoteRpcResponse::ChunkStored {
                    transfer_id,
                    chunk_index,
                    stored_chunks,
                    stored_ciphertext_bytes: stored_bytes,
                })
            }
            RemoteRpcRequest::FinalizeIntermediaryAcceptance { transfer_id } => {
                let _ = self.sweep_expired(now)?;
                let rec = self.journal.records.get_mut(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if rec.sender_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not sender of transfer '{transfer_id}'"
                        ),
                    });
                }
                if rec.stage == RemoteTransferStage::Cancelled {
                    return Err(RemoteTransferError::TransferCancelled { transfer_id });
                }
                if rec.stage == RemoteTransferStage::Expired || now >= rec.expires_at_unix_ms {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: rec.expires_at_unix_ms,
                        now_unix_ms: now,
                    });
                }
                if rec.stored_chunk_indices.len() != usize::try_from(rec.total_chunks).unwrap_or(0)
                {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "cannot finalize acceptance: only {}/{} chunks stored",
                            rec.stored_chunk_indices.len(),
                            rec.total_chunks
                        ),
                    });
                }
                let acceptance_id = rec.acceptance_id.clone().unwrap_or_else(|| {
                    format!(
                        "accept-{}-{}",
                        rec.reservation_id,
                        &sha256_hex(format!("{}:{now}", rec.transfer_id).as_bytes())[..16]
                    )
                });
                let accepted_at = rec.accepted_at_unix_ms.unwrap_or(now);
                rec.acceptance_id = Some(acceptance_id.clone());
                rec.accepted_at_unix_ms = Some(accepted_at);
                rec.stage = RemoteTransferStage::IntermediaryAccepted;
                let receipt = IntermediaryAcceptanceReceipt {
                    schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                    transfer_id: rec.transfer_id.clone(),
                    reservation_id: rec.reservation_id.clone(),
                    mode: rec.mode,
                    relay_transport_code: RelayTransport::TcpTls443.path_code().to_owned(),
                    sender_peer: rec.sender_peer.clone(),
                    recipient_peer: rec.recipient_peer.clone(),
                    stage: RemoteTransferStage::IntermediaryAccepted,
                    intermediary_addr: self.listen_addr.to_string(),
                    intermediary_pid: rec.intermediary_accept_pid,
                    acceptance_id,
                    total_chunks: rec.total_chunks,
                    accepted_ciphertext_bytes: rec.stored_ciphertext_bytes,
                    metadata_visibility: rec.metadata_visibility,
                    delivered_to_recipient: false,
                    verified_commit: false,
                    verified_bytes: 0,
                    accepted_at_unix_ms: accepted_at,
                    expires_at_unix_ms: rec.expires_at_unix_ms,
                };
                self.persist()?;
                Ok(RemoteRpcResponse::Accepted { receipt })
            }
            RemoteRpcRequest::ListRecipientTransfers { mode } => {
                let _ = self.sweep_expired(now)?;
                let transfers = self
                    .journal
                    .records
                    .values()
                    .filter(|rec| {
                        rec.recipient_peer == caller_peer
                            && mode.is_none_or(|m| rec.mode == m)
                    })
                    .map(DurableIntermediaryRecord::to_summary)
                    .collect();
                Ok(RemoteRpcResponse::TransferList { transfers })
            }
            RemoteRpcRequest::GetTransferMetadata { transfer_id } => {
                let _ = self.sweep_expired(now)?;
                let rec = self.journal.records.get(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if rec.recipient_peer != caller_peer && rec.sender_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is neither sender nor authorized recipient for '{transfer_id}'"
                        ),
                    });
                }
                if rec.stage == RemoteTransferStage::Cancelled {
                    return Err(RemoteTransferError::TransferCancelled { transfer_id });
                }
                if rec.stage == RemoteTransferStage::Expired || now >= rec.expires_at_unix_ms {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: rec.expires_at_unix_ms,
                        now_unix_ms: now,
                    });
                }
                Ok(RemoteRpcResponse::TransferMetadata {
                    summary: rec.to_summary(),
                    negotiated_cipher_suite: rec.negotiated_cipher_suite.clone(),
                    sender_pid: rec.sender_pid,
                    intermediary_accept_pid: rec.intermediary_accept_pid,
                    intermediary_deliver_pid: std::process::id(),
                    sealed_manifest_hex: rec.sealed_manifest_hex.clone(),
                })
            }
            RemoteRpcRequest::FetchOpaqueChunk {
                transfer_id,
                chunk_index,
            } => {
                let _ = self.sweep_expired(now)?;
                let rec = self.journal.records.get(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if rec.recipient_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not authorized recipient for '{transfer_id}'"
                        ),
                    });
                }
                if rec.stage == RemoteTransferStage::Cancelled {
                    return Err(RemoteTransferError::TransferCancelled { transfer_id });
                }
                if rec.stage == RemoteTransferStage::Expired || now >= rec.expires_at_unix_ms {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: rec.expires_at_unix_ms,
                        now_unix_ms: now,
                    });
                }
                if rec.stage == RemoteTransferStage::UploadingToIntermediary {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!("transfer '{transfer_id}' not yet durably accepted"),
                    });
                }
                let path = self.chunk_path(&transfer_id, chunk_index);
                let bytes = fs::read(&path).map_err(|err| RemoteTransferError::Io {
                    detail: format!("read stored chunk {chunk_index}: {err}"),
                })?;
                let proof_tag_hex = rec
                    .chunk_proof_tags_hex
                    .get(&chunk_index)
                    .cloned()
                    .unwrap_or_default();
                Ok(RemoteRpcResponse::OpaqueChunk {
                    transfer_id,
                    chunk_index,
                    sealed_chunk_hex: hex::encode(bytes),
                    proof_tag_hex,
                    intermediary_pid: std::process::id(),
                })
            }
            RemoteRpcRequest::AckVerifiedCommit {
                transfer_id,
                receiver_pid: _,
                committed_at_unix_ms,
            } => {
                let _ = self.sweep_expired(now)?;
                let rec = self.journal.records.get_mut(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if rec.recipient_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not authorized recipient for '{transfer_id}'"
                        ),
                    });
                }
                if rec.stage == RemoteTransferStage::Cancelled {
                    return Err(RemoteTransferError::TransferCancelled { transfer_id });
                }
                if !rec.recipient_commit_acknowledged {
                    rec.recipient_commit_acknowledged = true;
                    rec.recipient_committed_at_unix_ms = Some(committed_at_unix_ms);
                    rec.stage = RemoteTransferStage::RecipientVerifiedCommit;
                    rec.stored_chunk_indices.clear();
                    rec.stored_ciphertext_bytes = 0;
                    self.journal.committed_count = self.journal.committed_count.saturating_add(1);
                    self.remove_transfer_chunks(&transfer_id);
                    self.persist()?;
                }
                Ok(RemoteRpcResponse::CommitAcknowledged {
                    transfer_id,
                    stage: RemoteTransferStage::RecipientVerifiedCommit,
                })
            }
            RemoteRpcRequest::CancelTransfer { transfer_id } => {
                let _ = self.sweep_expired(now)?;
                let (reclaimed, already_committed) = {
                    let rec = self.journal.records.get_mut(&transfer_id).ok_or_else(|| {
                        RemoteTransferError::NotFound {
                            transfer_id: transfer_id.clone(),
                        }
                    })?;
                    if rec.sender_peer != caller_peer && rec.recipient_peer != caller_peer {
                        return Err(RemoteTransferError::Unauthorized {
                            detail: format!(
                                "peer '{caller_peer}' cannot cancel transfer '{transfer_id}'"
                            ),
                        });
                    }
                    if rec.stage == RemoteTransferStage::RecipientVerifiedCommit {
                        (0u64, true)
                    } else if rec.stage == RemoteTransferStage::Cancelled {
                        (0u64, false)
                    } else {
                        let reclaimed = rec
                            .declared_ciphertext_bytes
                            .max(rec.stored_ciphertext_bytes);
                        rec.stage = RemoteTransferStage::Cancelled;
                        rec.stored_chunk_indices.clear();
                        rec.stored_ciphertext_bytes = 0;
                        (reclaimed, false)
                    }
                };
                if already_committed {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "transfer '{transfer_id}' already reached RecipientVerifiedCommit and cannot be rolled back"
                        ),
                    });
                }
                self.remove_transfer_chunks(&transfer_id);
                self.journal.cancelled_cleaned_count =
                    self.journal.cancelled_cleaned_count.saturating_add(1);
                self.persist()?;
                Ok(RemoteRpcResponse::Cancelled {
                    transfer_id,
                    reclaimed_bytes: reclaimed,
                })
            }
            RemoteRpcRequest::CleanupExpired => {
                let (expired_cleaned, reclaimed_bytes) = self.sweep_expired(now)?;
                Ok(RemoteRpcResponse::CleanupDone {
                    expired_cleaned,
                    reclaimed_bytes,
                })
            }
            RemoteRpcRequest::SwarmDescribe { .. } | RemoteRpcRequest::SwarmFetchChunk { .. } => {
                Err(RemoteTransferError::UnsupportedCombination {
                    requested_mode: RemoteTransferMode::Swarm,
                    service_profile: self.profile,
                    reason: "intermediary_does_not_serve_swarm_donor_pieces".to_owned(),
                })
            }
        }
    }
}

struct ActiveConnections {
    closed: bool,
    next_id: u64,
    streams: BTreeMap<u64, TcpStream>,
    handles: Vec<JoinHandle<()>>,
}

impl ActiveConnections {
    fn new() -> Self {
        Self {
            closed: false,
            next_id: 1,
            streams: BTreeMap::new(),
            handles: Vec::new(),
        }
    }

    fn register_stream(&mut self, stream: &TcpStream) -> Option<u64> {
        self.handles.retain(|h| !h.is_finished());
        if self.closed {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if let Ok(cloned) = stream.try_clone() {
            self.streams.insert(id, cloned);
        }
        Some(id)
    }

    fn push_handle(&mut self, handle: JoinHandle<()>) {
        self.handles.push(handle);
    }

    fn remove_stream(&mut self, id: u64) {
        self.streams.remove(&id);
    }

    fn close_and_shutdown_streams(&mut self) {
        self.closed = true;
        let active = std::mem::take(&mut self.streams);
        for (_, stream) in active {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn take_handles(&mut self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut self.handles)
    }
}

struct ActiveStreamGuard {
    active: Arc<Mutex<ActiveConnections>>,
    id: u64,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove_stream(self.id);
    }
}

/// Live TCP-backed ATP relay / deferred-mailbox intermediary service.
pub struct LiveRelayMailboxService {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    active_conns: Arc<Mutex<ActiveConnections>>,
    worker: Option<JoinHandle<()>>,
}

impl LiveRelayMailboxService {
    /// Bind and start a live relay/mailbox intermediary backed by durable disk state.
    pub fn start(
        listen_addr: SocketAddr,
        profile: RemoteServiceProfile,
        data_dir: PathBuf,
        quota: IntermediaryQuotaPolicy,
        accounts: Vec<RemotePeerAccount>,
    ) -> Result<Self, RemoteTransferError> {
        if profile == RemoteServiceProfile::SwarmDonor {
            return Err(RemoteTransferError::InvalidArgument {
                detail: "use LiveSwarmDonorService for SwarmDonor profile".to_owned(),
            });
        }
        let listener = TcpListener::bind(listen_addr).map_err(|err| RemoteTransferError::Io {
            detail: format!("bind intermediary at {listen_addr}: {err}"),
        })?;
        let bound_addr = listener.local_addr().map_err(|err| RemoteTransferError::Io {
            detail: format!("query intermediary local_addr: {err}"),
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("set intermediary nonblocking: {err}"),
            })?;
        let state = Arc::new(Mutex::new(IntermediaryState::load_or_create(
            profile, data_dir, bound_addr, quota, accounts,
        )?));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let active_conns = Arc::new(Mutex::new(ActiveConnections::new()));
        let active_for_worker = Arc::clone(&active_conns);
        let worker = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let conn_id = {
                            let mut active = active_for_worker
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            active.register_stream(&stream)
                        };
                        let Some(id) = conn_id else {
                            break;
                        };
                        let _guard = ActiveStreamGuard {
                            active: Arc::clone(&active_for_worker),
                            id,
                        };
                        let state_ref = Arc::clone(&state);
                        handle_intermediary_connection(&mut stream, &state_ref);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            listen_addr: bound_addr,
            stop,
            active_conns,
            worker: Some(worker),
        })
    }

    /// Actual bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut active = self
                .active_conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.close_and_shutdown_streams();
        }
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let handles = {
            let mut active = self
                .active_conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.close_and_shutdown_streams();
            active.take_handles()
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// Stop the listener cleanly and join its worker thread.
    pub fn stop(mut self) {
        self.stop_inner();
    }
}

impl Drop for LiveRelayMailboxService {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn handle_intermediary_connection(
    stream: &mut TcpStream,
    state: &Arc<Mutex<IntermediaryState>>,
) {
    while let Ok(envelope) = read_framed_json::<SignedRpcEnvelope>(stream) {
        let response = {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if envelope.protocol_version != REMOTE_TRANSFER_PROTOCOL_VERSION {
                RemoteRpcResponse::Error {
                    error: RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "protocol version mismatch: got {}, expected {REMOTE_TRANSFER_PROTOCOL_VERSION}",
                            envelope.protocol_version
                        ),
                    },
                }
            } else {
                let auth_ok = guard
                    .accounts
                    .get(&envelope.caller_peer)
                    .is_some_and(|acc| {
                        verify_auth_mac(
                            &acc.auth_token,
                            &envelope.caller_peer,
                            &envelope.nonce,
                            envelope.payload_json.as_bytes(),
                            &envelope.auth_mac_hex,
                        )
                    });
                if !auth_ok {
                    RemoteRpcResponse::Error {
                        error: RemoteTransferError::Unauthorized {
                            detail: format!(
                                "authentication failed for caller '{}'",
                                envelope.caller_peer
                            ),
                        },
                    }
                } else {
                    match serde_json::from_str::<RemoteRpcRequest>(&envelope.payload_json) {
                        Ok(req) => match guard.handle_request(&envelope.caller_peer, req) {
                            Ok(resp) => resp,
                            Err(error) => RemoteRpcResponse::Error { error },
                        },
                        Err(err) => RemoteRpcResponse::Error {
                            error: RemoteTransferError::InvalidArgument {
                                detail: format!("invalid RPC request payload: {err}"),
                            },
                        },
                    }
                }
            }
        };
        if write_framed_json(stream, &response).is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Live Multi-Donor Swarm Service (supports honest, duplicate, late, corrupt donors)
// ---------------------------------------------------------------------------

/// Fault/adversarial behavior profile for a live swarm donor process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwarmDonorBehavior {
    /// Serves authentic `#100` AEAD-sealed chunks promptly.
    #[default]
    Honest,
    /// Delays every chunk response by `delay_ms` (simulating slow/late donor).
    Late { delay_ms: u64 },
    /// Corrupts one byte of the sealed chunk payload for `corrupt_chunks` (empty = all chunks).
    InconsistentCorrupt { corrupt_chunks: Vec<u32> },
    /// Returns a duplicate wrong chunk index (`substitute_chunk_index`) when asked for `target_chunk_index`.
    DuplicateWrongIndex {
        target_chunk_index: u32,
        substitute_chunk_index: u32,
    },
}

/// Durable dataset bundle published to a swarm donor process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmDonorDataset {
    /// Transfer ID.
    pub transfer_id: String,
    /// Sender peer identity.
    pub sender_peer: String,
    /// Authorized recipient peer identity.
    pub recipient_peer: String,
    /// Negotiated `#100` AEAD cipher suite label.
    pub negotiated_cipher_suite: String,
    /// Expiration deadline (Unix ms).
    pub expires_at_unix_ms: u64,
    /// Total chunks in the transfer.
    pub total_chunks: u32,
    /// Hex-encoded `#100` AEAD-sealed manifest.
    pub sealed_manifest_hex: String,
    /// Sealed chunks held by this donor (`chunk_index -> sealed_hex`).
    pub sealed_chunks_hex: BTreeMap<u32, String>,
}

/// Prepare a sealed swarm dataset from plaintext file bytes using `#100`
/// `JointTransportSession` AEAD so multiple independent donor processes can
/// serve chunks without learning plaintext.
pub fn build_sealed_swarm_dataset(
    source_path: &Path,
    sender_peer: &str,
    recipient_peer: &str,
    e2e_shared_secret: &[u8],
    ttl_ms: u64,
    chunk_size: usize,
) -> Result<SwarmDonorDataset, RemoteTransferError> {
    let plaintext = fs::read(source_path).map_err(|err| RemoteTransferError::Io {
        detail: format!("read source '{}': {err}", source_path.display()),
    })?;
    let logical_filename = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("payload.bin")
        .to_owned();
    let transfer_id = generate_transfer_id()?;
    let suite = TransportCipherSuite::ChaCha20Poly1305;
    let chunk_size = chunk_size.max(64);
    let mut chunk_sha256s = Vec::new();
    let mut sealed_chunks_hex = BTreeMap::new();
    if plaintext.is_empty() {
        chunk_sha256s.push(sha256_hex(&[]));
        let sealed = seal_e2e_packet(
            e2e_shared_secret,
            &transfer_id,
            suite,
            "chunk:0",
            ProtectedPayloadKind::DataSymbol,
            &[],
        )?;
        sealed_chunks_hex.insert(0, hex::encode(sealed));
    } else {
        for (idx, slice) in plaintext.chunks(chunk_size).enumerate() {
            let chunk_index = u32::try_from(idx).map_err(|_| RemoteTransferError::BudgetExhausted {
                detail: "chunk index exceeds u32".to_owned(),
            })?;
            chunk_sha256s.push(sha256_hex(slice));
            let sealed = seal_e2e_packet(
                e2e_shared_secret,
                &transfer_id,
                suite,
                &format!("chunk:{chunk_index}"),
                ProtectedPayloadKind::DataSymbol,
                slice,
            )?;
            sealed_chunks_hex.insert(chunk_index, hex::encode(sealed));
        }
    }
    let total_chunks = u32::try_from(chunk_sha256s.len()).unwrap_or(u32::MAX);
    let manifest = SealedEndToEndManifest {
        transfer_id: transfer_id.clone(),
        logical_filename,
        plaintext_len: u64::try_from(plaintext.len()).unwrap_or(u64::MAX),
        plaintext_sha256: sha256_hex(&plaintext),
        chunk_size,
        chunk_sha256s,
        sender_pid: std::process::id(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|err| RemoteTransferError::Io {
        detail: format!("encode manifest: {err}"),
    })?;
    let sealed_manifest = seal_e2e_packet(
        e2e_shared_secret,
        &transfer_id,
        suite,
        "manifest",
        ProtectedPayloadKind::ControlManifest,
        &manifest_bytes,
    )?;
    Ok(SwarmDonorDataset {
        transfer_id,
        sender_peer: sender_peer.to_owned(),
        recipient_peer: recipient_peer.to_owned(),
        negotiated_cipher_suite: cipher_suite_label(suite).to_owned(),
        expires_at_unix_ms: now_unix_ms().saturating_add(ttl_ms),
        total_chunks,
        sealed_manifest_hex: hex::encode(sealed_manifest),
        sealed_chunks_hex,
    })
}

struct SwarmDonorState {
    datasets: BTreeMap<String, SwarmDonorDataset>,
    accounts: BTreeMap<String, RemotePeerAccount>,
    behavior: SwarmDonorBehavior,
}

impl SwarmDonorState {
    fn handle_request(
        &self,
        caller_peer: &str,
        req: RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
        let now = now_unix_ms();
        match req {
            RemoteRpcRequest::Negotiate { offer } => {
                let suite = negotiate_aead_suite(&offer)?;
                let profile = RemoteServiceProfile::SwarmDonor;
                if offer.requested_mode != RemoteTransferMode::Swarm {
                    let reason = profile
                        .unavailable_modes()
                        .into_iter()
                        .find(|u| u.mode == offer.requested_mode)
                        .map_or_else(|| "mode_not_supported".to_owned(), |u| u.reason);
                    return Err(RemoteTransferError::UnsupportedCombination {
                        requested_mode: offer.requested_mode,
                        service_profile: profile,
                        reason,
                    });
                }
                Ok(RemoteRpcResponse::Negotiated {
                    decision: ModeNegotiationDecision {
                        protocol_version: REMOTE_TRANSFER_PROTOCOL_VERSION,
                        service_profile: profile,
                        negotiated_mode: RemoteTransferMode::Swarm,
                        negotiated_cipher_suite: cipher_suite_label(suite).to_owned(),
                        metadata_visibility: offer.metadata_visibility,
                        supported_modes: profile.supported_modes(),
                        unavailable_modes: profile.unavailable_modes(),
                        durable_acceptance_distinct_from_commit: true,
                        remote_pid: std::process::id(),
                    },
                })
            }
            RemoteRpcRequest::SwarmDescribe { transfer_id } => {
                let ds = self.datasets.get(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if ds.recipient_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not authorized recipient for swarm transfer '{transfer_id}'"
                        ),
                    });
                }
                if now >= ds.expires_at_unix_ms {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: ds.expires_at_unix_ms,
                        now_unix_ms: now,
                    });
                }
                Ok(RemoteRpcResponse::SwarmDescribed {
                    transfer_id: ds.transfer_id.clone(),
                    sender_peer: ds.sender_peer.clone(),
                    recipient_peer: ds.recipient_peer.clone(),
                    negotiated_cipher_suite: ds.negotiated_cipher_suite.clone(),
                    total_chunks: ds.total_chunks,
                    expires_at_unix_ms: ds.expires_at_unix_ms,
                    donor_pid: std::process::id(),
                    sealed_manifest_hex: ds.sealed_manifest_hex.clone(),
                    available_chunks: ds.sealed_chunks_hex.keys().copied().collect(),
                })
            }
            RemoteRpcRequest::SwarmFetchChunk {
                transfer_id,
                chunk_index,
            } => {
                let ds = self.datasets.get(&transfer_id).ok_or_else(|| {
                    RemoteTransferError::NotFound {
                        transfer_id: transfer_id.clone(),
                    }
                })?;
                if ds.recipient_peer != caller_peer {
                    return Err(RemoteTransferError::Unauthorized {
                        detail: format!(
                            "peer '{caller_peer}' is not authorized recipient for swarm transfer '{transfer_id}'"
                        ),
                    });
                }
                if now >= ds.expires_at_unix_ms {
                    return Err(RemoteTransferError::TransferExpired {
                        transfer_id,
                        expires_at_unix_ms: ds.expires_at_unix_ms,
                        now_unix_ms: now,
                    });
                }
                match &self.behavior {
                    SwarmDonorBehavior::Honest => {
                        let hex_bytes = ds.sealed_chunks_hex.get(&chunk_index).ok_or_else(|| {
                            RemoteTransferError::NotFound {
                                transfer_id: format!("{transfer_id}#chunk:{chunk_index}"),
                            }
                        })?;
                        Ok(RemoteRpcResponse::SwarmChunk {
                            transfer_id,
                            requested_chunk_index: chunk_index,
                            returned_chunk_index: chunk_index,
                            sealed_chunk_hex: hex_bytes.clone(),
                            donor_pid: std::process::id(),
                        })
                    }
                    SwarmDonorBehavior::Late { delay_ms } => {
                        thread::sleep(Duration::from_millis(*delay_ms));
                        let hex_bytes = ds.sealed_chunks_hex.get(&chunk_index).ok_or_else(|| {
                            RemoteTransferError::NotFound {
                                transfer_id: format!("{transfer_id}#chunk:{chunk_index}"),
                            }
                        })?;
                        Ok(RemoteRpcResponse::SwarmChunk {
                            transfer_id,
                            requested_chunk_index: chunk_index,
                            returned_chunk_index: chunk_index,
                            sealed_chunk_hex: hex_bytes.clone(),
                            donor_pid: std::process::id(),
                        })
                    }
                    SwarmDonorBehavior::InconsistentCorrupt { corrupt_chunks } => {
                        let hex_bytes = ds.sealed_chunks_hex.get(&chunk_index).ok_or_else(|| {
                            RemoteTransferError::NotFound {
                                transfer_id: format!("{transfer_id}#chunk:{chunk_index}"),
                            }
                        })?;
                        let should_corrupt =
                            corrupt_chunks.is_empty() || corrupt_chunks.contains(&chunk_index);
                        let mut raw = hex::decode(hex_bytes).unwrap_or_default();
                        if should_corrupt && !raw.is_empty() {
                            let flip_pos = raw.len() - 1;
                            raw[flip_pos] ^= 0x5A;
                        }
                        Ok(RemoteRpcResponse::SwarmChunk {
                            transfer_id,
                            requested_chunk_index: chunk_index,
                            returned_chunk_index: chunk_index,
                            sealed_chunk_hex: hex::encode(raw),
                            donor_pid: std::process::id(),
                        })
                    }
                    SwarmDonorBehavior::DuplicateWrongIndex {
                        target_chunk_index,
                        substitute_chunk_index,
                    } => {
                        let served_idx = if chunk_index == *target_chunk_index {
                            *substitute_chunk_index
                        } else {
                            chunk_index
                        };
                        let hex_bytes = ds.sealed_chunks_hex.get(&served_idx).ok_or_else(|| {
                            RemoteTransferError::NotFound {
                                transfer_id: format!("{transfer_id}#chunk:{served_idx}"),
                            }
                        })?;
                        Ok(RemoteRpcResponse::SwarmChunk {
                            transfer_id,
                            requested_chunk_index: chunk_index,
                            returned_chunk_index: served_idx,
                            sealed_chunk_hex: hex_bytes.clone(),
                            donor_pid: std::process::id(),
                        })
                    }
                }
            }
            _ => Err(RemoteTransferError::UnsupportedCombination {
                requested_mode: RemoteTransferMode::Relay,
                service_profile: RemoteServiceProfile::SwarmDonor,
                reason: "swarm_donor_only_serves_swarm_operations".to_owned(),
            }),
        }
    }
}

/// Live TCP-backed swarm donor server.
pub struct LiveSwarmDonorService {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    active_conns: Arc<Mutex<ActiveConnections>>,
    worker: Option<JoinHandle<()>>,
}

impl LiveSwarmDonorService {
    /// Start an authenticated live swarm donor on `listen_addr`.
    pub fn start(
        listen_addr: SocketAddr,
        datasets: Vec<SwarmDonorDataset>,
        accounts: Vec<RemotePeerAccount>,
        behavior: SwarmDonorBehavior,
    ) -> Result<Self, RemoteTransferError> {
        let listener = TcpListener::bind(listen_addr).map_err(|err| RemoteTransferError::Io {
            detail: format!("bind swarm donor at {listen_addr}: {err}"),
        })?;
        let bound_addr = listener.local_addr().map_err(|err| RemoteTransferError::Io {
            detail: format!("query swarm donor local_addr: {err}"),
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("set swarm donor nonblocking: {err}"),
            })?;
        let mut ds_map = BTreeMap::new();
        for ds in datasets {
            ds_map.insert(ds.transfer_id.clone(), ds);
        }
        let mut acc_map = BTreeMap::new();
        for acc in accounts {
            acc_map.insert(acc.peer_id.clone(), acc);
        }
        let state = Arc::new(SwarmDonorState {
            datasets: ds_map,
            accounts: acc_map,
            behavior,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let active_conns = Arc::new(Mutex::new(ActiveConnections::new()));
        let active_for_worker = Arc::clone(&active_conns);
        let worker = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut active = active_for_worker
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(id) = active.register_stream(&stream) else {
                            break;
                        };
                        let state_ref = Arc::clone(&state);
                        let guard = ActiveStreamGuard {
                            active: Arc::clone(&active_for_worker),
                            id,
                        };
                        match thread::Builder::new()
                            .name("asupersync-atp-donor-conn".to_owned())
                            .spawn(move || {
                                let _guard = guard;
                                handle_swarm_donor_connection(&mut stream, &state_ref);
                            }) {
                            Ok(handle) => active.push_handle(handle),
                            Err(_) => active.remove_stream(id),
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            listen_addr: bound_addr,
            stop,
            active_conns,
            worker: Some(worker),
        })
    }

    /// Bound donor listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut active = self
                .active_conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.close_and_shutdown_streams();
        }
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let handles = {
            let mut active = self
                .active_conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.close_and_shutdown_streams();
            active.take_handles()
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// Stop the donor cleanly.
    pub fn stop(mut self) {
        self.stop_inner();
    }
}

impl Drop for LiveSwarmDonorService {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn handle_swarm_donor_connection(stream: &mut TcpStream, state: &Arc<SwarmDonorState>) {
    while let Ok(envelope) = read_framed_json::<SignedRpcEnvelope>(stream) {
        let auth_ok = state
            .accounts
            .get(&envelope.caller_peer)
            .is_some_and(|acc| {
                verify_auth_mac(
                    &acc.auth_token,
                    &envelope.caller_peer,
                    &envelope.nonce,
                    envelope.payload_json.as_bytes(),
                    &envelope.auth_mac_hex,
                )
            });
        let response = if envelope.protocol_version != REMOTE_TRANSFER_PROTOCOL_VERSION {
            RemoteRpcResponse::Error {
                error: RemoteTransferError::InvalidArgument {
                    detail: "protocol version mismatch".to_owned(),
                },
            }
        } else if !auth_ok {
            RemoteRpcResponse::Error {
                error: RemoteTransferError::Unauthorized {
                    detail: format!("authentication failed for caller '{}'", envelope.caller_peer),
                },
            }
        } else {
            match serde_json::from_str::<RemoteRpcRequest>(&envelope.payload_json) {
                Ok(req) => match state.handle_request(&envelope.caller_peer, req) {
                    Ok(resp) => resp,
                    Err(error) => RemoteRpcResponse::Error { error },
                },
                Err(err) => RemoteRpcResponse::Error {
                    error: RemoteTransferError::InvalidArgument {
                        detail: format!("invalid swarm RPC payload: {err}"),
                    },
                },
            }
        };
        if write_framed_json(stream, &response).is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Authenticated Remote Transfer Client + Crash-Resumable Receiver
// ---------------------------------------------------------------------------

/// Durable receiver staging checkpoint persisted after every verified chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DurableReceiverCheckpoint {
    schema_version: String,
    transfer_id: String,
    mode: RemoteTransferMode,
    sender_peer: String,
    recipient_peer: String,
    intermediary_acceptance_id: Option<String>,
    negotiated_cipher_suite: String,
    logical_filename: String,
    plaintext_len: u64,
    plaintext_sha256: String,
    total_chunks: u32,
    verified_chunks: BTreeSet<u32>,
    verified_donor_pids: BTreeSet<u32>,
    duplicate_chunks_ignored: u64,
    corrupt_chunks_rejected: u64,
    timeout_retries: u64,
    total_chunk_attempts: u64,
    committed: bool,
    final_receipt: Option<RemoteTransferReceipt>,
}

/// Authenticated client for live ATP relay, deferred mailbox, and swarm modes.
#[derive(Clone)]
pub struct RemoteTransferClient {
    caller_peer: String,
    auth_token: String,
    budget: RemoteTransferBudget,
}

impl fmt::Debug for RemoteTransferClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteTransferClient")
            .field("caller_peer", &self.caller_peer)
            .field("auth_token", &"<redacted>")
            .field("budget", &self.budget)
            .finish()
    }
}

impl RemoteTransferClient {
    /// Create a new authenticated client.
    #[must_use]
    pub fn new(
        caller_peer: impl Into<String>,
        auth_token: impl Into<String>,
        budget: RemoteTransferBudget,
    ) -> Self {
        Self {
            caller_peer: caller_peer.into(),
            auth_token: auth_token.into(),
            budget,
        }
    }

    fn call_rpc(
        &self,
        addr: &str,
        req: &RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
        let timeout = Duration::from_millis(self.budget.request_timeout_ms.max(50));
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("resolve '{addr}': {err}"),
            })?
            .next()
            .ok_or_else(|| RemoteTransferError::Io {
                detail: format!("no socket address for '{addr}'"),
            })?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, timeout).map_err(|err| {
            RemoteTransferError::Io {
                detail: format!("connect '{addr}': {err}"),
            }
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let payload_json = serde_json::to_string(req).map_err(|err| RemoteTransferError::Io {
            detail: format!("encode request JSON: {err}"),
        })?;
        let mut nonce_raw = [0u8; 12];
        let _ = getrandom::fill(&mut nonce_raw);
        let nonce = hex::encode(nonce_raw);
        let auth_mac_hex = compute_auth_mac(
            &self.auth_token,
            &self.caller_peer,
            &nonce,
            payload_json.as_bytes(),
        );
        let envelope = SignedRpcEnvelope {
            protocol_version: REMOTE_TRANSFER_PROTOCOL_VERSION,
            caller_peer: self.caller_peer.clone(),
            nonce,
            payload_json,
            auth_mac_hex,
        };
        write_framed_json(&mut stream, &envelope)?;
        let resp: RemoteRpcResponse = read_framed_json(&mut stream)?;
        if let RemoteRpcResponse::Error { error } = resp {
            return Err(error);
        }
        Ok(resp)
    }

    /// Explicitly negotiate a transfer mode and AEAD suite against a remote endpoint.
    pub fn negotiate(
        &self,
        endpoint_addr: &str,
        offer: ModeNegotiationOffer,
    ) -> Result<ModeNegotiationDecision, RemoteTransferError> {
        match self.call_rpc(endpoint_addr, &RemoteRpcRequest::Negotiate { offer })? {
            RemoteRpcResponse::Negotiated { decision } => Ok(decision),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected negotiate response: {other:?}"),
            }),
        }
    }

    /// Query live intermediary quota/cleanup/recovery status.
    pub fn intermediary_status(
        &self,
        intermediary_addr: &str,
    ) -> Result<IntermediaryStatusSnapshot, RemoteTransferError> {
        match self.call_rpc(intermediary_addr, &RemoteRpcRequest::Status)? {
            RemoteRpcResponse::Status { snapshot } => Ok(snapshot),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected status response: {other:?}"),
            }),
        }
    }

    /// Send a file via a live `Relay` or `DeferredMailbox` intermediary using
    /// `#100` `JointTransportSession` end-to-end AEAD encryption.
    ///
    /// Returns an [`IntermediaryAcceptanceReceipt`] proving durable acceptance
    /// by the intermediary while keeping `delivered_to_recipient == false` and
    /// `verified_commit == false`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_via_intermediary(
        &self,
        intermediary_addr: &str,
        mode: RemoteTransferMode,
        recipient_peer: &str,
        source_path: &Path,
        e2e_shared_secret: &[u8],
        ttl_ms: u64,
        chunk_size: Option<usize>,
    ) -> Result<IntermediaryAcceptanceReceipt, RemoteTransferError> {
        if !matches!(
            mode,
            RemoteTransferMode::Relay | RemoteTransferMode::DeferredMailbox
        ) {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "send_via_intermediary requires relay or deferred_mailbox, got '{}'",
                    mode.as_str()
                ),
            });
        }
        let decision = self.negotiate(intermediary_addr, ModeNegotiationOffer::protected(mode))?;
        let suite = parse_cipher_suite(&decision.negotiated_cipher_suite)?;
        let plaintext = fs::read(source_path).map_err(|err| RemoteTransferError::Io {
            detail: format!("read source '{}': {err}", source_path.display()),
        })?;
        let plaintext_len = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
        if plaintext_len > self.budget.max_payload_bytes {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "payload {} bytes exceeds budget {} bytes",
                    plaintext_len, self.budget.max_payload_bytes
                ),
            });
        }
        let logical_filename = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("payload.bin")
            .to_owned();
        let transfer_id = generate_transfer_id()?;
        let chunk_size = chunk_size.unwrap_or(DEFAULT_CHUNK_BYTES).max(64);
        let mut chunk_sha256s = Vec::new();
        let mut sealed_chunks: Vec<(u32, Vec<u8>, String)> = Vec::new();
        if plaintext.is_empty() {
            chunk_sha256s.push(sha256_hex(&[]));
            let sealed = seal_e2e_packet(
            e2e_shared_secret,
            &transfer_id,
            suite,
            "chunk:0",
            ProtectedPayloadKind::DataSymbol,
            &[],
        )?;
            let proof = hex::encode(sha256_bytes(&sealed));
            sealed_chunks.push((0, sealed, proof));
        } else {
            for (idx, slice) in plaintext.chunks(chunk_size).enumerate() {
                let chunk_index =
                    u32::try_from(idx).map_err(|_| RemoteTransferError::BudgetExhausted {
                        detail: "chunk index exceeds u32".to_owned(),
                    })?;
                chunk_sha256s.push(sha256_hex(slice));
                let sealed = seal_e2e_packet(
                    e2e_shared_secret,
                    &transfer_id,
                    suite,
                    &format!("chunk:{chunk_index}"),
                    ProtectedPayloadKind::DataSymbol,
                    slice,
                )?;
                let proof = hex::encode(sha256_bytes(&sealed));
                sealed_chunks.push((chunk_index, sealed, proof));
            }
        }
        let total_chunks = u32::try_from(sealed_chunks.len()).unwrap_or(u32::MAX);
        let declared_ciphertext_bytes: u64 = sealed_chunks
            .iter()
            .map(|(_, bytes, _)| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        let manifest = SealedEndToEndManifest {
            transfer_id: transfer_id.clone(),
            logical_filename,
            plaintext_len,
            plaintext_sha256: sha256_hex(&plaintext),
            chunk_size,
            chunk_sha256s,
            sender_pid: std::process::id(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(|err| RemoteTransferError::Io {
            detail: format!("encode manifest: {err}"),
        })?;
        let sealed_manifest = seal_e2e_packet(
            e2e_shared_secret,
            &transfer_id,
            suite,
            "manifest",
            ProtectedPayloadKind::ControlManifest,
            &manifest_bytes,
        )?;

        let _ = self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::BeginIntermediaryTransfer {
                transfer_id: transfer_id.clone(),
                mode,
                recipient_peer: recipient_peer.to_owned(),
                negotiated_cipher_suite: decision.negotiated_cipher_suite,
                metadata_visibility: decision.metadata_visibility,
                total_chunks,
                declared_ciphertext_bytes,
                ttl_ms,
                sender_pid: std::process::id(),
                sealed_manifest_hex: hex::encode(sealed_manifest),
            },
        )?;

        for (chunk_index, sealed_bytes, proof_tag_hex) in sealed_chunks {
            let _ = self.call_rpc(
                intermediary_addr,
                &RemoteRpcRequest::PutOpaqueChunk {
                    transfer_id: transfer_id.clone(),
                    chunk_index,
                    sealed_chunk_hex: hex::encode(sealed_bytes),
                    proof_tag_hex,
                },
            )?;
        }

        match self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::FinalizeIntermediaryAcceptance { transfer_id },
        )? {
            RemoteRpcResponse::Accepted { receipt } => Ok(receipt),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected finalize acceptance response: {other:?}"),
            }),
        }
    }

    /// List transfers authorized for the authenticated caller on the intermediary.
    pub fn list_recipient_transfers(
        &self,
        intermediary_addr: &str,
        mode: Option<RemoteTransferMode>,
    ) -> Result<Vec<IntermediaryTransferSummary>, RemoteTransferError> {
        match self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::ListRecipientTransfers { mode },
        )? {
            RemoteRpcResponse::TransferList { transfers } => Ok(transfers),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected list response: {other:?}"),
            }),
        }
    }

    /// Cancel an uncommitted transfer on the intermediary and reclaim its quota.
    pub fn cancel_transfer(
        &self,
        intermediary_addr: &str,
        transfer_id: &str,
    ) -> Result<u64, RemoteTransferError> {
        match self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::CancelTransfer {
                transfer_id: transfer_id.to_owned(),
            },
        )? {
            RemoteRpcResponse::Cancelled {
                reclaimed_bytes, ..
            } => Ok(reclaimed_bytes),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected cancel response: {other:?}"),
            }),
        }
    }

    /// Trigger expiry cleanup on the intermediary and return `(expired_count, reclaimed_bytes)`.
    pub fn cleanup_expired(
        &self,
        intermediary_addr: &str,
    ) -> Result<(u64, u64), RemoteTransferError> {
        match self.call_rpc(intermediary_addr, &RemoteRpcRequest::CleanupExpired)? {
            RemoteRpcResponse::CleanupDone {
                expired_cleaned,
                reclaimed_bytes,
            } => Ok((expired_cleaned, reclaimed_bytes)),
            other => Err(RemoteTransferError::Io {
                detail: format!("unexpected cleanup response: {other:?}"),
            }),
        }
    }

    /// Receive, AEAD-decrypt, verify, stage durably (supporting crash+resume via
    /// `state_dir` and optional `stop_after_chunks` fault-injection point), and
    /// atomically commit a transfer from a `Relay` or `DeferredMailbox` intermediary.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn receive_from_intermediary(
        &self,
        intermediary_addr: &str,
        mode: RemoteTransferMode,
        transfer_id: &str,
        dest_dir: &Path,
        state_dir: &Path,
        e2e_shared_secret: &[u8],
        stop_after_chunks: Option<u32>,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        let decision = self.negotiate(intermediary_addr, ModeNegotiationOffer::protected(mode))?;
        let (
            summary,
            negotiated_suite_label,
            sender_pid,
            accept_pid,
            deliver_pid,
            sealed_manifest_hex,
        ) = match self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::GetTransferMetadata {
                transfer_id: transfer_id.to_owned(),
            },
        )? {
            RemoteRpcResponse::TransferMetadata {
                summary,
                negotiated_cipher_suite,
                sender_pid,
                intermediary_accept_pid,
                intermediary_deliver_pid,
                sealed_manifest_hex,
            } => (
                summary,
                negotiated_cipher_suite,
                sender_pid,
                intermediary_accept_pid,
                intermediary_deliver_pid,
                sealed_manifest_hex,
            ),
            other => {
                return Err(RemoteTransferError::Io {
                    detail: format!("unexpected metadata response: {other:?}"),
                });
            }
        };
        if summary.mode != mode {
            return Err(RemoteTransferError::UnsupportedCombination {
                requested_mode: mode,
                service_profile: decision.service_profile,
                reason: format!(
                    "transfer '{}' was accepted under mode '{}', not '{}'",
                    transfer_id,
                    summary.mode.as_str(),
                    mode.as_str()
                ),
            });
        }
        let suite = parse_cipher_suite(&negotiated_suite_label)?;
        let sealed_manifest =
            hex::decode(&sealed_manifest_hex).map_err(|err| {
                RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("invalid manifest hex: {err}"),
                }
            })?;
        let manifest_plain = open_e2e_packet(
            e2e_shared_secret,
            transfer_id,
            suite,
            "manifest",
            ProtectedPayloadKind::ControlManifest,
            &sealed_manifest,
        )?;
        let manifest: SealedEndToEndManifest =
            serde_json::from_slice(&manifest_plain).map_err(|err| {
                RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("corrupt manifest JSON: {err}"),
                }
            })?;
        if manifest.transfer_id != transfer_id {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: "manifest transfer_id mismatch".to_owned(),
            });
        }
        if manifest.plaintext_len > self.budget.max_payload_bytes {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "manifest plaintext {} bytes exceeds budget {} bytes",
                    manifest.plaintext_len, self.budget.max_payload_bytes
                ),
            });
        }

        let transfer_state_dir = state_dir.join(transfer_id);
        let staged_chunks_dir = transfer_state_dir.join("chunks");
        fs::create_dir_all(&staged_chunks_dir).map_err(|err| RemoteTransferError::Io {
            detail: format!("create receiver staging dir: {err}"),
        })?;
        let ckpt_path = transfer_state_dir.join("receiver_checkpoint.json");
        let mut ckpt = if ckpt_path.exists() {
            let bytes = fs::read(&ckpt_path).map_err(|err| RemoteTransferError::Io {
                detail: format!("read receiver checkpoint: {err}"),
            })?;
            serde_json::from_slice::<DurableReceiverCheckpoint>(&bytes).map_err(|err| {
                RemoteTransferError::Io {
                    detail: format!("parse receiver checkpoint: {err}"),
                }
            })?
        } else {
            DurableReceiverCheckpoint {
                schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                transfer_id: transfer_id.to_owned(),
                mode,
                sender_peer: summary.sender_peer.clone(),
                recipient_peer: summary.recipient_peer.clone(),
                intermediary_acceptance_id: summary.acceptance_id.clone(),
                negotiated_cipher_suite: negotiated_suite_label.clone(),
                logical_filename: manifest.logical_filename.clone(),
                plaintext_len: manifest.plaintext_len,
                plaintext_sha256: manifest.plaintext_sha256.clone(),
                total_chunks: summary.total_chunks,
                verified_chunks: BTreeSet::new(),
                verified_donor_pids: BTreeSet::new(),
                duplicate_chunks_ignored: 0,
                corrupt_chunks_rejected: 0,
                timeout_retries: 0,
                total_chunk_attempts: 0,
                committed: false,
                final_receipt: None,
            }
        };

        if let Some(existing) = ckpt.final_receipt.clone()
            && ckpt.committed
        {
            return Ok(existing);
        }

        let resumed_chunks = u32::try_from(ckpt.verified_chunks.len()).unwrap_or(u32::MAX);
        let mut newly_fetched = 0u32;

        for chunk_index in 0..summary.total_chunks {
            let chunk_file = staged_chunks_dir.join(format!("chunk_{chunk_index:08}.plain"));
            if ckpt.verified_chunks.contains(&chunk_index) && chunk_file.exists() {
                continue;
            }
            if let Some(limit) = stop_after_chunks
                && newly_fetched >= limit
            {
                write_json_atomic(&ckpt_path, &ckpt)?;
                return Err(RemoteTransferError::Io {
                    detail: format!(
                        "simulated receiver crash after staging {} verified chunks (checkpoint saved)",
                        ckpt.verified_chunks.len()
                    ),
                });
            }
            ckpt.total_chunk_attempts = ckpt.total_chunk_attempts.saturating_add(1);
            let sealed_hex = match self.call_rpc(
                intermediary_addr,
                &RemoteRpcRequest::FetchOpaqueChunk {
                    transfer_id: transfer_id.to_owned(),
                    chunk_index,
                },
            )? {
                RemoteRpcResponse::OpaqueChunk {
                    sealed_chunk_hex, ..
                } => sealed_chunk_hex,
                other => {
                    return Err(RemoteTransferError::Io {
                        detail: format!("unexpected chunk response: {other:?}"),
                    });
                }
            };
            let sealed_bytes = hex::decode(&sealed_hex).map_err(|err| {
                RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("invalid chunk hex: {err}"),
                }
            })?;
            let plain = open_e2e_packet(
                e2e_shared_secret,
                transfer_id,
                suite,
                &format!("chunk:{chunk_index}"),
                ProtectedPayloadKind::DataSymbol,
                &sealed_bytes,
            )?;
            let expected_hash = manifest
                .chunk_sha256s
                .get(usize::try_from(chunk_index).unwrap_or(usize::MAX))
                .ok_or_else(|| RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("missing manifest hash for chunk {chunk_index}"),
                })?;
            if sha256_hex(&plain) != *expected_hash {
                ckpt.corrupt_chunks_rejected = ckpt.corrupt_chunks_rejected.saturating_add(1);
                write_json_atomic(&ckpt_path, &ckpt)?;
                return Err(RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("chunk {chunk_index} plaintext SHA-256 mismatch"),
                });
            }
            atomic_write_bytes(&chunk_file, &plain)?;
            ckpt.verified_chunks.insert(chunk_index);
            newly_fetched = newly_fetched.saturating_add(1);
            write_json_atomic(&ckpt_path, &ckpt)?;
        }

        // Reassemble and independently verify full plaintext SHA-256 before atomic publish.
        let mut assembled = Vec::with_capacity(usize::try_from(manifest.plaintext_len).unwrap_or(0));
        for chunk_index in 0..summary.total_chunks {
            let chunk_file = staged_chunks_dir.join(format!("chunk_{chunk_index:08}.plain"));
            let chunk_plain = fs::read(&chunk_file).map_err(|err| RemoteTransferError::Io {
                detail: format!("read staged chunk {chunk_index}: {err}"),
            })?;
            assembled.extend_from_slice(&chunk_plain);
        }
        let actual_sha256 = sha256_hex(&assembled);
        if u64::try_from(assembled.len()).unwrap_or(u64::MAX) != manifest.plaintext_len
            || actual_sha256 != manifest.plaintext_sha256
        {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: format!(
                    "assembled payload hash {actual_sha256} != manifest {}",
                    manifest.plaintext_sha256
                ),
            });
        }

        let safe_name = sanitize_filename(&manifest.logical_filename)?;
        fs::create_dir_all(dest_dir).map_err(|err| RemoteTransferError::Io {
            detail: format!("create destination dir '{}': {err}", dest_dir.display()),
        })?;
        let final_path = dest_dir.join(safe_name);
        atomic_write_bytes(&final_path, &assembled)?;

        let committed_at = now_unix_ms();
        let _ = self.call_rpc(
            intermediary_addr,
            &RemoteRpcRequest::AckVerifiedCommit {
                transfer_id: transfer_id.to_owned(),
                receiver_pid: std::process::id(),
                committed_at_unix_ms: committed_at,
            },
        )?;

        let provenance = match mode {
            RemoteTransferMode::Relay => TransferEvidenceProvenance::LiveRelayIntermediary {
                relay_addr: intermediary_addr.to_owned(),
                intermediary_pid: deliver_pid,
                sender_pid,
                receiver_pid: std::process::id(),
            },
            RemoteTransferMode::DeferredMailbox => TransferEvidenceProvenance::LiveDeferredMailbox {
                mailbox_addr: intermediary_addr.to_owned(),
                intermediary_accept_pid: accept_pid,
                intermediary_deliver_pid: deliver_pid,
                sender_pid,
                receiver_pid: std::process::id(),
            },
            _ => unreachable!("mode validated above"),
        };

        let receipt = RemoteTransferReceipt {
            schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
            transfer_id: transfer_id.to_owned(),
            mode,
            sender_peer: summary.sender_peer,
            recipient_peer: summary.recipient_peer,
            stage: RemoteTransferStage::RecipientVerifiedCommit,
            intermediary_acceptance_id: ckpt.intermediary_acceptance_id.clone(),
            destination_path: final_path.display().to_string(),
            logical_filename: manifest.logical_filename,
            verified_bytes: manifest.plaintext_len,
            plaintext_sha256: actual_sha256,
            verified_chunks: summary.total_chunks,
            resumed_chunks,
            duplicate_chunks_ignored: ckpt.duplicate_chunks_ignored,
            corrupt_chunks_rejected: ckpt.corrupt_chunks_rejected,
            timeout_retries: ckpt.timeout_retries,
            total_chunk_attempts: ckpt.total_chunk_attempts,
            negotiated_cipher_suite: negotiated_suite_label,
            evidence_provenance: provenance,
            committed_at_unix_ms: committed_at,
        };
        ckpt.committed = true;
        ckpt.final_receipt = Some(receipt.clone());
        write_json_atomic(&ckpt_path, &ckpt)?;
        let _ = fs::remove_dir_all(&staged_chunks_dir);
        Ok(receipt)
    }

    /// Retrieve, verify, and atomically commit one verified result from multiple
    /// live swarm donors handling duplicate, late/timed-out, and inconsistent
    /// donors within bounded retries, while rejecting unauthorized or expired
    /// transfers and preserving crash+resume checkpoint continuity.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn receive_from_swarm_donors(
        &self,
        donor_addrs: &[String],
        transfer_id: &str,
        dest_dir: &Path,
        state_dir: &Path,
        e2e_shared_secret: &[u8],
        stop_after_chunks: Option<u32>,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        if donor_addrs.is_empty() {
            return Err(RemoteTransferError::InvalidArgument {
                detail: "at least one swarm donor address is required".to_owned(),
            });
        }

        // Negotiate Swarm mode and gather donor piece maps; fail closed if any
        // donor refuses auth or reports transfer expired.
        struct DonorInfo {
            addr: String,
            available: BTreeSet<u32>,
            quarantined: bool,
        }
        let mut donors: Vec<DonorInfo> = Vec::new();
        let mut manifest_meta: Option<(String, String, String, u32, String)> = None;
        let mut last_err: Option<RemoteTransferError> = None;

        for addr in donor_addrs {
            match self.negotiate(addr, ModeNegotiationOffer::protected(RemoteTransferMode::Swarm)) {
                Ok(_) => {}
                Err(
                    err @ (RemoteTransferError::Unauthorized { .. }
                    | RemoteTransferError::UnsupportedCombination { .. }
                    | RemoteTransferError::UnprotectedDowngradeDenied { .. }),
                ) => {
                    return Err(err);
                }
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            }
            match self.call_rpc(
                addr,
                &RemoteRpcRequest::SwarmDescribe {
                    transfer_id: transfer_id.to_owned(),
                },
            ) {
                Ok(RemoteRpcResponse::SwarmDescribed {
                    sender_peer,
                    recipient_peer,
                    negotiated_cipher_suite,
                    total_chunks,
                    sealed_manifest_hex,
                    available_chunks,
                    ..
                }) => {
                    if manifest_meta.is_none() {
                        manifest_meta = Some((
                            sender_peer,
                            recipient_peer,
                            negotiated_cipher_suite,
                            total_chunks,
                            sealed_manifest_hex,
                        ));
                    }
                    donors.push(DonorInfo {
                        addr: addr.clone(),
                        available: available_chunks.into_iter().collect(),
                        quarantined: false,
                    });
                }
                Err(
                    err @ (RemoteTransferError::Unauthorized { .. }
                    | RemoteTransferError::TransferExpired { .. }),
                ) => return Err(err),
                Err(err) => {
                    last_err = Some(err);
                }
                Ok(_) => {}
            }
        }

        let (sender_peer, recipient_peer, suite_label, total_chunks, sealed_manifest_hex) =
            manifest_meta.ok_or_else(|| {
                last_err.unwrap_or_else(|| RemoteTransferError::NotFound {
                    transfer_id: transfer_id.to_owned(),
                })
            })?;

        let suite = parse_cipher_suite(&suite_label)?;
        let sealed_manifest = hex::decode(&sealed_manifest_hex).map_err(|err| {
            RemoteTransferError::IntegrityVerificationFailed {
                detail: format!("invalid swarm manifest hex: {err}"),
            }
        })?;
        let manifest_plain = open_e2e_packet(
            e2e_shared_secret,
            transfer_id,
            suite,
            "manifest",
            ProtectedPayloadKind::ControlManifest,
            &sealed_manifest,
        )?;
        let manifest: SealedEndToEndManifest =
            serde_json::from_slice(&manifest_plain).map_err(|err| {
                RemoteTransferError::IntegrityVerificationFailed {
                    detail: format!("corrupt swarm manifest JSON: {err}"),
                }
            })?;
        if manifest.plaintext_len > self.budget.max_payload_bytes {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "swarm payload {} bytes exceeds budget {} bytes",
                    manifest.plaintext_len, self.budget.max_payload_bytes
                ),
            });
        }

        let transfer_state_dir = state_dir.join(transfer_id);
        let staged_chunks_dir = transfer_state_dir.join("chunks");
        fs::create_dir_all(&staged_chunks_dir).map_err(|err| RemoteTransferError::Io {
            detail: format!("create swarm staging dir: {err}"),
        })?;
        let ckpt_path = transfer_state_dir.join("receiver_checkpoint.json");
        let mut ckpt = if ckpt_path.exists() {
            let bytes = fs::read(&ckpt_path).map_err(|err| RemoteTransferError::Io {
                detail: format!("read swarm checkpoint: {err}"),
            })?;
            serde_json::from_slice::<DurableReceiverCheckpoint>(&bytes).map_err(|err| {
                RemoteTransferError::Io {
                    detail: format!("parse swarm checkpoint: {err}"),
                }
            })?
        } else {
            DurableReceiverCheckpoint {
                schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                transfer_id: transfer_id.to_owned(),
                mode: RemoteTransferMode::Swarm,
                sender_peer: sender_peer.clone(),
                recipient_peer: recipient_peer.clone(),
                intermediary_acceptance_id: None,
                negotiated_cipher_suite: suite_label.clone(),
                logical_filename: manifest.logical_filename.clone(),
                plaintext_len: manifest.plaintext_len,
                plaintext_sha256: manifest.plaintext_sha256.clone(),
                total_chunks,
                verified_chunks: BTreeSet::new(),
                verified_donor_pids: BTreeSet::new(),
                duplicate_chunks_ignored: 0,
                corrupt_chunks_rejected: 0,
                timeout_retries: 0,
                total_chunk_attempts: 0,
                committed: false,
                final_receipt: None,
            }
        };

        if let Some(existing) = ckpt.final_receipt.clone()
            && ckpt.committed
        {
            return Ok(existing);
        }

        let resumed_chunks = u32::try_from(ckpt.verified_chunks.len()).unwrap_or(u32::MAX);
        let mut newly_verified = 0u32;

        for chunk_index in 0..total_chunks {
            let chunk_file = staged_chunks_dir.join(format!("chunk_{chunk_index:08}.plain"));
            if ckpt.verified_chunks.contains(&chunk_index) && chunk_file.exists() {
                continue;
            }
            if let Some(limit) = stop_after_chunks
                && newly_verified >= limit
            {
                write_json_atomic(&ckpt_path, &ckpt)?;
                return Err(RemoteTransferError::Io {
                    detail: format!(
                        "simulated swarm receiver crash after staging {} verified chunks",
                        ckpt.verified_chunks.len()
                    ),
                });
            }

            let mut chunk_verified = false;
            let mut per_chunk_attempts = 0u32;
            let max_chunk_attempts = self.budget.max_retries_per_chunk.saturating_add(1);
            let donor_count = donors.len();
            let mut rr_offset = usize::try_from(chunk_index).unwrap_or(0) % donor_count;

            while !chunk_verified && per_chunk_attempts < max_chunk_attempts {
                if ckpt.total_chunk_attempts >= u64::from(self.budget.max_total_attempts) {
                    write_json_atomic(&ckpt_path, &ckpt)?;
                    return Err(RemoteTransferError::BudgetExhausted {
                        detail: format!(
                            "swarm total chunk attempt budget {} exhausted on chunk {chunk_index}",
                            self.budget.max_total_attempts
                        ),
                    });
                }

                // Pick next non-quarantined donor that advertises this chunk.
                let mut picked: Option<usize> = None;
                for step in 0..donor_count {
                    let idx = (rr_offset + step) % donor_count;
                    if !donors[idx].quarantined && donors[idx].available.contains(&chunk_index) {
                        picked = Some(idx);
                        rr_offset = (idx + 1) % donor_count;
                        break;
                    }
                }
                let Some(donor_idx) = picked else {
                    break;
                };

                per_chunk_attempts = per_chunk_attempts.saturating_add(1);
                ckpt.total_chunk_attempts = ckpt.total_chunk_attempts.saturating_add(1);

                let donor_addr = donors[donor_idx].addr.clone();
                match self.call_rpc(
                    &donor_addr,
                    &RemoteRpcRequest::SwarmFetchChunk {
                        transfer_id: transfer_id.to_owned(),
                        chunk_index,
                    },
                ) {
                    Ok(RemoteRpcResponse::SwarmChunk {
                        returned_chunk_index,
                        sealed_chunk_hex,
                        donor_pid,
                        ..
                    }) => {
                        if returned_chunk_index != chunk_index {
                            // Duplicate / mismatched chunk index delivery: ignore safely without double counting.
                            ckpt.duplicate_chunks_ignored =
                                ckpt.duplicate_chunks_ignored.saturating_add(1);
                            continue;
                        }
                        if ckpt.verified_chunks.contains(&chunk_index) {
                            ckpt.duplicate_chunks_ignored =
                                ckpt.duplicate_chunks_ignored.saturating_add(1);
                            chunk_verified = true;
                            continue;
                        }
                        let Ok(sealed_bytes) = hex::decode(&sealed_chunk_hex) else {
                            ckpt.corrupt_chunks_rejected =
                                ckpt.corrupt_chunks_rejected.saturating_add(1);
                            donors[donor_idx].quarantined = true;
                            continue;
                        };
                        let plain = match open_e2e_packet(
                            e2e_shared_secret,
                            transfer_id,
                            suite,
                            &format!("chunk:{chunk_index}"),
                            ProtectedPayloadKind::DataSymbol,
                            &sealed_bytes,
                        ) {
                            Ok(plain) => plain,
                            Err(_) => {
                                ckpt.corrupt_chunks_rejected =
                                    ckpt.corrupt_chunks_rejected.saturating_add(1);
                                donors[donor_idx].quarantined = true;
                                continue;
                            }
                        };
                        let expected_hash = manifest
                            .chunk_sha256s
                            .get(usize::try_from(chunk_index).unwrap_or(usize::MAX))
                            .ok_or_else(|| RemoteTransferError::IntegrityVerificationFailed {
                                detail: format!("missing manifest hash for chunk {chunk_index}"),
                            })?;
                        if sha256_hex(&plain) != *expected_hash {
                            ckpt.corrupt_chunks_rejected =
                                ckpt.corrupt_chunks_rejected.saturating_add(1);
                            donors[donor_idx].quarantined = true;
                            continue;
                        }
                        atomic_write_bytes(&chunk_file, &plain)?;
                        ckpt.verified_chunks.insert(chunk_index);
                        ckpt.verified_donor_pids.insert(donor_pid);
                        newly_verified = newly_verified.saturating_add(1);
                        write_json_atomic(&ckpt_path, &ckpt)?;
                        chunk_verified = true;
                    }
                    Err(
                        err @ (RemoteTransferError::Unauthorized { .. }
                        | RemoteTransferError::TransferExpired { .. }),
                    ) => {
                        write_json_atomic(&ckpt_path, &ckpt)?;
                        return Err(err);
                    }
                    Err(RemoteTransferError::Io { .. }) => {
                        ckpt.timeout_retries = ckpt.timeout_retries.saturating_add(1);
                    }
                    Err(_) => {
                        ckpt.timeout_retries = ckpt.timeout_retries.saturating_add(1);
                    }
                    Ok(_) => {}
                }
            }

            if !chunk_verified {
                write_json_atomic(&ckpt_path, &ckpt)?;
                return Err(RemoteTransferError::BudgetExhausted {
                    detail: format!(
                        "failed to verify chunk {chunk_index} within bounded retry policy (attempts={per_chunk_attempts}, corrupt_rejected={}, duplicates_ignored={}, timeout_retries={})",
                        ckpt.corrupt_chunks_rejected,
                        ckpt.duplicate_chunks_ignored,
                        ckpt.timeout_retries
                    ),
                });
            }
        }

        // Reassemble and independently verify full SHA-256 before atomic single publication.
        let mut assembled = Vec::with_capacity(usize::try_from(manifest.plaintext_len).unwrap_or(0));
        for chunk_index in 0..total_chunks {
            let chunk_file = staged_chunks_dir.join(format!("chunk_{chunk_index:08}.plain"));
            let chunk_plain = fs::read(&chunk_file).map_err(|err| RemoteTransferError::Io {
                detail: format!("read staged swarm chunk {chunk_index}: {err}"),
            })?;
            assembled.extend_from_slice(&chunk_plain);
        }
        let actual_sha256 = sha256_hex(&assembled);
        if u64::try_from(assembled.len()).unwrap_or(u64::MAX) != manifest.plaintext_len
            || actual_sha256 != manifest.plaintext_sha256
        {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: format!(
                    "swarm assembled hash {actual_sha256} != manifest {}",
                    manifest.plaintext_sha256
                ),
            });
        }

        let safe_name = sanitize_filename(&manifest.logical_filename)?;
        fs::create_dir_all(dest_dir).map_err(|err| RemoteTransferError::Io {
            detail: format!("create swarm destination dir '{}': {err}", dest_dir.display()),
        })?;
        let final_path = dest_dir.join(safe_name);
        atomic_write_bytes(&final_path, &assembled)?;

        let receipt = RemoteTransferReceipt {
            schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
            transfer_id: transfer_id.to_owned(),
            mode: RemoteTransferMode::Swarm,
            sender_peer,
            recipient_peer,
            stage: RemoteTransferStage::RecipientVerifiedCommit,
            intermediary_acceptance_id: None,
            destination_path: final_path.display().to_string(),
            logical_filename: manifest.logical_filename,
            verified_bytes: manifest.plaintext_len,
            plaintext_sha256: actual_sha256,
            verified_chunks: total_chunks,
            resumed_chunks,
            duplicate_chunks_ignored: ckpt.duplicate_chunks_ignored,
            corrupt_chunks_rejected: ckpt.corrupt_chunks_rejected,
            timeout_retries: ckpt.timeout_retries,
            total_chunk_attempts: ckpt.total_chunk_attempts,
            negotiated_cipher_suite: suite_label,
            evidence_provenance: TransferEvidenceProvenance::LiveMultiDonorSwarm {
                donor_addrs: donor_addrs.to_vec(),
                verified_donor_pids: ckpt.verified_donor_pids.iter().copied().collect(),
                receiver_pid: std::process::id(),
            },
            committed_at_unix_ms: now_unix_ms(),
        };
        ckpt.committed = true;
        ckpt.final_receipt = Some(receipt.clone());
        write_json_atomic(&ckpt_path, &ckpt)?;
        let _ = fs::remove_dir_all(&staged_chunks_dir);
        Ok(receipt)
    }
}

fn sanitize_filename(name: &str) -> Result<String, RemoteTransferError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(RemoteTransferError::InvalidArgument {
            detail: format!("unsafe logical filename '{name}'"),
        });
    }
    Ok(name.to_owned())
}

/// Load registered accounts from a JSON file (`Vec<RemotePeerAccount>`).
pub fn load_accounts_file(path: &Path) -> Result<Vec<RemotePeerAccount>, RemoteTransferError> {
    let mut file = File::open(path).map_err(|err| RemoteTransferError::Io {
        detail: format!("open accounts file '{}': {err}", path.display()),
    })?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("read accounts file '{}': {err}", path.display()),
        })?;
    serde_json::from_str(&raw).map_err(|err| RemoteTransferError::InvalidArgument {
        detail: format!("parse accounts JSON '{}': {err}", path.display()),
    })
}
