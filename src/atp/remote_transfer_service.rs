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
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle, ScopedJoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Wire protocol version for the live ATP remote transfer service.
pub const REMOTE_TRANSFER_PROTOCOL_VERSION: u32 = 1;
/// Schema version for durable state, receipts, and CLI JSON outputs.
pub const REMOTE_TRANSFER_SCHEMA_VERSION: &str = "atp-remote-transfer-v1";

const AUTH_MAC_DOMAIN: &[u8] = b"asupersync:atp:remote-transfer-auth:v1\0";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_CHUNK_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_RECORDS_PER_EPOCH: u64 = 1_048_576;
const TRANSFER_ID_PREFIX: &str = "atp-xfer-";
/// Connections that one service handles at the same time. A further one waits in the backlog.
const MAX_CONNECTIONS: usize = 16;
/// Time for one whole request, the wait for its first byte included, and again for its answer.
const FRAME_TIME_LIMIT: Duration = Duration::from_secs(10);
/// How often a waiting connection checks whether its service has been stopped.
const STOP_POLL: Duration = Duration::from_millis(100);
/// Disk space charged for the record of a transfer, and at least for each chunk.
const BLOCK_BYTES: u64 = 4096;
/// Disk space charged for the line that a stored chunk has in the log: number, size and tag.
const CHUNK_LINE_BYTES: u64 = 96;
/// How long the record of an ended transfer is kept.
const ENDED_RECORD_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
const LOCK_FILE: &str = "lock";
const COUNTERS_FILE: &str = "counters.json";
const TRANSFERS_DIR: &str = "transfers";
const RECORD_FILE: &str = "record.json";
const MANIFEST_FILE: &str = "manifest.sealed";
const CHUNKS_DIR: &str = "chunks";
const CHUNK_LOG: &str = "stored.log";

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
///
/// The byte limits are about disk space: sealed content (at least 4 KiB for each chunk), sealed
/// manifests, and 4 KiB for the record of each transfer. The whole declared size counts from the
/// beginning of an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediaryQuotaPolicy {
    /// Maximum bytes on disk for all transfers, the records of ended ones included.
    pub max_total_bytes: u64,
    /// Maximum number of concurrent active transfers.
    pub max_active_transfers: usize,
    /// Maximum bytes on disk for the active transfers to any single recipient.
    pub max_per_recipient_bytes: u64,
    /// Maximum bytes on disk for the transfers of any single sender, ended ones included.
    pub max_per_sender_bytes: u64,
    /// Maximum number of concurrent active transfers of any single sender.
    pub max_active_per_sender: usize,
    /// Maximum single transfer TTL in milliseconds.
    pub max_ttl_ms: u64,
}

impl Default for IntermediaryQuotaPolicy {
    fn default() -> Self {
        Self {
            max_total_bytes: 64 * 1024 * 1024,
            max_active_transfers: 256,
            max_per_recipient_bytes: 32 * 1024 * 1024,
            max_per_sender_bytes: 32 * 1024 * 1024,
            max_active_per_sender: 64,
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
    /// Ended transfers whose record is still kept.
    pub ended_transfers: usize,
    /// How long the record of an ended transfer is kept, in milliseconds.
    pub ended_record_lifetime_ms: u64,
    /// Reservation IDs of stored transfers that cannot be read. Their files stay untouched.
    pub damaged_transfers: Vec<String>,
    /// Bytes currently charged against quota, see [`IntermediaryQuotaPolicy`].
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
    /// Another running relay uses the data directory.
    DataDirInUse { data_dir: String },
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
            Self::DataDirInUse { data_dir } => {
                write!(f, "another relay is running on data directory '{data_dir}'")
            }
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
    Ok(format!("{TRANSFER_ID_PREFIX}{}", hex::encode(raw)))
}

/// Whether `text` is a 128-bit number as this file writes it: 32 lowercase hex digits.
fn is_lower_hex_128(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Accept only the form that [`generate_transfer_id`] produces. The ID comes from the other
/// side, and a receiver names its state directory after it.
fn validate_transfer_id(transfer_id: &str) -> Result<(), RemoteTransferError> {
    let well_formed = transfer_id
        .strip_prefix(TRANSFER_ID_PREFIX)
        .is_some_and(is_lower_hex_128);
    if well_formed {
        Ok(())
    } else {
        Err(RemoteTransferError::InvalidArgument {
            detail: format!(
                "transfer_id must be '{TRANSFER_ID_PREFIX}' and 32 lowercase hex digits"
            ),
        })
    }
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

/// Options for writing a file that only this user may read.
fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

/// Create `path` and its parents for this user only. A directory that exists keeps its mode.
fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Make new, renamed and deleted entries of a directory survive a power failure.
#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Put `data` at `path` in one step: after a crash the old or the new content is there.
fn replace_file(path: &Path, data: &[u8], mut options: OpenOptions) -> io::Result<()> {
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|err| io::Error::other(err.to_string()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", hex::encode(random)));
    let written = options
        .create_new(true)
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => sync_dir(Path::new(".")),
    }
}

/// Delete what [`replace_file`] left of `name` in `dir` when the process was killed.
fn remove_leftovers(dir: &Path, name: &str) -> io::Result<()> {
    let prefix = format!(".{name}.");
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let found = entry.file_name();
        let found = found.to_string_lossy();
        if found.starts_with(&prefix) && found.ends_with(".tmp") {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), RemoteTransferError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| RemoteTransferError::Io {
            detail: format!("create parent dir '{}': {err}", parent.display()),
        })?;
    }
    let mut options = OpenOptions::new();
    options.write(true);
    replace_file(path, data, options).map_err(|err| RemoteTransferError::Io {
        detail: format!("write '{}': {err}", path.display()),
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
    stream: &mut impl Write,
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
    stream: &mut impl Read,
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
//
// In the data directory:
//   lock                                    held by the running relay
//   counters.json                           counts of the records that are gone
//   transfers/<reservation>/record.json     rewritten when the stage changes
//   transfers/<reservation>/manifest.sealed written once
//   transfers/<reservation>/chunks/         sealed chunks, and the log that lists them
// ---------------------------------------------------------------------------

/// What the relay knows about a transfer, apart from its content.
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
    /// Size of the stored manifest, 0 after it has been deleted.
    manifest_bytes: u64,
    created_at_unix_ms: u64,
    accepted_at_unix_ms: Option<u64>,
    expires_at_unix_ms: u64,
    ended_at_unix_ms: Option<u64>,
    sender_pid: u32,
    intermediary_accept_pid: u32,
    recipient_commit_acknowledged: bool,
    recipient_committed_at_unix_ms: Option<u64>,
}

impl DurableIntermediaryRecord {
    fn is_active(&self) -> bool {
        matches!(
            self.stage,
            RemoteTransferStage::UploadingToIntermediary
                | RemoteTransferStage::IntermediaryAccepted
                | RemoteTransferStage::RecipientPartialStaging
        )
    }
}

/// Disk space for the content of a transfer, with its log.
fn content_charge(total_chunks: u32, declared_bytes: u64) -> u64 {
    let chunks = u64::from(total_chunks);
    declared_bytes
        .max(chunks * BLOCK_BYTES)
        .saturating_add(chunks * CHUNK_LINE_BYTES)
}

fn chunk_file_name(chunk_index: u32) -> String {
    format!("chunk_{chunk_index:08}.sealed")
}

fn damaged(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn storage_error(err: &io::Error) -> RemoteTransferError {
    RemoteTransferError::Io {
        detail: format!("relay storage: {err}"),
    }
}

/// Size of all files in `dir` and below it.
fn bytes_below(dir: &Path) -> io::Result<u64> {
    let mut bytes = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        bytes += if entry.file_type()?.is_dir() {
            bytes_below(&entry.path())?
        } else {
            entry.metadata()?.len()
        };
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredChunk {
    bytes: u64,
    proof_tag: [u8; 32],
}

impl StoredChunk {
    /// Line of this chunk in the log.
    fn to_line(&self, chunk_index: u32) -> String {
        format!(
            "{chunk_index} {} {}\n",
            self.bytes,
            hex::encode(self.proof_tag)
        )
    }

    fn from_line(line: &[u8]) -> Option<(u32, Self)> {
        let mut fields = std::str::from_utf8(line)
            .ok()?
            .strip_suffix('\n')?
            .split(' ');
        let chunk_index = fields.next()?.parse().ok()?;
        let bytes = fields.next()?.parse().ok()?;
        let proof_tag = hex::decode(fields.next()?).ok()?.try_into().ok()?;
        fields
            .next()
            .is_none()
            .then_some((chunk_index, Self { bytes, proof_tag }))
    }
}

/// Read the log of stored chunks and say how many of its bytes are good. A last line that was
/// torn by a crash is left out; damage anywhere else gives `None`.
fn parse_chunk_log(log: &[u8]) -> Option<(BTreeMap<u32, StoredChunk>, u64)> {
    let mut chunks = BTreeMap::new();
    let mut good = 0;
    for line in log.split_inclusive(|byte| *byte == b'\n') {
        if let Some((chunk_index, chunk)) = StoredChunk::from_line(line) {
            chunks.insert(chunk_index, chunk);
            good += line.len();
        } else if good + line.len() == log.len() {
            break;
        } else {
            return None;
        }
    }
    Some((chunks, u64::try_from(good).ok()?))
}

/// A transfer with its directory. The directory is named after the reservation, which the relay
/// generates itself, and never after the transfer ID, which the sender chooses.
struct StoredTransfer {
    dir: PathBuf,
    record: DurableIntermediaryRecord,
    /// The chunks on disk. Empty once the transfer has ended.
    chunks: BTreeMap<u32, StoredChunk>,
    /// Length of the log up to the last complete line.
    log_bytes: u64,
}

impl StoredTransfer {
    /// Store a new transfer. It exists as soon as its record does.
    fn create(
        dir: PathBuf,
        record: DurableIntermediaryRecord,
        sealed_manifest: &[u8],
    ) -> io::Result<Self> {
        let transfer = Self {
            dir,
            record,
            chunks: BTreeMap::new(),
            log_bytes: 0,
        };
        let begun = transfer.write_first_files(sealed_manifest);
        if begun.is_err() {
            let _ = fs::remove_dir_all(&transfer.dir);
        }
        begun.map(|()| transfer)
    }

    fn write_first_files(&self, sealed_manifest: &[u8]) -> io::Result<()> {
        create_private_dir(&self.dir.join(CHUNKS_DIR))?;
        let files = [
            (self.dir.join(MANIFEST_FILE), sealed_manifest),
            (self.log_path(), &[][..]),
        ];
        for (path, content) in files {
            let mut file = private_file().create_new(true).open(path)?;
            file.write_all(content)?;
            file.sync_all()?;
        }
        sync_dir(&self.dir.join(CHUNKS_DIR))?;
        self.save_record()?;
        self.dir.parent().map_or(Ok(()), sync_dir)
    }

    /// Read a transfer back when the relay starts. `None` if its `Begin` was never answered.
    fn load(dir: PathBuf, now: u64) -> io::Result<Option<Self>> {
        let stored = match fs::read(dir.join(RECORD_FILE)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            stored => stored?,
        };
        let mut transfer = Self {
            dir,
            record: serde_json::from_slice(&stored)?,
            chunks: BTreeMap::new(),
            log_bytes: 0,
        };
        if !transfer.dir.ends_with(&transfer.record.reservation_id) {
            return Err(damaged("the record belongs to another transfer"));
        }
        if !transfer.record.is_active() {
            transfer.delete_unneeded();
        } else if now < transfer.record.expires_at_unix_ms {
            transfer.load_content()?;
        } // else the first sweep ends it
        remove_leftovers(&transfer.dir, RECORD_FILE)?;
        Ok(Some(transfer))
    }

    fn load_content(&mut self) -> io::Result<()> {
        if fs::metadata(self.dir.join(MANIFEST_FILE))?.len() != self.record.manifest_bytes {
            return Err(damaged("the manifest is incomplete"));
        }
        let (mut chunks, log_bytes) = parse_chunk_log(&fs::read(self.log_path())?)
            .ok_or_else(|| damaged("the log of stored chunks is unreadable"))?;
        chunks.retain(|chunk_index, chunk| {
            fs::metadata(self.chunk_path(*chunk_index)).is_ok_and(|file| file.len() == chunk.bytes)
        });
        self.chunks = chunks;
        self.log_bytes = log_bytes;
        if self.record.stage == RemoteTransferStage::UploadingToIntermediary {
            return self.delete_unlisted_chunks();
        }
        if self.stored_chunk_count() == self.record.total_chunks {
            Ok(())
        } else {
            Err(damaged("accepted chunks are missing"))
        }
    }

    /// A chunk that was written but not yet listed when the relay was killed does not count.
    fn delete_unlisted_chunks(&self) -> io::Result<()> {
        let listed: BTreeSet<String> = self.chunks.keys().copied().map(chunk_file_name).collect();
        for entry in fs::read_dir(self.dir.join(CHUNKS_DIR))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != CHUNK_LOG && !listed.contains(&name) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join(CHUNKS_DIR).join(CHUNK_LOG)
    }

    fn chunk_path(&self, chunk_index: u32) -> PathBuf {
        self.dir.join(CHUNKS_DIR).join(chunk_file_name(chunk_index))
    }

    fn save_record(&self) -> io::Result<()> {
        let record = serde_json::to_vec(&self.record)?;
        replace_file(&self.dir.join(RECORD_FILE), &record, private_file())
    }

    /// Store a chunk that is not there yet. It counts from the moment the log lists it.
    fn store_chunk(
        &mut self,
        chunk_index: u32,
        sealed: &[u8],
        proof_tag: [u8; 32],
    ) -> io::Result<()> {
        let mut file = private_file()
            .create(true)
            .truncate(true)
            .open(self.chunk_path(chunk_index))?;
        file.write_all(sealed)?;
        file.sync_all()?;

        let chunk = StoredChunk {
            bytes: u64::try_from(sealed.len()).unwrap_or(u64::MAX),
            proof_tag,
        };
        let line = chunk.to_line(chunk_index);
        let mut log = OpenOptions::new().append(true).open(self.log_path())?;
        if log.metadata()?.len() != self.log_bytes {
            log.set_len(self.log_bytes)?; // a crash or a full disk tore the last line
        }
        log.write_all(line.as_bytes())?;
        log.sync_all()?;
        self.log_bytes += u64::try_from(line.len()).unwrap_or(u64::MAX);
        self.chunks.insert(chunk_index, chunk);
        Ok(())
    }

    fn mark_ended(&mut self, stage: RemoteTransferStage, now: u64) {
        self.record.stage = stage;
        self.record.ended_at_unix_ms = Some(now);
        if stage != RemoteTransferStage::RecipientVerifiedCommit {
            self.record.manifest_bytes = 0;
        }
    }

    /// End the transfer: first the record, then delete what nobody needs any more.
    fn end(&mut self, stage: RemoteTransferStage, now: u64) -> io::Result<()> {
        let before = self.record.clone();
        self.mark_ended(stage, now);
        if let Err(err) = self.save_record() {
            self.record = before;
            return Err(err);
        }
        self.delete_unneeded();
        Ok(())
    }

    /// Like [`Self::end`], but a full disk does not keep the content: the stored record names
    /// the time of expiry, so a restart ends the transfer again.
    fn expire(&mut self, now: u64) {
        self.mark_ended(RemoteTransferStage::Expired, now);
        if let Err(err) = self.save_record() {
            let _ = &err;
            crate::tracing_compat::warn!(
                "ATP relay: record of {} not written: {err}",
                self.record.transfer_id
            );
        }
        self.delete_unneeded();
    }

    /// Delete the content of an ended transfer. After a commit the manifest stays with the
    /// record, because a repeated `recv` still asks for it.
    fn delete_unneeded(&mut self) {
        self.chunks.clear();
        let _ = fs::remove_dir_all(self.dir.join(CHUNKS_DIR));
        if self.record.manifest_bytes == 0 {
            let _ = fs::remove_file(self.dir.join(MANIFEST_FILE));
        }
    }

    fn stored_chunk_count(&self) -> u32 {
        u32::try_from(self.chunks.len()).unwrap_or(u32::MAX)
    }

    fn stored_bytes(&self) -> u64 {
        self.chunks.values().map(|chunk| chunk.bytes).sum()
    }

    /// Disk space that this transfer counts for.
    fn charged_bytes(&self) -> u64 {
        let content = if self.record.is_active() {
            content_charge(
                self.record.total_chunks,
                self.record.declared_ciphertext_bytes,
            )
        } else {
            0
        };
        (BLOCK_BYTES + self.record.manifest_bytes).saturating_add(content)
    }

    /// Refuse a request for a transfer whose content is gone.
    fn refuse_if_gone(&self, now_unix_ms: u64) -> Result<(), RemoteTransferError> {
        let transfer_id = self.record.transfer_id.clone();
        match self.record.stage {
            RemoteTransferStage::Cancelled => {
                Err(RemoteTransferError::TransferCancelled { transfer_id })
            }
            RemoteTransferStage::Expired => Err(RemoteTransferError::TransferExpired {
                transfer_id,
                expires_at_unix_ms: self.record.expires_at_unix_ms,
                now_unix_ms,
            }),
            _ => Ok(()),
        }
    }

    fn to_summary(&self) -> IntermediaryTransferSummary {
        let record = &self.record;
        IntermediaryTransferSummary {
            transfer_id: record.transfer_id.clone(),
            reservation_id: record.reservation_id.clone(),
            acceptance_id: record.acceptance_id.clone(),
            mode: record.mode,
            sender_peer: record.sender_peer.clone(),
            recipient_peer: record.recipient_peer.clone(),
            stage: record.stage,
            metadata_visibility: record.metadata_visibility,
            total_chunks: record.total_chunks,
            stored_chunks: self.stored_chunk_count(),
            stored_ciphertext_bytes: self.stored_bytes(),
            recipient_commit_acknowledged: record.recipient_commit_acknowledged,
            created_at_unix_ms: record.created_at_unix_ms,
            expires_at_unix_ms: record.expires_at_unix_ms,
            plaintext_hidden_from_intermediary: record.metadata_visibility
                == MetadataVisibility::IntermediaryOpaque,
        }
    }
}

/// How transfers ended whose records have been removed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EndedCounters {
    expired: u64,
    cancelled: u64,
    committed: u64,
    /// Reservations that are counted above and whose directories were being deleted. A start
    /// deletes them if a crash came first, and does not count them again.
    removed: Vec<String>,
}

impl EndedCounters {
    fn add(&mut self, record: &DurableIntermediaryRecord) {
        self.expired += u64::from(record.stage == RemoteTransferStage::Expired);
        self.cancelled += u64::from(record.stage == RemoteTransferStage::Cancelled);
        self.committed += u64::from(record.recipient_commit_acknowledged);
    }
}

/// Which side of a transfer may make a request.
#[derive(Debug, Clone, Copy)]
enum TransferParty {
    Sender,
    Recipient,
    Either,
}

struct IntermediaryState {
    profile: RemoteServiceProfile,
    data_dir: PathBuf,
    listen_addr: SocketAddr,
    quota: IntermediaryQuotaPolicy,
    accounts: BTreeMap<String, RemotePeerAccount>,
    transfers: BTreeMap<String, StoredTransfer>,
    counters: EndedCounters,
    /// Transfers that cannot be read, by reservation, and the bytes in their directories.
    damaged: BTreeMap<String, u64>,
    recovered_from_disk: bool,
    /// Keeps a second relay out of the data directory.
    _lock: File,
}

impl IntermediaryState {
    fn load_or_create(
        profile: RemoteServiceProfile,
        data_dir: PathBuf,
        listen_addr: SocketAddr,
        quota: IntermediaryQuotaPolicy,
        accounts: BTreeMap<String, RemotePeerAccount>,
    ) -> Result<Self, RemoteTransferError> {
        let lock = Self::lock_data_dir(&data_dir)?;
        let transfers_dir = data_dir.join(TRANSFERS_DIR);
        let recovered_from_disk = transfers_dir.is_dir();
        let mut state = Self {
            profile,
            data_dir,
            listen_addr,
            quota,
            accounts,
            transfers: BTreeMap::new(),
            counters: EndedCounters::default(),
            damaged: BTreeMap::new(),
            recovered_from_disk,
            _lock: lock,
        };
        create_private_dir(&transfers_dir)
            .and_then(|()| sync_dir(&state.data_dir))
            .and_then(|()| state.load_transfers(&transfers_dir))
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("open data directory '{}': {err}", state.data_dir.display()),
            })?;
        Ok(state)
    }

    /// Create the data directory if needed and take its lock, which ends with this process.
    fn lock_data_dir(data_dir: &Path) -> Result<File, RemoteTransferError> {
        let io_error = |err: io::Error| RemoteTransferError::Io {
            detail: format!("lock data directory '{}': {err}", data_dir.display()),
        };
        create_private_dir(data_dir).map_err(io_error)?;
        let lock = private_file()
            .create(true)
            .truncate(false)
            .open(data_dir.join(LOCK_FILE))
            .map_err(io_error)?;
        match lock.try_lock() {
            Ok(()) => Ok(lock),
            Err(TryLockError::WouldBlock) => Err(RemoteTransferError::DataDirInUse {
                data_dir: data_dir.display().to_string(),
            }),
            Err(TryLockError::Error(err)) => Err(io_error(err)),
        }
    }

    fn load_transfers(&mut self, transfers_dir: &Path) -> io::Result<()> {
        remove_leftovers(&self.data_dir, COUNTERS_FILE)?;
        match fs::read(self.data_dir.join(COUNTERS_FILE)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            stored => {
                // Only statistics: a damaged file must not keep the mail from its recipients.
                self.counters = serde_json::from_slice(&stored?).unwrap_or_else(|err| {
                    let _ = &err;
                    crate::tracing_compat::warn!("ATP relay: {COUNTERS_FILE} is damaged: {err}");
                    EndedCounters::default()
                });
            }
        }
        let now = now_unix_ms();
        for entry in fs::read_dir(transfers_dir)? {
            let entry = entry?;
            let reservation = entry.file_name().to_string_lossy().into_owned();
            // Whatever else is here did not come from a relay and must not be deleted.
            if !is_lower_hex_128(&reservation) || !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            if self.counters.removed.contains(&reservation) {
                fs::remove_dir_all(dir)?;
                continue;
            }
            match StoredTransfer::load(dir.clone(), now) {
                Ok(Some(transfer)) => {
                    self.transfers
                        .insert(transfer.record.transfer_id.clone(), transfer);
                }
                Ok(None) => fs::remove_dir_all(dir)?,
                Err(err) => {
                    let _ = &err;
                    crate::tracing_compat::warn!(
                        "ATP relay: stored transfer {reservation} is damaged: {err}"
                    );
                    self.damaged.insert(reservation, bytes_below(&dir)?);
                }
            }
        }
        Ok(())
    }

    fn transfer_dir(&self, reservation_id: &str) -> PathBuf {
        self.data_dir.join(TRANSFERS_DIR).join(reservation_id)
    }

    /// Disk space charged for the transfers that `counts` selects.
    fn charged_bytes(&self, counts: impl Fn(&DurableIntermediaryRecord) -> bool) -> u64 {
        self.transfers
            .values()
            .filter(|transfer| counts(&transfer.record))
            .map(StoredTransfer::charged_bytes)
            .fold(0, u64::saturating_add)
    }

    fn used_bytes(&self) -> u64 {
        self.damaged
            .values()
            .copied()
            .fold(self.charged_bytes(|_| true), u64::saturating_add)
    }

    fn count(&self, counts: impl Fn(&DurableIntermediaryRecord) -> bool) -> usize {
        self.transfers
            .values()
            .filter(|transfer| counts(&transfer.record))
            .count()
    }

    /// Refuse a new transfer of `requested_bytes` that would exceed a limit.
    fn check_quota(
        &self,
        sender: &str,
        recipient: &str,
        requested_bytes: u64,
    ) -> Result<(), RemoteTransferError> {
        let quota = &self.quota;
        let to_recipient =
            self.charged_bytes(|record| record.is_active() && record.recipient_peer == recipient);
        let from_sender = self.charged_bytes(|record| record.sender_peer == sender);
        for (used_bytes, limit_bytes) in [
            (self.used_bytes(), quota.max_total_bytes),
            (to_recipient, quota.max_per_recipient_bytes),
            (from_sender, quota.max_per_sender_bytes),
        ] {
            if used_bytes.saturating_add(requested_bytes) > limit_bytes {
                return Err(RemoteTransferError::QuotaExceeded {
                    requested_bytes,
                    used_bytes,
                    limit_bytes,
                });
            }
        }
        let active = self.count(DurableIntermediaryRecord::is_active);
        let active_from_sender =
            self.count(|record| record.is_active() && record.sender_peer == sender);
        for (open, limit) in [
            (active, quota.max_active_transfers),
            (active_from_sender, quota.max_active_per_sender),
        ] {
            if open >= limit {
                return Err(RemoteTransferError::QuotaExceeded {
                    requested_bytes,
                    used_bytes: u64::try_from(open).unwrap_or(u64::MAX),
                    limit_bytes: u64::try_from(limit).unwrap_or(u64::MAX),
                });
            }
        }
        Ok(())
    }

    /// The transfer, whatever its stage, if `caller` is the party that may ask for this.
    fn transfer_for(
        &mut self,
        transfer_id: &str,
        caller: &str,
        party: TransferParty,
    ) -> Result<&mut StoredTransfer, RemoteTransferError> {
        let transfer =
            self.transfers
                .get_mut(transfer_id)
                .ok_or_else(|| RemoteTransferError::NotFound {
                    transfer_id: transfer_id.to_owned(),
                })?;
        let sends = transfer.record.sender_peer == caller;
        let receives = transfer.record.recipient_peer == caller;
        let (allowed, needed) = match party {
            TransferParty::Sender => (sends, "sender"),
            TransferParty::Recipient => (receives, "recipient"),
            TransferParty::Either => (sends || receives, "sender or recipient"),
        };
        if allowed {
            Ok(transfer)
        } else {
            Err(RemoteTransferError::Unauthorized {
                detail: format!("peer '{caller}' is not the {needed} of transfer '{transfer_id}'"),
            })
        }
    }

    /// End what has expired and forget what ended long ago. Returns the number of transfers
    /// that expired now and the bytes that this freed.
    fn sweep(&mut self, now: u64) -> (u64, u64) {
        let mut expired = 0;
        let mut reclaimed_bytes = 0;
        for transfer in self.transfers.values_mut() {
            if transfer.record.is_active() && now >= transfer.record.expires_at_unix_ms {
                let before = transfer.charged_bytes();
                transfer.expire(now);
                expired += 1;
                reclaimed_bytes += before.saturating_sub(transfer.charged_bytes());
            }
        }
        self.forget_old_records(now);
        (expired, reclaimed_bytes)
    }

    fn forget_old_records(&mut self, now: u64) {
        let old: Vec<String> = self
            .transfers
            .iter()
            .filter(|(_, transfer)| {
                let ended = transfer.record.ended_at_unix_ms;
                ended.is_some_and(|at| now >= at.saturating_add(ENDED_RECORD_LIFETIME_MS))
            })
            .map(|(transfer_id, _)| transfer_id.clone())
            .collect();
        if old.is_empty() {
            return;
        }
        let mut counters = self.counters.clone();
        counters
            .removed
            .retain(|reservation| self.transfer_dir(reservation).exists());
        for transfer_id in &old {
            let record = &self.transfers[transfer_id].record;
            counters.add(record);
            counters.removed.push(record.reservation_id.clone());
        }
        let saved = serde_json::to_vec(&counters)
            .map_err(io::Error::from)
            .and_then(|json| {
                replace_file(&self.data_dir.join(COUNTERS_FILE), &json, private_file())
            });
        if let Err(err) = saved {
            let _ = &err;
            crate::tracing_compat::warn!("ATP relay: old records stay for now: {err}");
            return;
        }
        self.counters = counters;
        for transfer_id in &old {
            if let Some(transfer) = self.transfers.remove(transfer_id) {
                let _ = fs::remove_dir_all(&transfer.dir);
            }
        }
    }

    fn status(&self) -> IntermediaryStatusSnapshot {
        let mut ended = self.counters.clone();
        for transfer in self.transfers.values() {
            ended.add(&transfer.record);
        }
        IntermediaryStatusSnapshot {
            service_profile: self.profile,
            pid: std::process::id(),
            active_transfers: self.count(DurableIntermediaryRecord::is_active),
            ended_transfers: self.count(|record| !record.is_active()),
            ended_record_lifetime_ms: ENDED_RECORD_LIFETIME_MS,
            damaged_transfers: self.damaged.keys().cloned().collect(),
            used_bytes: self.used_bytes(),
            max_total_bytes: self.quota.max_total_bytes,
            expired_cleaned_count: ended.expired,
            cancelled_cleaned_count: ended.cancelled,
            committed_count: ended.committed,
            recovered_from_disk: self.recovered_from_disk,
        }
    }

    fn handle_request(
        &mut self,
        caller_peer: &str,
        req: RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
        let now = now_unix_ms();
        let (expired_cleaned, reclaimed_bytes) = self.sweep(now);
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
            RemoteRpcRequest::Status => Ok(RemoteRpcResponse::Status {
                snapshot: self.status(),
            }),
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
                if !self.profile.supported_modes().contains(&mode) {
                    return Err(RemoteTransferError::UnsupportedCombination {
                        requested_mode: mode,
                        service_profile: self.profile,
                        reason: "mode_not_enabled_on_intermediary".to_owned(),
                    });
                }
                let _ = parse_cipher_suite(&negotiated_cipher_suite)?;
                validate_transfer_id(&transfer_id)?;
                if total_chunks == 0 {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: "total_chunks must not be zero".to_owned(),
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
                if self.transfers.contains_key(&transfer_id) {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!("duplicate transfer_id '{transfer_id}'"),
                    });
                }
                let sealed_manifest = hex::decode(&sealed_manifest_hex).map_err(|err| {
                    RemoteTransferError::InvalidArgument {
                        detail: format!("invalid manifest hex: {err}"),
                    }
                })?;
                let manifest_bytes = u64::try_from(sealed_manifest.len()).unwrap_or(u64::MAX);
                let requested_bytes = content_charge(total_chunks, declared_ciphertext_bytes)
                    .saturating_add(manifest_bytes)
                    .saturating_add(BLOCK_BYTES);
                self.check_quota(caller_peer, &recipient_peer, requested_bytes)?;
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
                    manifest_bytes,
                    created_at_unix_ms: now,
                    accepted_at_unix_ms: None,
                    expires_at_unix_ms: expires_at,
                    ended_at_unix_ms: None,
                    sender_pid,
                    intermediary_accept_pid: std::process::id(),
                    recipient_commit_acknowledged: false,
                    recipient_committed_at_unix_ms: None,
                };
                let dir = self.transfer_dir(&reservation_hex);
                let transfer = StoredTransfer::create(dir, rec, &sealed_manifest)
                    .map_err(|err| storage_error(&err))?;
                self.transfers.insert(transfer_id.clone(), transfer);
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
                let sealed =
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

                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Sender)?;
                transfer.refuse_if_gone(now)?;
                if transfer.record.stage != RemoteTransferStage::UploadingToIntermediary {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!("the upload of transfer '{transfer_id}' has ended"),
                    });
                }
                let total_chunks = transfer.record.total_chunks;
                if chunk_index >= total_chunks {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "chunk_index {chunk_index} out of bounds for total_chunks {total_chunks}"
                        ),
                    });
                }
                if let Some(stored) = transfer.chunks.get(&chunk_index) {
                    // A repeated request brings the same bytes, because a sender derives key and
                    // nonce from the transfer and the chunk number alone.
                    let repeated = stored.proof_tag == tag_arr
                        && fs::read(transfer.chunk_path(chunk_index))
                            .map_err(|err| storage_error(&err))?
                            == sealed;
                    if !repeated {
                        return Err(RemoteTransferError::InvalidArgument {
                            detail: format!(
                                "chunk {chunk_index} is already stored with other content"
                            ),
                        });
                    }
                } else {
                    let used_bytes = transfer.stored_bytes();
                    let requested_bytes =
                        used_bytes.saturating_add(u64::try_from(sealed.len()).unwrap_or(u64::MAX));
                    let limit_bytes = transfer.record.declared_ciphertext_bytes;
                    if requested_bytes > limit_bytes {
                        return Err(RemoteTransferError::QuotaExceeded {
                            requested_bytes,
                            used_bytes,
                            limit_bytes,
                        });
                    }
                    transfer
                        .store_chunk(chunk_index, &sealed, tag_arr)
                        .map_err(|err| storage_error(&err))?;
                }
                Ok(RemoteRpcResponse::ChunkStored {
                    transfer_id,
                    chunk_index,
                    stored_chunks: transfer.stored_chunk_count(),
                    stored_ciphertext_bytes: transfer.stored_bytes(),
                })
            }
            RemoteRpcRequest::FinalizeIntermediaryAcceptance { transfer_id } => {
                let intermediary_addr = self.listen_addr.to_string();
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Sender)?;
                transfer.refuse_if_gone(now)?;
                if transfer.record.stage == RemoteTransferStage::RecipientVerifiedCommit {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "the recipient has already committed transfer '{transfer_id}'"
                        ),
                    });
                }
                if transfer.stored_chunk_count() != transfer.record.total_chunks {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "cannot finalize acceptance: only {}/{} chunks stored",
                            transfer.stored_chunk_count(),
                            transfer.record.total_chunks
                        ),
                    });
                }
                if transfer.record.stage == RemoteTransferStage::UploadingToIntermediary {
                    let uploading = transfer.record.clone();
                    transfer.record.acceptance_id = Some(format!(
                        "accept-{}-{}",
                        uploading.reservation_id,
                        &sha256_hex(format!("{transfer_id}:{now}").as_bytes())[..16]
                    ));
                    transfer.record.accepted_at_unix_ms = Some(now);
                    transfer.record.stage = RemoteTransferStage::IntermediaryAccepted;
                    // Only the acceptance promises that the chunks survive a power failure.
                    let saved = sync_dir(&transfer.dir.join(CHUNKS_DIR))
                        .and_then(|()| transfer.save_record());
                    if let Err(err) = saved {
                        transfer.record = uploading;
                        return Err(storage_error(&err));
                    }
                }
                let rec = &transfer.record;
                let receipt = IntermediaryAcceptanceReceipt {
                    schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                    transfer_id: rec.transfer_id.clone(),
                    reservation_id: rec.reservation_id.clone(),
                    mode: rec.mode,
                    relay_transport_code: RelayTransport::TcpTls443.path_code().to_owned(),
                    sender_peer: rec.sender_peer.clone(),
                    recipient_peer: rec.recipient_peer.clone(),
                    stage: RemoteTransferStage::IntermediaryAccepted,
                    intermediary_addr,
                    intermediary_pid: rec.intermediary_accept_pid,
                    acceptance_id: rec.acceptance_id.clone().unwrap_or_default(),
                    total_chunks: rec.total_chunks,
                    accepted_ciphertext_bytes: transfer.stored_bytes(),
                    metadata_visibility: rec.metadata_visibility,
                    delivered_to_recipient: false,
                    verified_commit: false,
                    verified_bytes: 0,
                    accepted_at_unix_ms: rec.accepted_at_unix_ms.unwrap_or(now),
                    expires_at_unix_ms: rec.expires_at_unix_ms,
                };
                Ok(RemoteRpcResponse::Accepted { receipt })
            }
            RemoteRpcRequest::ListRecipientTransfers { mode } => {
                let transfers = self
                    .transfers
                    .values()
                    .filter(|transfer| {
                        transfer.record.recipient_peer == caller_peer
                            && mode.is_none_or(|m| transfer.record.mode == m)
                    })
                    .map(StoredTransfer::to_summary)
                    .collect();
                Ok(RemoteRpcResponse::TransferList { transfers })
            }
            RemoteRpcRequest::GetTransferMetadata { transfer_id } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Either)?;
                transfer.refuse_if_gone(now)?;
                let sealed_manifest = fs::read(transfer.dir.join(MANIFEST_FILE))
                    .map_err(|err| storage_error(&err))?;
                let rec = &transfer.record;
                Ok(RemoteRpcResponse::TransferMetadata {
                    summary: transfer.to_summary(),
                    negotiated_cipher_suite: rec.negotiated_cipher_suite.clone(),
                    sender_pid: rec.sender_pid,
                    intermediary_accept_pid: rec.intermediary_accept_pid,
                    intermediary_deliver_pid: std::process::id(),
                    sealed_manifest_hex: hex::encode(sealed_manifest),
                })
            }
            RemoteRpcRequest::FetchOpaqueChunk {
                transfer_id,
                chunk_index,
            } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Recipient)?;
                transfer.refuse_if_gone(now)?;
                let unavailable = |why: &str| RemoteTransferError::InvalidArgument {
                    detail: format!("chunk {chunk_index} of transfer '{transfer_id}' {why}"),
                };
                match transfer.record.stage {
                    RemoteTransferStage::UploadingToIntermediary => {
                        return Err(unavailable("is not yet durably accepted"));
                    }
                    RemoteTransferStage::RecipientVerifiedCommit => {
                        return Err(unavailable("was deleted after the recipient's commit"));
                    }
                    _ => {}
                }
                let stored = transfer
                    .chunks
                    .get(&chunk_index)
                    .ok_or_else(|| unavailable("does not exist"))?;
                let sealed = fs::read(transfer.chunk_path(chunk_index))
                    .map_err(|err| storage_error(&err))?;
                Ok(RemoteRpcResponse::OpaqueChunk {
                    chunk_index,
                    sealed_chunk_hex: hex::encode(sealed),
                    proof_tag_hex: hex::encode(stored.proof_tag),
                    intermediary_pid: std::process::id(),
                    transfer_id,
                })
            }
            RemoteRpcRequest::AckVerifiedCommit {
                transfer_id,
                receiver_pid: _,
                committed_at_unix_ms,
            } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Recipient)?;
                match transfer.record.stage {
                    RemoteTransferStage::Cancelled => {
                        return Err(RemoteTransferError::TransferCancelled { transfer_id });
                    }
                    RemoteTransferStage::UploadingToIntermediary => {
                        return Err(RemoteTransferError::InvalidArgument {
                            detail: format!("transfer '{transfer_id}' not yet durably accepted"),
                        });
                    }
                    _ => {}
                }
                if !transfer.record.recipient_commit_acknowledged {
                    let before = transfer.record.clone();
                    transfer.record.recipient_commit_acknowledged = true;
                    transfer.record.recipient_committed_at_unix_ms = Some(committed_at_unix_ms);
                    let saved = if transfer.record.is_active() {
                        transfer.end(RemoteTransferStage::RecipientVerifiedCommit, now)
                    } else {
                        transfer.save_record() // fetched in time, acknowledged after the expiry
                    };
                    if let Err(err) = saved {
                        transfer.record = before;
                        return Err(storage_error(&err));
                    }
                }
                Ok(RemoteRpcResponse::CommitAcknowledged {
                    transfer_id,
                    stage: transfer.record.stage,
                })
            }
            RemoteRpcRequest::CancelTransfer { transfer_id } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Either)?;
                let before = transfer.charged_bytes();
                match transfer.record.stage {
                    RemoteTransferStage::RecipientVerifiedCommit => {
                        return Err(RemoteTransferError::InvalidArgument {
                            detail: format!(
                                "transfer '{transfer_id}' already reached RecipientVerifiedCommit and cannot be rolled back"
                            ),
                        });
                    }
                    RemoteTransferStage::Expired => transfer.refuse_if_gone(now)?,
                    RemoteTransferStage::Cancelled => {}
                    _ => transfer
                        .end(RemoteTransferStage::Cancelled, now)
                        .map_err(|err| storage_error(&err))?,
                }
                Ok(RemoteRpcResponse::Cancelled {
                    reclaimed_bytes: before.saturating_sub(transfer.charged_bytes()),
                    transfer_id,
                })
            }
            RemoteRpcRequest::CleanupExpired => Ok(RemoteRpcResponse::CleanupDone {
                expired_cleaned,
                reclaimed_bytes,
            }),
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

// ---------------------------------------------------------------------------
// RPC server shared by both live services
// ---------------------------------------------------------------------------

/// A connection whose reads and writes end at a deadline.
struct TimedStream<'a> {
    stream: TcpStream,
    stop: &'a AtomicBool,
    deadline: Instant,
}

impl TimedStream<'_> {
    fn restart_clock(&mut self) {
        self.deadline = Instant::now() + FRAME_TIME_LIMIT;
    }

    /// Repeat `step`, which waits at most for the duration it gets, until it did something.
    fn until_deadline(
        &mut self,
        mut step: impl FnMut(&mut TcpStream, Duration) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match step(&mut self.stream, left.min(STOP_POLL)) {
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                done => return done,
            }
        }
    }
}

impl Read for TimedStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let stop = self.stop;
        self.until_deadline(|stream, wait| {
            if stop.load(Ordering::Acquire) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            stream.set_read_timeout(Some(wait))?;
            stream.read(buf)
        })
    }
}

impl Write for TimedStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.until_deadline(|stream, wait| {
            stream.set_write_timeout(Some(wait))?;
            stream.write(buf)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Bind `listen_addr`, which must be a loopback address: a recorded request can be repeated and
/// answers are not authenticated, so these services must not face a network.
fn bind_loopback(
    listen_addr: SocketAddr,
) -> Result<(TcpListener, SocketAddr), RemoteTransferError> {
    if !listen_addr.ip().is_loopback() {
        return Err(RemoteTransferError::UnprotectedDowngradeDenied {
            detail: format!(
                "refusing to listen on {listen_addr}: requests could be replayed and answers \
                 forged on the network. Listen on a loopback address and let the other machine \
                 connect through an SSH tunnel (ssh -L)"
            ),
        });
    }
    let bind = || {
        let listener = TcpListener::bind(listen_addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        Ok((listener, bound))
    };
    bind().map_err(|err: io::Error| RemoteTransferError::Io {
        detail: format!("listen on {listen_addr}: {err}"),
    })
}

fn accounts_by_peer(
    accounts: Vec<RemotePeerAccount>,
) -> Result<BTreeMap<String, RemotePeerAccount>, RemoteTransferError> {
    let mut by_peer = BTreeMap::new();
    for account in accounts {
        let peer = account.peer_id.clone();
        if account.auth_token.is_empty() {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!("account '{peer}' has an empty auth_token"),
            });
        }
        if by_peer.insert(peer.clone(), account).is_some() {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!("account '{peer}' appears more than once"),
            });
        }
    }
    Ok(by_peer)
}

/// Check that `envelope` comes from a registered peer that speaks this protocol version.
fn authenticate(
    accounts: &BTreeMap<String, RemotePeerAccount>,
    envelope: &SignedRpcEnvelope,
) -> Result<(), RemoteTransferError> {
    if envelope.protocol_version != REMOTE_TRANSFER_PROTOCOL_VERSION {
        return Err(RemoteTransferError::InvalidArgument {
            detail: format!(
                "protocol version mismatch: got {}, expected {REMOTE_TRANSFER_PROTOCOL_VERSION}",
                envelope.protocol_version
            ),
        });
    }
    let known = accounts.get(&envelope.caller_peer).is_some_and(|account| {
        verify_auth_mac(
            &account.auth_token,
            &envelope.caller_peer,
            &envelope.nonce,
            envelope.payload_json.as_bytes(),
            &envelope.auth_mac_hex,
        )
    });
    if known {
        Ok(())
    } else {
        Err(RemoteTransferError::Unauthorized {
            detail: format!(
                "authentication failed for caller '{}'",
                envelope.caller_peer
            ),
        })
    }
}

/// Answer the requests of one connection until it ends, stays silent or fails to authenticate.
fn serve_connection(
    stream: TcpStream,
    stop: &AtomicBool,
    accounts: &BTreeMap<String, RemotePeerAccount>,
    answer: &dyn Fn(&str, RemoteRpcRequest) -> Result<RemoteRpcResponse, RemoteTransferError>,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let mut connection = TimedStream {
        stream,
        stop,
        deadline: Instant::now(),
    };
    loop {
        connection.restart_clock();
        let Ok(envelope) = read_framed_json::<SignedRpcEnvelope>(&mut connection) else {
            return;
        };
        let admitted = authenticate(accounts, &envelope);
        let keep_open = admitted.is_ok();
        let response = admitted
            .and_then(|()| {
                serde_json::from_str(&envelope.payload_json).map_err(|err| {
                    RemoteTransferError::InvalidArgument {
                        detail: format!("invalid RPC request payload: {err}"),
                    }
                })
            })
            .and_then(|request| answer(&envelope.caller_peer, request))
            .unwrap_or_else(|error| RemoteRpcResponse::Error { error });
        connection.restart_clock();
        if write_framed_json(&mut connection, &response).is_err() || !keep_open {
            return;
        }
    }
}

/// Serve each connection in a thread of its own until `stop` is set, then join them all.
/// Fails only when the listener itself is lost.
fn accept_connections(
    listener: &TcpListener,
    stop: &AtomicBool,
    serve: &(dyn Fn(TcpStream) + Sync),
) -> io::Result<()> {
    thread::scope(|scope| {
        let mut connections = Vec::new();
        let ended = loop {
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }
            let (finished, open): (Vec<_>, Vec<_>) = connections
                .into_iter()
                .partition(|connection: &ScopedJoinHandle<'_, ()>| connection.is_finished());
            connections = open;
            for connection in finished {
                let _ = connection.join();
            }
            if connections.len() >= MAX_CONNECTIONS {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            let started = listener.accept().and_then(|(stream, _)| {
                thread::Builder::new().spawn_scoped(scope, move || serve(stream))
            });
            match started {
                Ok(connection) => connections.push(connection),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    // Too few file descriptors, or a client that is gone already: both pass.
                    crate::tracing_compat::warn!("ATP remote service: accept failed: {err}");
                    if listener.local_addr().is_err() {
                        break Err(err);
                    }
                    thread::sleep(STOP_POLL);
                }
            }
        };
        for connection in connections {
            let _ = connection.join();
        }
        ended
    })
}

/// Listener thread of a live service. Dropping it stops the service and joins every thread.
struct RpcServer {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl RpcServer {
    fn start<A>(
        listener: TcpListener,
        listen_addr: SocketAddr,
        accounts: BTreeMap<String, RemotePeerAccount>,
        answer: A,
    ) -> Self
    where
        A: Fn(&str, RemoteRpcRequest) -> Result<RemoteRpcResponse, RemoteTransferError>
            + Send
            + Sync
            + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            accept_connections(&listener, &stopped, &|stream| {
                serve_connection(stream, &stopped, &accounts, &answer);
            })
        });
        Self {
            listen_addr,
            stop,
            worker: Some(worker),
        }
    }

    /// Block until the service ends by itself, and say why.
    fn wait(&mut self) -> RemoteTransferError {
        let detail = match self.worker.take().map(JoinHandle::join) {
            Some(Ok(Err(err))) => format!("the listener was lost: {err}"),
            Some(Err(_)) => "the listener thread panicked".to_owned(),
            Some(Ok(Ok(()))) | None => "the service was stopped".to_owned(),
        };
        RemoteTransferError::Io { detail }
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Live TCP-backed ATP relay / deferred-mailbox intermediary service.
pub struct LiveRelayMailboxService {
    server: RpcServer,
}

impl LiveRelayMailboxService {
    /// Bind and start a live relay/mailbox intermediary backed by durable disk state.
    ///
    /// `listen_addr` must be a loopback address; any other one is refused with
    /// [`RemoteTransferError::UnprotectedDowngradeDenied`].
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
        let accounts = accounts_by_peer(accounts)?;
        let (listener, bound_addr) = bind_loopback(listen_addr)?;
        let state = Mutex::new(IntermediaryState::load_or_create(
            profile,
            data_dir,
            bound_addr,
            quota,
            accounts.clone(),
        )?);
        let server = RpcServer::start(listener, bound_addr, accounts, move |caller, request| {
            state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .handle_request(caller, request)
        });
        Ok(Self { server })
    }

    /// Actual bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.server.listen_addr
    }

    /// Stop the service and join its threads.
    pub fn stop(self) {
        drop(self);
    }

    /// Block until the service ends by itself, which it does only when it loses its listener.
    #[must_use]
    pub fn wait(mut self) -> RemoteTransferError {
        self.server.wait()
    }
}

// ---------------------------------------------------------------------------
// Live Multi-Donor Swarm Service (supports honest, duplicate, late, corrupt donors)
// ---------------------------------------------------------------------------

/// Fault/adversarial behavior profile for a live swarm donor process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwarmDonorBehavior {
    /// Serves authentic `#100` AEAD-sealed chunks promptly.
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

impl Default for SwarmDonorBehavior {
    fn default() -> Self {
        Self::Honest
    }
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
    server: RpcServer,
}

impl LiveSwarmDonorService {
    /// Start an authenticated live swarm donor on `listen_addr`.
    ///
    /// `listen_addr` must be a loopback address; any other one is refused with
    /// [`RemoteTransferError::UnprotectedDowngradeDenied`].
    pub fn start(
        listen_addr: SocketAddr,
        datasets: Vec<SwarmDonorDataset>,
        accounts: Vec<RemotePeerAccount>,
        behavior: SwarmDonorBehavior,
    ) -> Result<Self, RemoteTransferError> {
        let accounts = accounts_by_peer(accounts)?;
        let (listener, bound_addr) = bind_loopback(listen_addr)?;
        let state = SwarmDonorState {
            datasets: datasets
                .into_iter()
                .map(|dataset| (dataset.transfer_id.clone(), dataset))
                .collect(),
            behavior,
        };
        let server = RpcServer::start(listener, bound_addr, accounts, move |caller, request| {
            state.handle_request(caller, request)
        });
        Ok(Self { server })
    }

    /// Bound donor listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.server.listen_addr
    }

    /// Stop the donor and join its threads.
    pub fn stop(self) {
        drop(self);
    }

    /// Block until the donor ends by itself, which it does only when it loses its listener.
    #[must_use]
    pub fn wait(mut self) -> RemoteTransferError {
        self.server.wait()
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
        validate_transfer_id(transfer_id)?;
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
        validate_transfer_id(transfer_id)?;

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
                Err(err @ RemoteTransferError::Unauthorized { .. })
                | Err(err @ RemoteTransferError::UnsupportedCombination { .. })
                | Err(err @ RemoteTransferError::UnprotectedDowngradeDenied { .. }) => {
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
                Err(err @ RemoteTransferError::Unauthorized { .. })
                | Err(err @ RemoteTransferError::TransferExpired { .. }) => return Err(err),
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
                    Err(err @ RemoteTransferError::Unauthorized { .. })
                    | Err(err @ RemoteTransferError::TransferExpired { .. }) => {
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
///
/// The file holds the tokens of all peers. On Unix it is refused if every local user can read it.
pub fn load_accounts_file(path: &Path) -> Result<Vec<RemotePeerAccount>, RemoteTransferError> {
    let mut file = File::open(path).map_err(|err| RemoteTransferError::Io {
        detail: format!("open accounts file '{}': {err}", path.display()),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file
            .metadata()
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("inspect accounts file '{}': {err}", path.display()),
            })?
            .permissions()
            .mode();
        if mode & 0o004 != 0 {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "every local user can read the tokens in '{}' (mode {:03o}); run chmod 600",
                    path.display(),
                    mode & 0o777
                ),
            });
        }
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("read accounts file '{}': {err}", path.display()),
        })?;
    serde_json::from_str(&raw).map_err(|err| RemoteTransferError::InvalidArgument {
        detail: format!("parse accounts JSON '{}': {err}", path.display()),
    })
}
