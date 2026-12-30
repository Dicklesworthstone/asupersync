//! Live ATP relay, deferred mailbox, and multi-donor swarm transfer service.
//!
//! Connects the relay, mailbox, and swarm modes to real socket-backed
//! multi-process services and the `asupersync atp` CLI with explicit mode
//! negotiation, per-transfer identities, expiry, quota, cancellation,
//! metadata-visibility boundaries, recipient authorization, durable
//! intermediary acceptance distinct from recipient delivery/verified commit,
//! crash+resume recovery, the #99 budget, and final SHA-256 verification. The
//! manifest and every chunk are sealed one by one, with random bytes of their
//! own in the key, because the recipient is not there to agree on a session.
//!
//! # Callers
//!
//! A service knows its callers by a name and a token. Both sides prove that they have the token,
//! and every request and answer belongs to one connection and to its place there: none can be
//! altered, repeated or moved. That is the protocol of
//! [`service_session`](crate::atp::service_session), which says what it does not do.
//!
//! The content is sealed end to end. The requests are not: names, sizes and times are readable on
//! the way. So both services listen on loopback addresses, for example at the end of an SSH
//! tunnel, unless `start_with_carrier` gets a
//! [`ServiceCarrier`](crate::atp::service_session::ServiceCarrier) with TLS.
//!
//! A client keeps its connection for as long as a call takes, however many requests that needs.

#![forbid(unsafe_code)]

use crate::atp::service_session::{
    self, BlockingSession, Frame, FrameLimits, IDLE_TIME, OwnRuntime, Service, ServiceCarrier,
    ServiceClientCarrier, ServiceName, ServiceSocket, ServiceTarget, Session, SessionError,
};
use crate::cx::Cx;
use crate::net::atp::crypto::transport_session::{
    ATP_JOINT_CRYPTO_VERSION_V1, SessionRootKey, TransportCipherSuite, TransportCryptoError,
    TransportProtectionPolicy, open_object, seal_object,
};
use crate::net::atp::relay::{ProofTag, RelayReservationId};
use crate::runtime::{TaskHandle, spawn_blocking};
use crate::util::locked_file::LockedFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Wire protocol version for the live ATP remote transfer service.
///
/// Version 2 puts every request and answer into an authenticated session.
pub const REMOTE_TRANSFER_PROTOCOL_VERSION: u32 = 2;
/// Schema version for durable state, receipts, and CLI JSON outputs.
pub const REMOTE_TRANSFER_SCHEMA_VERSION: &str = "atp-remote-transfer-v1";

/// A relay, which can be a mailbox as well.
const RELAY_SERVICE: ServiceName = ServiceName {
    name: "relay",
    version: REMOTE_TRANSFER_PROTOCOL_VERSION,
};
/// A swarm donor.
const DONOR_SERVICE: ServiceName = ServiceName {
    name: "swarm-donor",
    version: REMOTE_TRANSFER_PROTOCOL_VERSION,
};
/// Largest request to a relay, and largest answer.
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Limit for a request to a swarm donor, which only gets short ones.
const MAX_DONOR_REQUEST_BYTES: usize = 64 * 1024;
const DEFAULT_CHUNK_BYTES: usize = 8 * 1024;
/// Sealed and written as hex digits, a chunk of this size still fits into a frame.
const MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_RECORDS_PER_EPOCH: u64 = 1_048_576;
const TRANSFER_ID_PREFIX: &str = "atp-xfer-";
/// Path code of connections without TLS, which are possible on loopback addresses only.
const PLAIN_TRANSPORT: &str = "atp_relay_tcp_plain";
/// Path code of connections with TLS 1.3 and certificates on both sides.
const TLS_TRANSPORT: &str = "atp_relay_tls13";
/// Least length of an end-to-end secret. The key is one fast hash of it and the relay stores the
/// sealed manifest, so whoever has the relay can try short secrets one after the other.
const MIN_SECRET_BYTES: usize = 32;
/// How long a recipient can fetch a transfer when nobody says anything else: 14 days.
const DEFAULT_LIFETIME_MS: u64 = 14 * 24 * 60 * 60 * 1000;
/// How long an unfinished upload is kept, if the relay keeps a transfer that long at all.
const UPLOAD_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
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
const CHECKPOINT_FILE: &str = "receiver_checkpoint.json";
/// Format of a swarm data set.
const DATASET_SCHEMA_VERSION: &str = "atp-swarm-dataset-v1";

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
        /// What each donor did in the run that completed the transfer.
        donors: Vec<SwarmDonorReport>,
        /// Donor OS PIDs that contributed verified chunks.
        verified_donor_pids: Vec<u32>,
        /// OS PID of the receiver process.
        receiver_pid: u32,
    },
}

/// What one swarm donor did for a transfer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SwarmDonorReport {
    /// Address of the donor, as the caller wrote it.
    pub addr: String,
    /// Chunks that came from it and were the right ones.
    pub chunks: u32,
    /// Size of these chunks in bytes.
    pub bytes: u64,
    /// Requests that it refused, or did not answer in time or with what was asked for.
    pub failures: u32,
    /// The last one of these failures.
    pub last_failure: Option<String>,
    /// It was not asked any more, because it refused a request or sent something forged.
    pub excluded: bool,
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

impl RemoteTransferStage {
    /// How messages name this stage.
    const fn description(self) -> &'static str {
        match self {
            Self::UploadingToIntermediary => "not completely uploaded",
            Self::IntermediaryAccepted => "waiting for its recipient",
            Self::RecipientPartialStaging => "partly fetched",
            Self::RecipientVerifiedCommit => "delivered",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }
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
    /// Longest time that a recipient can have, in milliseconds from the acceptance. A sender who
    /// names no time gets this one.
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
            max_ttl_ms: DEFAULT_LIFETIME_MS,
        }
    }
}

/// Bounded retry and resource budget for `#99` transfer admission and `#106` swarm pulls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTransferBudget {
    /// Maximum permitted plaintext payload size in bytes.
    pub max_payload_bytes: u64,
    /// How often a swarm donor is asked again for a chunk that it did not deliver. This limits a
    /// run to `chunks * donors * (max_retries_per_chunk + 1)` requests for chunks.
    pub max_retries_per_chunk: u32,
    /// Time in milliseconds for a whole request, from the connection to the end of the answer.
    pub request_timeout_ms: u64,
}

impl Default for RemoteTransferBudget {
    fn default() -> Self {
        Self {
            max_payload_bytes: 64 * 1024 * 1024,
            max_retries_per_chunk: 4,
            // An intermediary answers only when its files are synced.
            request_timeout_ms: 10_000,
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
#[non_exhaustive]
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
    /// Longest time that the recipient of a transfer can have. `None` from a swarm donor.
    pub max_ttl_ms: Option<u64>,
    /// Confirms intermediary acceptance is distinct from delivery & verified commit.
    pub durable_acceptance_distinct_from_commit: bool,
    /// OS PID of the remote service answering the negotiation.
    pub remote_pid: u32,
}

/// Durable receipt issued when an intermediary accepts ciphertext.
///
/// Explicitly distinguishes durable intermediary acceptance from recipient
/// delivery and end-to-end verified commit (`delivered_to_recipient == false`,
/// `verified_commit == false`, `verified_bytes == 0`). A sender who asks again after the
/// recipient's commit gets the same receipt with `stage`, `delivered_to_recipient` and
/// `verified_commit` as they are then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IntermediaryAcceptanceReceipt {
    /// Schema version.
    pub schema_version: String,
    /// Unique per-transfer identifier.
    pub transfer_id: String,
    /// Hex-encoded 128-bit relay reservation identifier (`RelayReservationId`).
    pub reservation_id: String,
    /// Negotiated remote mode (`Relay` or `DeferredMailbox`).
    pub mode: RemoteTransferMode,
    /// Transport between the sender and the intermediary: `atp_relay_tcp_plain`, or
    /// `atp_relay_tls13`.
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
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
pub struct RemoteTransferReceipt {
    /// Schema version.
    pub schema_version: String,
    /// Transfer identifier.
    pub transfer_id: String,
    /// Mode used to retrieve the transfer.
    pub mode: RemoteTransferMode,
    /// Sender according to the sealed manifest, which only holders of the secret can write.
    pub sender_peer: String,
    /// Recipient according to the sealed manifest, and the peer that fetched the transfer.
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
    /// Answers in this run with another chunk than the one asked for.
    pub duplicate_chunks_ignored: u64,
    /// Chunks in this run that were not the ones that the sender sealed.
    pub corrupt_chunks_rejected: u64,
    /// Requests for chunks in this run that got no answer in time, or none at all.
    pub timeout_retries: u64,
    /// Requests for chunks in this run, and one for each of `resumed_chunks`.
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
    /// Every swarm donor refused or sent something forged, and not all for the same reason.
    NoDonorLeft { detail: String },
    /// Evidence check rejected a local direct transfer or mismatched mode receipt.
    InvalidModeEvidence {
        expected_mode: RemoteTransferMode,
        detail: String,
    },
    /// Another running relay uses the data directory.
    DataDirInUse { data_dir: String },
    /// Another running command sends the same file or receives the same transfer.
    TransferInProgress { detail: String },
    /// The transfer has reached a stage in which the request is not possible.
    WrongStage {
        transfer_id: String,
        stage: RemoteTransferStage,
    },
    /// The end-to-end secret is short enough to be guessed.
    WeakSecret { bytes: usize, min_bytes: usize },
    /// A file name that must not be sent, or not be created in the destination directory.
    UnsafeFilename { name: String, reason: String },
    /// There is another file of this name, and nobody allowed to replace it.
    DestinationExists { path: String },
    /// The received file could not be put in its place without the risk of replacing another one.
    PublishFailed { path: String, detail: String },
    /// The transfer was delivered before, but the file is gone or has been changed since.
    DeliveredFileMissing {
        transfer_id: String,
        path: String,
        committed_at_unix_ms: u64,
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
                "transfer '{transfer_id}' expired at {} (now {})",
                rfc3339(*expires_at_unix_ms),
                rfc3339(*now_unix_ms)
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
            Self::NoDonorLeft { detail } => write!(f, "no swarm donor is left: {detail}"),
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
            Self::TransferInProgress { detail } => {
                write!(f, "another command is still running: {detail}")
            }
            Self::WrongStage { transfer_id, stage } => write!(
                f,
                "transfer '{transfer_id}' is {}, which does not allow this",
                stage.description()
            ),
            Self::WeakSecret { bytes, min_bytes } => write!(
                f,
                "the secret has {bytes} bytes and needs {min_bytes}; `asupersync atp keygen` creates one"
            ),
            Self::UnsafeFilename { name, reason } => {
                write!(f, "unsafe file name {name:?}: {reason}")
            }
            Self::DestinationExists { path } => {
                write!(f, "another file is at '{path}', and it was not replaced")
            }
            Self::PublishFailed { path, detail } => {
                write!(f, "cannot create the received file '{path}': {detail}")
            }
            Self::DeliveredFileMissing {
                transfer_id,
                path,
                committed_at_unix_ms,
            } => write!(
                f,
                "transfer '{transfer_id}' was delivered to '{path}' at {}, but that file is gone or \
                 has been changed, and the relay has deleted its copy: the sender has to send it again",
                rfc3339(*committed_at_unix_ms)
            ),
            Self::Io { detail } => write!(f, "I/O error: {detail}"),
        }
    }
}

impl std::error::Error for RemoteTransferError {}

impl RemoteTransferError {
    /// Stable name of the failure for programs, as the CLI reports it.
    #[must_use]
    pub const fn cli_error_type(&self) -> &'static str {
        match self {
            Self::InvalidArgument { .. } => "atp_invalid_argument",
            Self::UnsupportedCombination { .. } => "atp_unsupported_combination",
            Self::UnprotectedDowngradeDenied { .. } => "atp_downgrade_denied",
            Self::Unauthorized { .. } => "atp_unauthorized",
            Self::TransferExpired { .. } => "atp_transfer_expired",
            Self::TransferCancelled { .. } => "atp_transfer_cancelled",
            Self::QuotaExceeded { .. } => "atp_quota_exceeded",
            Self::BudgetExhausted { .. } => "atp_budget_exhausted",
            Self::IntegrityVerificationFailed { .. } => "atp_integrity_failed",
            Self::NotFound { .. } => "atp_not_found",
            Self::NoDonorLeft { .. } => "atp_no_donor_left",
            Self::InvalidModeEvidence { .. } => "atp_invalid_mode_evidence",
            Self::DataDirInUse { .. } => "atp_data_dir_in_use",
            Self::TransferInProgress { .. } => "atp_transfer_in_progress",
            Self::WrongStage { .. } => "atp_wrong_stage",
            Self::WeakSecret { .. } => "atp_weak_secret",
            Self::UnsafeFilename { .. } => "atp_unsafe_filename",
            Self::DestinationExists { .. } => "atp_destination_exists",
            Self::PublishFailed { .. } => "atp_publish_failed",
            Self::DeliveredFileMissing { .. } => "atp_delivered_file_missing",
            Self::Io { .. } => "atp_remote_io_error",
        }
    }
}

impl From<SessionError> for RemoteTransferError {
    fn from(error: SessionError) -> Self {
        let detail = error.to_string();
        match error {
            SessionError::Unprotected(_) => Self::UnprotectedDowngradeDenied { detail },
            SessionError::Refused => Self::Unauthorized { detail },
            SessionError::WrongService(_) => Self::InvalidArgument { detail },
            SessionError::NotAuthentic => Self::IntegrityVerificationFailed { detail },
            _ => Self::Io { detail },
        }
    }
}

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

// ---------------------------------------------------------------------------
// Internal end-to-end AEAD manifest & chunk helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedEndToEndManifest {
    transfer_id: String,
    sender_peer: String,
    recipient_peer: String,
    logical_filename: String,
    plaintext_len: u64,
    plaintext_sha256: String,
    chunk_size: usize,
    chunk_sha256s: Vec<String>,
    sender_pid: u32,
}

impl SealedEndToEndManifest {
    fn total_chunks(&self) -> u32 {
        u32::try_from(self.chunk_sha256s.len()).unwrap_or(u32::MAX)
    }

    /// Whether `chunk` is what this manifest names under this number.
    fn names_chunk(&self, chunk_index: u32, chunk: &[u8]) -> bool {
        usize::try_from(chunk_index)
            .ok()
            .and_then(|index| self.chunk_sha256s.get(index))
            .is_some_and(|expected| *expected == sha256_hex(chunk))
    }

    /// Cut the content the way this manifest says. An empty file has one empty chunk.
    fn split<'a>(&self, plaintext: &'a [u8]) -> impl Iterator<Item = (u32, &'a [u8])> {
        (0..).zip(split_content(plaintext, self.chunk_size))
    }
}

fn split_content(plaintext: &[u8], chunk_size: usize) -> impl Iterator<Item = &[u8]> {
    let empty = plaintext.is_empty().then_some(plaintext);
    empty.into_iter().chain(plaintext.chunks(chunk_size.max(1)))
}

/// Read `content` in the chunks that [`split_content`] cuts, without having all of it in memory.
fn for_each_chunk(
    content: &mut impl Read,
    chunk_size: usize,
    mut use_chunk: impl FnMut(u32, &[u8]) -> Result<(), RemoteTransferError>,
) -> Result<(), RemoteTransferError> {
    let mut chunk = Vec::new();
    for chunk_index in 0..=u32::MAX {
        chunk.clear();
        content
            .by_ref()
            .take(u64::try_from(chunk_size).unwrap_or(u64::MAX))
            .read_to_end(&mut chunk)
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("read the source: {err}"),
            })?;
        if !chunk.is_empty() || chunk_index == 0 {
            use_chunk(chunk_index, &chunk)?;
        }
        if chunk.len() < chunk_size {
            return Ok(());
        }
    }
    Err(RemoteTransferError::BudgetExhausted {
        detail: "the number of chunks exceeds u32; choose a larger chunk size".to_owned(),
    })
}

/// A file on its way to one recipient.
struct OutgoingFile<'a> {
    secret: &'a [u8],
    suite: TransportCipherSuite,
    manifest: SealedEndToEndManifest,
}

impl<'a> OutgoingFile<'a> {
    fn new(
        secret: &'a [u8],
        suite: TransportCipherSuite,
        [sender_peer, recipient_peer]: [&str; 2],
        logical_filename: String,
        plaintext: &mut impl Read,
        chunk_size: Option<usize>,
    ) -> Result<Self, RemoteTransferError> {
        let chunk_size = chunk_size.unwrap_or(DEFAULT_CHUNK_BYTES).max(64);
        if chunk_size > MAX_CHUNK_BYTES {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!("chunk size {chunk_size} is above the limit of {MAX_CHUNK_BYTES}"),
            });
        }
        let mut plaintext_len = 0_u64;
        let mut plaintext_sha256 = Sha256::new();
        let mut chunk_sha256s = Vec::new();
        for_each_chunk(plaintext, chunk_size, |_, chunk| {
            plaintext_len += u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            plaintext_sha256.update(chunk);
            chunk_sha256s.push(sha256_hex(chunk));
            Ok(())
        })?;
        let manifest = SealedEndToEndManifest {
            transfer_id: generate_transfer_id()?,
            sender_peer: sender_peer.to_owned(),
            recipient_peer: recipient_peer.to_owned(),
            logical_filename,
            plaintext_len,
            plaintext_sha256: hex::encode(plaintext_sha256.finalize()),
            chunk_size,
            chunk_sha256s,
            sender_pid: std::process::id(),
        };
        Ok(Self {
            secret,
            suite,
            manifest,
        })
    }

    fn seal_manifest(&self) -> Result<Vec<u8>, RemoteTransferError> {
        let manifest =
            serde_json::to_vec(&self.manifest).map_err(|err| RemoteTransferError::Io {
                detail: format!("encode manifest: {err}"),
            })?;
        seal_part(
            self.secret,
            &self.manifest.transfer_id,
            self.suite,
            "manifest",
            &manifest,
        )
    }

    /// A chunk that the manifest does not name is refused here, because every recipient would.
    fn seal_chunk(&self, chunk_index: u32, chunk: &[u8]) -> Result<Vec<u8>, RemoteTransferError> {
        let transfer_id = &self.manifest.transfer_id;
        if !self.manifest.names_chunk(chunk_index, chunk) {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: format!("chunk {chunk_index} has changed since '{transfer_id}' began"),
            });
        }
        seal_part(
            self.secret,
            transfer_id,
            self.suite,
            &format!("chunk:{chunk_index}"),
            chunk,
        )
    }

    fn seal_chunks(
        &self,
        plaintext: &[u8],
        wanted: impl Fn(u32) -> bool,
    ) -> Result<Vec<(u32, Vec<u8>)>, RemoteTransferError> {
        self.manifest
            .split(plaintext)
            .filter(|(chunk_index, _)| wanted(*chunk_index))
            .map(|(chunk_index, chunk)| Ok((chunk_index, self.seal_chunk(chunk_index, chunk)?)))
            .collect()
    }
}

fn open_manifest(
    secret: &[u8],
    transfer_id: &str,
    suite: TransportCipherSuite,
    sealed_manifest_hex: &str,
) -> Result<SealedEndToEndManifest, RemoteTransferError> {
    let sealed = hex::decode(sealed_manifest_hex).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("invalid manifest hex: {err}"),
        }
    })?;
    let manifest = open_part(secret, transfer_id, suite, "manifest", &sealed)?;
    let manifest: SealedEndToEndManifest = serde_json::from_slice(&manifest).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("corrupt manifest JSON: {err}"),
        }
    })?;
    if manifest.transfer_id != transfer_id {
        return Err(RemoteTransferError::IntegrityVerificationFailed {
            detail: "manifest transfer_id mismatch".to_owned(),
        });
    }
    Ok(manifest)
}

fn check_secret(secret: &[u8]) -> Result<(), RemoteTransferError> {
    if secret.len() < MIN_SECRET_BYTES {
        return Err(RemoteTransferError::WeakSecret {
            bytes: secret.len(),
            min_bytes: MIN_SECRET_BYTES,
        });
    }
    Ok(())
}

/// Refuse names that lead out of a directory or that a terminal would not show as they are.
fn check_filename(name: &str, allow_hidden: bool) -> Result<(), RemoteTransferError> {
    let reason = if name.is_empty() || name == "." || name == ".." {
        "it is no file name"
    } else if name.contains(['/', '\\']) || (cfg!(windows) && name.contains(':')) {
        "it contains a path separator"
    } else if name.contains(char::is_control) {
        "it contains control characters"
    } else if name.starts_with('.') && !allow_hidden {
        "it begins with a dot, as many settings files do; --allow-hidden accepts it"
    } else {
        return Ok(());
    };
    Err(RemoteTransferError::UnsafeFilename {
        name: name.to_owned(),
        reason: reason.to_owned(),
    })
}

/// The name under which a file is sent.
fn name_to_send(source: &Path, name: Option<&str>) -> Result<String, RemoteTransferError> {
    let own = source.file_name().unwrap_or_default();
    let Some(name) = name.or_else(|| own.to_str()) else {
        return Err(RemoteTransferError::UnsafeFilename {
            name: own.to_string_lossy().into_owned(),
            reason: "it is not UTF-8; give the file another name with --name".to_owned(),
        });
    };
    check_filename(name, true)?;
    Ok(name.to_owned())
}

fn check_ttl(ttl_ms: u64, max_ttl_ms: u64) -> Result<(), RemoteTransferError> {
    if (1..=max_ttl_ms).contains(&ttl_ms) {
        return Ok(());
    }
    Err(RemoteTransferError::InvalidArgument {
        detail: format!("ttl_ms {ttl_ms} is outside the allowed range 1..={max_ttl_ms}"),
    })
}

fn read_source(source: &Path) -> Result<Vec<u8>, RemoteTransferError> {
    fs::read(source).map_err(|err| RemoteTransferError::Io {
        detail: format!("read source '{}': {err}", source.display()),
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn rfc3339(unix_ms: u64) -> String {
    crate::time::utc::format_unix_nanos_rfc3339(unix_ms.saturating_mul(1_000_000))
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

/// Seal one part of a transfer: `manifest` or `chunk:N`. The parts are independent of each other,
/// so that a recipient can fetch them in any order and from anyone.
fn seal_part(
    shared_secret: &[u8],
    transfer_id: &str,
    suite: TransportCipherSuite,
    part: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, RemoteTransferError> {
    let object_id = format!("{transfer_id}:{part}");
    let root = derive_e2e_root_key(shared_secret, &object_id)?;
    seal_object(&root, suite, &object_id, plaintext).map_err(|err| match err {
        TransportCryptoError::NoRandomBytes(_) => RemoteTransferError::Io {
            detail: format!("seal {part}: {err}"),
        },
        err => RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("seal {part}: {err}"),
        },
    })
}

/// Open what [`seal_part`] made for the same transfer and the same part.
fn open_part(
    shared_secret: &[u8],
    transfer_id: &str,
    suite: TransportCipherSuite,
    part: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, RemoteTransferError> {
    let object_id = format!("{transfer_id}:{part}");
    let root = derive_e2e_root_key(shared_secret, &object_id)?;
    open_object(&root, suite, &object_id, sealed).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("AEAD verification failed for {part}: {err}"),
        }
    })
}

/// Options for writing a file that only this user may read.
pub(super) fn private_file() -> OpenOptions {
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
pub(super) fn create_private_dir(path: &Path) -> io::Result<()> {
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
pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub(super) fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Put `data` at `path` in one step: after a crash the old or the new content is there.
pub(super) fn replace_file(path: &Path, data: &[u8], mut options: OpenOptions) -> io::Result<()> {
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
pub(super) fn remove_leftovers(dir: &Path, name: &str) -> io::Result<()> {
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

/// Create the absolute path `dir` with `create`, and make every new directory on the way survive
/// a power failure.
pub(super) fn create_dir_durably(dir: &Path, create: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    let existing = dir.ancestors().find(|path| path.exists());
    create(dir)?;
    dir.ancestors()
        .take_while(|path| Some(*path) != existing)
        .filter_map(Path::parent)
        .try_for_each(sync_dir)
}

/// Write a file of a sender's or receiver's state, for this user only.
fn write_state_json<T: Serialize>(path: &Path, value: &T) -> Result<(), RemoteTransferError> {
    serde_json::to_vec_pretty(value)
        .map_err(io::Error::from)
        .and_then(|json| replace_file(path, &json, private_file()))
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("write '{}': {err}", path.display()),
        })
}

/// Read a file of a sender's or receiver's state. `None` if there is none.
fn read_state_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>, RemoteTransferError> {
    let json = match fs::read(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        json => json,
    };
    json.and_then(|json| serde_json::from_slice(&json).map_err(io::Error::from))
        .map(Some)
        .map_err(|err| RemoteTransferError::Io {
            detail: format!("read '{}': {err}", path.display()),
        })
}

/// Take a lock that ends with this process. `None` if another process has it.
fn try_lock_file(path: &Path) -> io::Result<Option<LockedFile>> {
    let lock = private_file().create(true).truncate(false).open(path)?;
    match LockedFile::try_lock(lock) {
        Ok(lock) => Ok(Some(lock)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(err)) => Err(err),
    }
}

/// A lock file that is there only while a command runs.
struct CommandLock {
    #[cfg(unix)]
    path: PathBuf,
    _file: LockedFile,
}

impl CommandLock {
    fn take(path: PathBuf, busy: &str) -> Result<Self, RemoteTransferError> {
        let lock = Self::try_take(&path).map_err(|err| RemoteTransferError::Io {
            detail: format!("lock '{}': {err}", path.display()),
        })?;
        match lock {
            Some(file) => Ok(Self {
                #[cfg(unix)]
                path,
                _file: file,
            }),
            None => Err(RemoteTransferError::TransferInProgress {
                detail: busy.to_owned(),
            }),
        }
    }

    fn try_take(path: &Path) -> io::Result<Option<LockedFile>> {
        loop {
            let Some(file) = try_lock_file(path)? else {
                return Ok(None);
            };
            // The process that had the lock before may have removed the file just now.
            if is_file_at(&file, path)? {
                return Ok(Some(file));
            }
        }
    }
}

impl Drop for CommandLock {
    fn drop(&mut self) {
        // Elsewhere nothing tells a waiting process that its lock file is gone, so it stays.
        #[cfg(unix)]
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn is_file_at(file: &File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let held = file.metadata()?;
    match fs::metadata(path) {
        Ok(found) => Ok((held.dev(), held.ino()) == (found.dev(), found.ino())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn is_file_at(_file: &File, _path: &Path) -> io::Result<bool> {
    Ok(true)
}

/// A path that means the same in a later run, whatever directory that one starts in.
fn absolute(path: &Path) -> Result<PathBuf, RemoteTransferError> {
    std::path::absolute(path).map_err(|err| RemoteTransferError::InvalidArgument {
        detail: format!("path '{}': {err}", path.display()),
    })
}

/// Create the received file `name` in `dir`, in one step and with its whole content. Another file
/// of this name is replaced only with `overwrite`; one with the same content is the result of an
/// interrupted run and stays.
fn publish_file(
    dir: &Path,
    name: &str,
    content: &[u8],
    transfer_id: &str,
    options: ReceiveOptions,
) -> Result<PathBuf, RemoteTransferError> {
    check_filename(name, options.allow_hidden)?;
    let dir = &absolute(dir)?;
    let path = dir.join(name);
    let failed = |detail: String| RemoteTransferError::PublishFailed {
        path: path.display().to_string(),
        detail,
    };
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|err| failed(err.to_string()))?;
    let staged = dir.join(format!(".{transfer_id}.{}.tmp", hex::encode(random)));
    let created = create_dir_durably(dir, |dir| fs::create_dir_all(dir));
    let written = created.and_then(|()| {
        let _ = remove_leftovers(dir, transfer_id);
        let mut file = File::create_new(&staged)?;
        file.write_all(content)?;
        file.sync_all()
    });
    if let Err(err) = written {
        let _ = fs::remove_file(&staged);
        return Err(failed(err.to_string()));
    }
    let placed = if options.overwrite {
        fs::rename(&staged, &path)
    } else {
        fs::hard_link(&staged, &path)
    };
    let _ = fs::remove_file(&staged);
    match placed {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let same = fs::symlink_metadata(&path).is_ok_and(|found| found.is_file())
                && fs::read(&path).is_ok_and(|found| found == content);
            if !same {
                return Err(RemoteTransferError::DestinationExists {
                    path: path.display().to_string(),
                });
            }
        }
        // The staged file could be created in the same directory, so this is about the link itself.
        Err(err) if !options.overwrite => {
            return Err(failed(format!(
                "no hard link possible ({err}), and without one another file could be replaced; \
                 choose a directory on another file system, or accept the risk with --overwrite"
            )));
        }
        Err(err) => return Err(failed(err.to_string())),
    }
    sync_dir(dir).map_err(|err| failed(err.to_string()))?;
    Ok(path)
}

// ---------------------------------------------------------------------------
// Wire RPC protocol
// ---------------------------------------------------------------------------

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
        sender_pid: u32,
        sealed_manifest_hex: String,
    },
    /// What has become of a transfer. Only its sender may ask.
    TransferProgress {
        transfer_id: String,
    },
    PutOpaqueChunk {
        transfer_id: String,
        chunk_index: u32,
        sealed_chunk_hex: String,
        proof_tag_hex: String,
    },
    /// The recipient has `ttl_ms` from the acceptance, or as long as the relay allows. A repeated
    /// request gets the first receipt again and changes nothing.
    FinalizeIntermediaryAcceptance {
        transfer_id: String,
        ttl_ms: Option<u64>,
    },
    /// The transfers to the caller, or with `sent` those from the caller.
    ListRecipientTransfers {
        mode: Option<RemoteTransferMode>,
        #[serde(default)]
        sent: bool,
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
    /// With `only_while_uploading` an accepted transfer stays, because it is the recipient's mail.
    CancelTransfer {
        transfer_id: String,
        #[serde(default)]
        only_while_uploading: bool,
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

impl RemoteRpcRequest {
    /// What is asked for, and about which transfer. For the trace.
    fn subject(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Negotiate { .. } => ("negotiate", None),
            Self::Status => ("status", None),
            Self::BeginIntermediaryTransfer { transfer_id, .. } => {
                ("begin_intermediary_transfer", Some(transfer_id))
            }
            Self::TransferProgress { transfer_id } => ("transfer_progress", Some(transfer_id)),
            Self::PutOpaqueChunk { transfer_id, .. } => ("put_opaque_chunk", Some(transfer_id)),
            Self::FinalizeIntermediaryAcceptance { transfer_id, .. } => {
                ("finalize_intermediary_acceptance", Some(transfer_id))
            }
            Self::ListRecipientTransfers { .. } => ("list_recipient_transfers", None),
            Self::GetTransferMetadata { transfer_id } => {
                ("get_transfer_metadata", Some(transfer_id))
            }
            Self::FetchOpaqueChunk { transfer_id, .. } => ("fetch_opaque_chunk", Some(transfer_id)),
            Self::AckVerifiedCommit { transfer_id, .. } => {
                ("ack_verified_commit", Some(transfer_id))
            }
            Self::CancelTransfer { transfer_id, .. } => ("cancel_transfer", Some(transfer_id)),
            Self::CleanupExpired => ("cleanup_expired", None),
            Self::SwarmDescribe { transfer_id } => ("swarm_describe", Some(transfer_id)),
            Self::SwarmFetchChunk { transfer_id, .. } => ("swarm_fetch_chunk", Some(transfer_id)),
        }
    }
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
    TransferProgress {
        summary: IntermediaryTransferSummary,
        stored_chunk_indexes: Vec<u32>,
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
    /// Size of the stored manifest, 0 once the transfer has ended.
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
        self.record.manifest_bytes = 0;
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

    /// Delete the content of an ended transfer.
    fn delete_unneeded(&mut self) {
        self.chunks.clear();
        let _ = fs::remove_dir_all(self.dir.join(CHUNKS_DIR));
        let _ = fs::remove_file(self.dir.join(MANIFEST_FILE));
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

    /// Refuse a request that is possible only in one of these stages.
    fn require_stage(
        &self,
        allowed: &[RemoteTransferStage],
        now_unix_ms: u64,
    ) -> Result<(), RemoteTransferError> {
        let transfer_id = self.record.transfer_id.clone();
        match self.record.stage {
            stage if allowed.contains(&stage) => Ok(()),
            RemoteTransferStage::Cancelled => {
                Err(RemoteTransferError::TransferCancelled { transfer_id })
            }
            RemoteTransferStage::Expired => Err(RemoteTransferError::TransferExpired {
                transfer_id,
                expires_at_unix_ms: self.record.expires_at_unix_ms,
                now_unix_ms,
            }),
            stage => Err(RemoteTransferError::WrongStage { transfer_id, stage }),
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
    transport_code: &'static str,
    quota: IntermediaryQuotaPolicy,
    accounts: BTreeMap<String, RemotePeerAccount>,
    transfers: BTreeMap<String, StoredTransfer>,
    counters: EndedCounters,
    /// Transfers that cannot be read, by reservation, and the bytes in their directories.
    damaged: BTreeMap<String, u64>,
    recovered_from_disk: bool,
    /// Keeps a second relay out of the data directory.
    _lock: LockedFile,
}

impl IntermediaryState {
    fn load_or_create(
        profile: RemoteServiceProfile,
        data_dir: PathBuf,
        listen_addr: SocketAddr,
        transport_code: &'static str,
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
            transport_code,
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
    fn lock_data_dir(data_dir: &Path) -> Result<LockedFile, RemoteTransferError> {
        let io_error = |err: io::Error| RemoteTransferError::Io {
            detail: format!("lock data directory '{}': {err}", data_dir.display()),
        };
        create_private_dir(data_dir)
            .and_then(|()| try_lock_file(&data_dir.join(LOCK_FILE)))
            .map_err(io_error)?
            .ok_or_else(|| RemoteTransferError::DataDirInUse {
                data_dir: data_dir.display().to_string(),
            })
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
                        max_ttl_ms: Some(self.quota.max_ttl_ms),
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
                let expires_at = now.saturating_add(UPLOAD_LIFETIME_MS.min(self.quota.max_ttl_ms));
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
                transfer.require_stage(&[RemoteTransferStage::UploadingToIntermediary], now)?;
                let total_chunks = transfer.record.total_chunks;
                if chunk_index >= total_chunks {
                    return Err(RemoteTransferError::InvalidArgument {
                        detail: format!(
                            "chunk_index {chunk_index} out of bounds for total_chunks {total_chunks}"
                        ),
                    });
                }
                if let Some(stored) = transfer.chunks.get(&chunk_index) {
                    // The same request again is no error, but a stored chunk never changes.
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
            RemoteRpcRequest::TransferProgress { transfer_id } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Sender)?;
                Ok(RemoteRpcResponse::TransferProgress {
                    summary: transfer.to_summary(),
                    stored_chunk_indexes: transfer.chunks.keys().copied().collect(),
                })
            }
            RemoteRpcRequest::FinalizeIntermediaryAcceptance {
                transfer_id,
                ttl_ms,
            } => {
                let intermediary_addr = self.listen_addr.to_string();
                let relay_transport_code = self.transport_code.to_owned();
                let max_ttl_ms = self.quota.max_ttl_ms;
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Sender)?;
                if !transfer.record.recipient_commit_acknowledged {
                    transfer.require_stage(
                        &[
                            RemoteTransferStage::UploadingToIntermediary,
                            RemoteTransferStage::IntermediaryAccepted,
                        ],
                        now,
                    )?;
                }
                if transfer.record.stage == RemoteTransferStage::UploadingToIntermediary {
                    let ttl_ms = ttl_ms.unwrap_or(max_ttl_ms);
                    check_ttl(ttl_ms, max_ttl_ms)?;
                    if transfer.stored_chunk_count() != transfer.record.total_chunks {
                        return Err(RemoteTransferError::InvalidArgument {
                            detail: format!(
                                "cannot finalize acceptance: only {}/{} chunks stored",
                                transfer.stored_chunk_count(),
                                transfer.record.total_chunks
                            ),
                        });
                    }
                    let uploading = transfer.record.clone();
                    // From here on this is the size of the content, also in later receipts.
                    transfer.record.declared_ciphertext_bytes = transfer.stored_bytes();
                    transfer.record.expires_at_unix_ms = now.saturating_add(ttl_ms);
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
                let delivered = rec.recipient_commit_acknowledged;
                let receipt = IntermediaryAcceptanceReceipt {
                    schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                    transfer_id: rec.transfer_id.clone(),
                    reservation_id: rec.reservation_id.clone(),
                    mode: rec.mode,
                    relay_transport_code,
                    sender_peer: rec.sender_peer.clone(),
                    recipient_peer: rec.recipient_peer.clone(),
                    stage: if delivered {
                        RemoteTransferStage::RecipientVerifiedCommit
                    } else {
                        RemoteTransferStage::IntermediaryAccepted
                    },
                    intermediary_addr,
                    intermediary_pid: rec.intermediary_accept_pid,
                    acceptance_id: rec.acceptance_id.clone().unwrap_or_default(),
                    total_chunks: rec.total_chunks,
                    accepted_ciphertext_bytes: rec.declared_ciphertext_bytes,
                    metadata_visibility: rec.metadata_visibility,
                    delivered_to_recipient: delivered,
                    verified_commit: delivered,
                    verified_bytes: 0,
                    accepted_at_unix_ms: rec.accepted_at_unix_ms.unwrap_or(now),
                    expires_at_unix_ms: rec.expires_at_unix_ms,
                };
                Ok(RemoteRpcResponse::Accepted { receipt })
            }
            RemoteRpcRequest::ListRecipientTransfers { mode, sent } => {
                let transfers = self
                    .transfers
                    .values()
                    .filter(|transfer| {
                        let record = &transfer.record;
                        let party = if sent {
                            &record.sender_peer
                        } else {
                            &record.recipient_peer
                        };
                        party == caller_peer && mode.is_none_or(|m| record.mode == m)
                    })
                    .map(StoredTransfer::to_summary)
                    .collect();
                Ok(RemoteRpcResponse::TransferList { transfers })
            }
            RemoteRpcRequest::GetTransferMetadata { transfer_id } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Recipient)?;
                transfer.require_stage(&[RemoteTransferStage::IntermediaryAccepted], now)?;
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
                transfer.require_stage(&[RemoteTransferStage::IntermediaryAccepted], now)?;
                let stored = transfer.chunks.get(&chunk_index).ok_or_else(|| {
                    RemoteTransferError::InvalidArgument {
                        detail: format!("transfer '{transfer_id}' has no chunk {chunk_index}"),
                    }
                })?;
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
                transfer.require_stage(
                    &[
                        RemoteTransferStage::IntermediaryAccepted,
                        RemoteTransferStage::RecipientVerifiedCommit,
                        RemoteTransferStage::Expired,
                    ],
                    now,
                )?;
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
            RemoteRpcRequest::CancelTransfer {
                transfer_id,
                only_while_uploading,
            } => {
                let transfer =
                    self.transfer_for(&transfer_id, caller_peer, TransferParty::Either)?;
                let before = transfer.charged_bytes();
                let mut allowed = vec![
                    RemoteTransferStage::UploadingToIntermediary,
                    RemoteTransferStage::Cancelled,
                ];
                if !only_while_uploading {
                    allowed.push(RemoteTransferStage::IntermediaryAccepted);
                }
                transfer.require_stage(&allowed, now)?;
                if transfer.record.is_active() {
                    transfer
                        .end(RemoteTransferStage::Cancelled, now)
                        .map_err(|err| storage_error(&err))?;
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

/// Longest name with which a caller can introduce itself.
const MAX_PEER_BYTES: usize = 255;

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
        if peer.len() > MAX_PEER_BYTES {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!("account '{peer}' has a name of more than {MAX_PEER_BYTES} bytes"),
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

/// What a live service answers with. It may read and write files.
type Answer = dyn Fn(&str, RemoteRpcRequest) -> Result<RemoteRpcResponse, RemoteTransferError>
    + Send
    + Sync;

/// A live service as its listener sees it.
struct RpcService {
    name: ServiceName,
    max_request_bytes: usize,
    accounts: BTreeMap<String, RemotePeerAccount>,
    answer: Box<Answer>,
}

impl Service for RpcService {
    fn name(&self) -> ServiceName {
        self.name
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        let account = self.accounts.get(caller)?;
        Some(Zeroizing::new(account.auth_token.clone()))
    }

    /// Answer the requests of one caller, one after the other.
    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        let limits = FrameLimits {
            message: self.max_request_bytes,
            data: 0,
        };
        while let Ok(Frame::Message(message)) = session.receive(&cx, IDLE_TIME, limits).await {
            let bytes = message.len().to_string();
            let (mut op, mut transfer) = ("unreadable", String::new());
            let request = serde_json::from_slice::<RemoteRpcRequest>(&message);
            drop(message);
            let answer = match request {
                Ok(request) => {
                    let (name, transfer_id) = request.subject();
                    op = name;
                    // A caller can send anything in place of an ID.
                    transfer_id
                        .map_or("", |id| {
                            validate_transfer_id(id).map_or("not an id", |()| id)
                        })
                        .clone_into(&mut transfer);
                    let service = Arc::clone(&self);
                    let caller = session.caller().to_owned();
                    let answer = spawn_blocking(move || (service.answer)(&caller, request));
                    session.working(&cx, answer).await
                }
                Err(err) => Ok(Err(RemoteTransferError::InvalidArgument {
                    detail: format!("invalid RPC request payload: {err}"),
                })),
            };
            let decision = match &answer {
                Ok(Ok(_)) => "done".to_owned(),
                Ok(Err(refused)) => refused.cli_error_type().to_owned(),
                Err(error) => format!("connection lost: {error}"),
            };
            let fields = [
                ("service", self.name.name),
                ("session", session.id()),
                ("caller", session.caller()),
                ("request", op),
                ("transfer", &transfer),
                ("bytes", &bytes),
                ("decision", &decision),
            ];
            cx.trace_with_fields("atp_remote.request", &fields);
            let Ok(answer) = answer else {
                return;
            };
            let answer = answer.unwrap_or_else(|error| RemoteRpcResponse::Error { error });
            if session.send(&cx, &answer).await.is_err() {
                return;
            }
        }
    }
}

/// A live service on a runtime of its own. Dropping it ends its connections and waits for them.
struct RpcServer {
    listen_addr: SocketAddr,
    accepting: TaskHandle<io::Error>,
    runtime: OwnRuntime,
}

impl RpcServer {
    /// Bind `listen_addr` and serve what `service` makes of the bound address.
    fn start(
        listen_addr: SocketAddr,
        carrier: ServiceCarrier,
        service: impl FnOnce(SocketAddr) -> Result<RpcService, RemoteTransferError>,
    ) -> Result<Self, RemoteTransferError> {
        let cannot_listen = |error| match error {
            SessionError::Unprotected(_) => RemoteTransferError::UnprotectedDowngradeDenied {
                detail: format!(
                    "refusing to listen on {listen_addr}: everybody on the way could read the \
                     connections. Listen on a loopback address and let the other machine connect \
                     through an SSH tunnel (ssh -L)"
                ),
            },
            error => RemoteTransferError::Io {
                detail: format!("listen on {listen_addr}: {error}"),
            },
        };
        let (runtime, (listen_addr, accepting)) = OwnRuntime::start(async move |cx: Cx| {
            let socket = ServiceSocket::bind(listen_addr, carrier);
            let socket = socket.await.map_err(cannot_listen)?;
            let bound = socket.addr();
            let accepting = socket.serve(&cx, Arc::new(service(bound)?))?;
            Ok::<_, RemoteTransferError>((bound, accepting))
        })?;
        Ok(Self {
            listen_addr,
            accepting,
            runtime,
        })
    }

    /// Block until `stop` is ready. If the service ends by itself before, say why.
    fn wait_until(&mut self, stop: impl Future<Output = ()>) -> Result<(), RemoteTransferError> {
        let ended = self.runtime.wait_until(stop, &mut self.accepting);
        ended.map_err(|lost| {
            let detail = lost.map_or_else(
                || "the service has ended".to_owned(),
                |err| format!("the listener was lost: {err}"),
            );
            RemoteTransferError::Io { detail }
        })
    }
}

/// Live TCP-backed ATP relay / deferred-mailbox intermediary service.
///
/// It runs on a runtime of its own until it is stopped or dropped.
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
        let carrier = ServiceCarrier::loopback();
        Self::start_with_carrier(listen_addr, profile, data_dir, quota, accounts, carrier)
    }

    /// Like [`Self::start`], for callers that come through `carrier`. With TLS, `listen_addr` may
    /// be any address of this machine.
    pub fn start_with_carrier(
        listen_addr: SocketAddr,
        profile: RemoteServiceProfile,
        data_dir: PathBuf,
        quota: IntermediaryQuotaPolicy,
        accounts: Vec<RemotePeerAccount>,
        carrier: ServiceCarrier,
    ) -> Result<Self, RemoteTransferError> {
        if profile == RemoteServiceProfile::SwarmDonor {
            return Err(RemoteTransferError::InvalidArgument {
                detail: "use LiveSwarmDonorService for SwarmDonor profile".to_owned(),
            });
        }
        let accounts = accounts_by_peer(accounts)?;
        let transport_code = if carrier.is_protected() {
            TLS_TRANSPORT
        } else {
            PLAIN_TRANSPORT
        };
        let server = RpcServer::start(listen_addr, carrier, |bound_addr| {
            let state = Mutex::new(IntermediaryState::load_or_create(
                profile,
                data_dir,
                bound_addr,
                transport_code,
                quota,
                accounts.clone(),
            )?);
            let answer = move |caller: &str, request| {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handle_request(caller, request)
            };
            Ok(RpcService {
                name: RELAY_SERVICE,
                max_request_bytes: MAX_FRAME_BYTES,
                accounts,
                answer: Box::new(answer),
            })
        })?;
        Ok(Self { server })
    }

    /// Actual bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.server.listen_addr
    }

    /// Stop the service and wait for the end of its connections.
    pub fn stop(self) {
        drop(self);
    }

    /// Block until `stop` is ready, and then [`stop`](Self::stop).
    ///
    /// # Errors
    ///
    /// Fails when the service ends by itself, which it does only when it loses its listener.
    pub fn run_until(mut self, stop: impl Future<Output = ()>) -> Result<(), RemoteTransferError> {
        self.server.wait_until(stop)
    }
}

// ---------------------------------------------------------------------------
// Swarm: one sealed file, served by several donors
// ---------------------------------------------------------------------------

/// The first line of a data set, as JSON. The sealed chunks follow in their order, each one after
/// its length in four bytes (big-endian).
///
/// Only the manifest is protected. Everything else here is what the donor goes by, and a recipient
/// compares it with the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwarmDatasetHeader {
    schema_version: String,
    transfer_id: String,
    sender_peer: String,
    recipient_peer: String,
    negotiated_cipher_suite: String,
    expires_at_unix_ms: u64,
    total_chunks: u32,
    sealed_manifest_hex: String,
}

/// What [`seal_swarm_dataset`] has written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SealedSwarmDataset {
    /// The recipient asks the donors for this ID.
    pub transfer_id: String,
    /// The file to copy to the donors.
    pub dataset: PathBuf,
    /// The only peer that donors give the chunks to.
    pub recipient_peer: String,
    /// Number of sealed chunks.
    pub total_chunks: u32,
    /// Size of the source file.
    pub plaintext_bytes: u64,
    /// When donors stop serving it (RFC 3339).
    pub expires_at: String,
    /// The same time in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

/// Seal a file for `recipient_peer` and write it to the new file `dataset`, which on Unix only
/// this user can read.
///
/// Copies of that file go to the donors, who can neither read nor change the content without
/// notice. `options.ttl_ms` counts from now; without it the donors serve the file for 14 days.
///
/// The source is read twice, chunk by chunk, and must not change in the meantime. An existing file
/// is refused with [`RemoteTransferError::DestinationExists`].
///
/// `e2e_shared_secret` needs at least 32 bytes that nobody can guess.
pub fn seal_swarm_dataset(
    source: &Path,
    sender_peer: &str,
    recipient_peer: &str,
    e2e_shared_secret: &[u8],
    dataset: &Path,
    options: &SendOptions,
) -> Result<SealedSwarmDataset, RemoteTransferError> {
    check_secret(e2e_shared_secret)?;
    let ttl_ms = options.ttl_ms.unwrap_or(DEFAULT_LIFETIME_MS);
    check_ttl(ttl_ms, u64::MAX)?;
    let name = name_to_send(source, options.name.as_deref())?;
    let mut content = File::open(source).map_err(|err| RemoteTransferError::Io {
        detail: format!("read source '{}': {err}", source.display()),
    })?;
    let suite = TransportCipherSuite::ChaCha20Poly1305;
    let file = OutgoingFile::new(
        e2e_shared_secret,
        suite,
        [sender_peer, recipient_peer],
        name,
        &mut content,
        options.chunk_size,
    )?;
    let header = SwarmDatasetHeader {
        schema_version: DATASET_SCHEMA_VERSION.to_owned(),
        transfer_id: file.manifest.transfer_id.clone(),
        sender_peer: sender_peer.to_owned(),
        recipient_peer: recipient_peer.to_owned(),
        negotiated_cipher_suite: cipher_suite_label(suite).to_owned(),
        expires_at_unix_ms: now_unix_ms().saturating_add(ttl_ms),
        total_chunks: file.manifest.total_chunks(),
        sealed_manifest_hex: hex::encode(file.seal_manifest()?),
    };
    // A donor sends the manifest and the numbers of its chunks in one frame.
    let numbers = header.total_chunks as usize * "4294967295,".len();
    if header.sealed_manifest_hex.len() + numbers + 4096 > MAX_FRAME_BYTES {
        return Err(RemoteTransferError::BudgetExhausted {
            detail: format!(
                "{} chunks are too many for one transfer; choose a larger chunk size",
                header.total_chunks
            ),
        });
    }
    let dataset = absolute(dataset)?;
    let unwritten = |err: io::Error| RemoteTransferError::Io {
        detail: format!("write '{}': {err}", dataset.display()),
    };
    let created = private_file().create_new(true).open(&dataset);
    let created = created.map_err(|err| match err.kind() {
        io::ErrorKind::AlreadyExists => RemoteTransferError::DestinationExists {
            path: dataset.display().to_string(),
        },
        _ => unwritten(err),
    })?;
    let out = BufWriter::new(created);
    let written = write_dataset(out, &header, &file, &mut content, &unwritten).and_then(|out| {
        out.into_inner()
            .map_err(io::IntoInnerError::into_error)
            .and_then(|created| created.sync_all())
            .map_err(unwritten)
    });
    if let Err(err) = written {
        let _ = fs::remove_file(&dataset);
        return Err(err);
    }
    Ok(SealedSwarmDataset {
        transfer_id: header.transfer_id,
        dataset,
        recipient_peer: header.recipient_peer,
        total_chunks: header.total_chunks,
        plaintext_bytes: file.manifest.plaintext_len,
        expires_at: rfc3339(header.expires_at_unix_ms),
        expires_at_unix_ms: header.expires_at_unix_ms,
    })
}

/// Write the data set to `out` and return it. `content` has been read once, for the digests in
/// the manifest of `file`.
fn write_dataset<W: Write>(
    mut out: W,
    header: &SwarmDatasetHeader,
    file: &OutgoingFile<'_>,
    content: &mut (impl Read + Seek),
    unwritten: &dyn Fn(io::Error) -> RemoteTransferError,
) -> Result<W, RemoteTransferError> {
    content.rewind().map_err(|err| RemoteTransferError::Io {
        detail: format!("read the source a second time: {err}"),
    })?;
    serde_json::to_writer(&mut out, header)
        .map_err(io::Error::from)
        .and_then(|()| out.write_all(b"\n"))
        .map_err(unwritten)?;
    let mut chunks = 0;
    for_each_chunk(content, file.manifest.chunk_size, |chunk_index, chunk| {
        let sealed = file.seal_chunk(chunk_index, chunk)?;
        let len = u32::try_from(sealed.len()).unwrap_or(u32::MAX);
        chunks += 1;
        out.write_all(&len.to_be_bytes())
            .and_then(|()| out.write_all(&sealed))
            .map_err(unwritten)
    })?;
    if chunks != header.total_chunks {
        return Err(RemoteTransferError::IntegrityVerificationFailed {
            detail: "the source became shorter while it was sealed".to_owned(),
        });
    }
    Ok(out)
}

/// A data set from [`seal_swarm_dataset`], for [`LiveSwarmDonorService::start`]. The chunks stay
/// in the file until somebody asks for them.
#[derive(Debug)]
pub struct SwarmDataset {
    header: SwarmDatasetHeader,
    /// Position and length of each sealed chunk.
    chunks: Vec<(u64, u32)>,
    file: Mutex<File>,
}

impl SwarmDataset {
    /// Open the file of a data set. One that is not complete is refused.
    pub fn open(path: &Path) -> Result<Self, RemoteTransferError> {
        Self::read_index(path).map_err(|err| {
            let detail = match err.kind() {
                io::ErrorKind::UnexpectedEof => "it is not complete; copy it again".to_owned(),
                _ => err.to_string(),
            };
            RemoteTransferError::InvalidArgument {
                detail: format!("swarm data set '{}': {detail}", path.display()),
            }
        })
    }

    fn read_index(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        let mut reader = BufReader::new(&file);
        let mut first_line = Vec::new();
        let limit = u64::try_from(MAX_FRAME_BYTES).unwrap_or(u64::MAX);
        reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut first_line)?;
        let header: SwarmDatasetHeader = serde_json::from_slice(&first_line)?;
        if header.schema_version != DATASET_SCHEMA_VERSION {
            let unknown = format!("its format is '{}'", header.schema_version);
            return Err(io::Error::other(unknown));
        }
        let mut position = u64::try_from(first_line.len()).unwrap_or(u64::MAX);
        let mut chunks = Vec::new();
        for _ in 0..header.total_chunks {
            let mut len = [0_u8; 4];
            reader.read_exact(&mut len)?;
            let len = u32::from_be_bytes(len);
            reader.seek_relative(i64::from(len))?;
            chunks.push((position + 4, len));
            position += 4 + u64::from(len);
        }
        drop(reader);
        match size {
            _ if size < position => Err(io::ErrorKind::UnexpectedEof.into()),
            _ if size > position => Err(io::Error::other("something follows its last chunk")),
            _ => Ok(Self {
                header,
                chunks,
                file: Mutex::new(file),
            }),
        }
    }

    /// The ID that the recipient asks for.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.header.transfer_id
    }

    /// The only peer that gets the chunks.
    #[must_use]
    pub fn recipient_peer(&self) -> &str {
        &self.header.recipient_peer
    }

    /// When it is not served any more (RFC 3339).
    #[must_use]
    pub fn expires_at(&self) -> String {
        rfc3339(self.header.expires_at_unix_ms)
    }

    fn read_chunk(&self, (position, len): (u64, u32)) -> io::Result<Vec<u8>> {
        let mut sealed = Vec::new();
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        file.seek(SeekFrom::Start(position))?;
        let read = (&mut *file).take(u64::from(len)).read_to_end(&mut sealed)?;
        if read == len as usize {
            Ok(sealed)
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
}

struct SwarmDonorState {
    datasets: BTreeMap<String, SwarmDataset>,
}

impl SwarmDonorState {
    /// The data set of a transfer, if the caller is its recipient and it has not expired.
    fn dataset_for(
        &self,
        caller_peer: &str,
        transfer_id: &str,
    ) -> Result<&SwarmDataset, RemoteTransferError> {
        let dataset =
            self.datasets
                .get(transfer_id)
                .ok_or_else(|| RemoteTransferError::NotFound {
                    transfer_id: transfer_id.to_owned(),
                })?;
        if dataset.recipient_peer() != caller_peer {
            return Err(RemoteTransferError::Unauthorized {
                detail: format!(
                    "peer '{caller_peer}' is not authorized recipient for swarm transfer '{transfer_id}'"
                ),
            });
        }
        let expires_at_unix_ms = dataset.header.expires_at_unix_ms;
        let now_unix_ms = now_unix_ms();
        if now_unix_ms >= expires_at_unix_ms {
            return Err(RemoteTransferError::TransferExpired {
                transfer_id: transfer_id.to_owned(),
                expires_at_unix_ms,
                now_unix_ms,
            });
        }
        Ok(dataset)
    }

    fn handle_request(
        &self,
        caller_peer: &str,
        req: RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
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
                        max_ttl_ms: None,
                        durable_acceptance_distinct_from_commit: true,
                        remote_pid: std::process::id(),
                    },
                })
            }
            RemoteRpcRequest::SwarmDescribe { transfer_id } => {
                let header = &self.dataset_for(caller_peer, &transfer_id)?.header;
                Ok(RemoteRpcResponse::SwarmDescribed {
                    transfer_id,
                    sender_peer: header.sender_peer.clone(),
                    recipient_peer: header.recipient_peer.clone(),
                    negotiated_cipher_suite: header.negotiated_cipher_suite.clone(),
                    total_chunks: header.total_chunks,
                    expires_at_unix_ms: header.expires_at_unix_ms,
                    donor_pid: std::process::id(),
                    sealed_manifest_hex: header.sealed_manifest_hex.clone(),
                    available_chunks: (0..header.total_chunks).collect(),
                })
            }
            RemoteRpcRequest::SwarmFetchChunk {
                transfer_id,
                chunk_index,
            } => {
                let dataset = self.dataset_for(caller_peer, &transfer_id)?;
                let chunk = usize::try_from(chunk_index)
                    .ok()
                    .and_then(|index| dataset.chunks.get(index))
                    .ok_or_else(|| RemoteTransferError::NotFound {
                        transfer_id: format!("{transfer_id}#chunk:{chunk_index}"),
                    })?;
                let sealed = dataset.read_chunk(*chunk).map_err(|err| {
                    crate::tracing_compat::warn!("ATP swarm donor: chunk {chunk_index}: {err}");
                    RemoteTransferError::Io {
                        detail: format!("the donor cannot read chunk {chunk_index}: {err}"),
                    }
                })?;
                Ok(RemoteRpcResponse::SwarmChunk {
                    transfer_id,
                    requested_chunk_index: chunk_index,
                    returned_chunk_index: chunk_index,
                    sealed_chunk_hex: hex::encode(sealed),
                    donor_pid: std::process::id(),
                })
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
///
/// It runs on a runtime of its own until it is stopped or dropped.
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
        datasets: Vec<SwarmDataset>,
        accounts: Vec<RemotePeerAccount>,
    ) -> Result<Self, RemoteTransferError> {
        Self::start_with_carrier(listen_addr, datasets, accounts, ServiceCarrier::loopback())
    }

    /// Like [`Self::start`], for callers that come through `carrier`. With TLS, `listen_addr` may
    /// be any address of this machine.
    pub fn start_with_carrier(
        listen_addr: SocketAddr,
        datasets: Vec<SwarmDataset>,
        accounts: Vec<RemotePeerAccount>,
        carrier: ServiceCarrier,
    ) -> Result<Self, RemoteTransferError> {
        let accounts = accounts_by_peer(accounts)?;
        let state = SwarmDonorState {
            datasets: datasets
                .into_iter()
                .map(|dataset| (dataset.transfer_id().to_owned(), dataset))
                .collect(),
        };
        let answer = move |caller: &str, request| state.handle_request(caller, request);
        let service = RpcService {
            name: DONOR_SERVICE,
            max_request_bytes: MAX_DONOR_REQUEST_BYTES,
            accounts,
            answer: Box::new(answer),
        };
        let server = RpcServer::start(listen_addr, carrier, |_| Ok(service))?;
        Ok(Self { server })
    }

    /// Bound donor listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.server.listen_addr
    }

    /// Stop the donor and wait for the end of its connections.
    pub fn stop(self) {
        drop(self);
    }

    /// Block until `stop` is ready, and then [`stop`](Self::stop).
    ///
    /// # Errors
    ///
    /// Fails when the donor ends by itself, which it does only when it loses its listener.
    pub fn run_until(mut self, stop: impl Future<Output = ()>) -> Result<(), RemoteTransferError> {
        self.server.wait_until(stop)
    }
}

// ---------------------------------------------------------------------------
// Authenticated Remote Transfer Client + Crash-Resumable Receiver
// ---------------------------------------------------------------------------

/// What a sender may choose.
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    /// File name for the recipient. `None`: the name of the source file.
    pub name: Option<String>,
    /// Time for the recipient, in milliseconds from the acceptance. `None`: as long as the
    /// intermediary allows.
    pub ttl_ms: Option<u64>,
    /// Chunk size in bytes. An upload that is continued keeps the size it began with.
    pub chunk_size: Option<usize>,
}

/// What a recipient may choose.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiveOptions {
    /// Replace another file of the same name.
    pub overwrite: bool,
    /// Accept a file name that begins with a dot.
    pub allow_hidden: bool,
}

/// An unfinished transfer of the same file that a send found and did not continue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierTransfer {
    /// Its transfer ID.
    pub transfer_id: String,
    /// What has become of it. `None`: the intermediary does not know it (any more).
    pub stage: Option<RemoteTransferStage>,
    /// It was complete and is unknown now, so that the recipient may have it.
    pub possibly_delivered: bool,
}

impl fmt::Display for EarlierTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = &self.transfer_id;
        write!(f, "the earlier transfer '{id}' of this file is ")?;
        match self.stage {
            Some(stage) => f.write_str(stage.description()),
            None if self.possibly_delivered => {
                f.write_str("unknown to the relay now and may have been delivered")
            }
            None => f.write_str("unknown to the relay"),
        }
    }
}

/// Result of a send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediarySendReport {
    /// Receipt of the intermediary.
    #[serde(flatten)]
    pub receipt: IntermediaryAcceptanceReceipt,
    /// Chunks that this run uploaded.
    pub chunks_sent: u32,
    /// Chunks that the intermediary had from an interrupted run.
    pub chunks_already_stored: u32,
    /// An unfinished transfer of the same file that this run found and did not continue.
    pub earlier_transfer: Option<EarlierTransfer>,
}

/// A failed send, and which transfers it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntermediarySendError {
    /// The transfer that was being sent. `None`: the send failed before it had one.
    pub transfer_id: Option<String>,
    /// An unfinished transfer of the same file that this run found and did not continue.
    pub earlier_transfer: Option<EarlierTransfer>,
    /// What went wrong.
    pub error: RemoteTransferError,
}

impl fmt::Display for IntermediarySendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for IntermediarySendError {}

/// A transfer that the intermediary has accepted.
///
/// Until [`Self::finish`], another send of the same file to the same recipient does not start a
/// second transfer but gets the receipt of this one. So call it once the receipt is in safe hands.
#[must_use = "without `finish` the next send of this file only repeats the receipt"]
pub struct AcceptedSend {
    /// Receipt and counts.
    pub report: IntermediarySendReport,
    state: SenderState,
}

impl AcceptedSend {
    /// Forget the transfer on the sender's side: the same file sent again is a new one.
    pub fn finish(self) -> Result<(), RemoteTransferError> {
        fs::remove_file(&self.state.path).map_err(|err| RemoteTransferError::Io {
            detail: format!("remove '{}': {err}", self.state.path.display()),
        })
    }
}

/// Create the state directory of a sender or receiver, or open it.
fn open_state_dir(dir: &Path) -> Result<PathBuf, RemoteTransferError> {
    let dir = absolute(dir)?;
    create_dir_durably(&dir, create_private_dir).map_err(|err| RemoteTransferError::Io {
        detail: format!("create state directory '{}': {err}", dir.display()),
    })?;
    Ok(dir)
}

/// What a sender needs to continue a transfer. The digests of the file and of its chunks and the
/// chunk size are in the sealed manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SenderCheckpoint {
    schema_version: String,
    transfer_id: String,
    negotiated_cipher_suite: String,
    sealed_manifest_hex: String,
    /// From here on the intermediary may have accepted the transfer, whatever answer came back.
    finalize_sent: bool,
}

/// The unfinished send of one file to one recipient, locked for the whole command.
struct SenderState {
    path: PathBuf,
    checkpoint: Option<SenderCheckpoint>,
    _lock: CommandLock,
}

impl SenderState {
    /// `key` names everything that makes two sends the same one.
    fn open(state_dir: &Path, key: &str) -> Result<Self, RemoteTransferError> {
        let dir = open_state_dir(state_dir)?;
        let key = sha256_hex(key.as_bytes());
        let lock = CommandLock::take(
            dir.join(format!("{key}.lock")),
            "it sends the same file to the same recipient",
        )?;
        let name = format!("{key}.json");
        let _ = remove_leftovers(&dir, &name);
        let path = dir.join(name);
        Ok(Self {
            checkpoint: read_state_json(&path)?,
            path,
            _lock: lock,
        })
    }

    fn save(&mut self, checkpoint: SenderCheckpoint) -> Result<(), RemoteTransferError> {
        write_state_json(&self.path, &checkpoint)?;
        self.checkpoint = Some(checkpoint);
        Ok(())
    }
}

/// What a receiver keeps about a transfer. The staged chunks speak for themselves: one that has
/// the digest from the manifest is good.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiverCheckpoint {
    schema_version: String,
    transfer_id: String,
    verified_donor_pids: BTreeSet<u32>,
    /// Written once the file is in its place and synced.
    receipt: Option<RemoteTransferReceipt>,
    /// Digest of the file that was in its place before it had to be fetched again.
    #[serde(default)]
    earlier_sha256: Option<String>,
    /// The intermediary knows about the delivery and has deleted its copy. Only then the staged
    /// chunks go, too.
    acknowledged: bool,
}

impl ReceiverCheckpoint {
    fn new(transfer_id: &str) -> Self {
        Self {
            schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
            transfer_id: transfer_id.to_owned(),
            verified_donor_pids: BTreeSet::new(),
            receipt: None,
            earlier_sha256: None,
            acknowledged: false,
        }
    }
}

/// The requests for chunks in one run.
#[derive(Debug, Clone, Copy, Default)]
struct ChunkRequests {
    sent: u64,
    /// Answered with another chunk.
    misdirected: u64,
    /// Answered with something that the sender has not sealed.
    corrupt: u64,
    /// Not answered, or not in time.
    unanswered: u64,
}

/// How the content of a transfer reached the receiver.
struct Retrieval {
    mode: RemoteTransferMode,
    intermediary_acceptance_id: Option<String>,
    cipher_suite: TransportCipherSuite,
    resumed_chunks: u32,
    requests: ChunkRequests,
    evidence_provenance: TransferEvidenceProvenance,
}

/// The state directory of one transfer to receive, locked for the whole command.
struct ReceiverState {
    dir: PathBuf,
    checkpoint: ReceiverCheckpoint,
    _lock: CommandLock,
}

impl ReceiverState {
    fn open(state_dir: &Path, transfer_id: &str) -> Result<Self, RemoteTransferError> {
        let dir = open_state_dir(&state_dir.join(transfer_id))?;
        let lock = CommandLock::take(dir.join(LOCK_FILE), "it receives the same transfer")?;
        let _ = remove_leftovers(&dir, CHECKPOINT_FILE);
        let stored = read_state_json(&dir.join(CHECKPOINT_FILE))?;
        Ok(Self {
            dir,
            checkpoint: stored.unwrap_or_else(|| ReceiverCheckpoint::new(transfer_id)),
            _lock: lock,
        })
    }

    /// The state of an earlier run, if there was one.
    fn find(state_dir: &Path, transfer_id: &str) -> Result<Option<Self>, RemoteTransferError> {
        if state_dir.join(transfer_id).is_dir() {
            Self::open(state_dir, transfer_id).map(Some)
        } else {
            Ok(None)
        }
    }

    fn save(&self) -> Result<(), RemoteTransferError> {
        write_state_json(&self.dir.join(CHECKPOINT_FILE), &self.checkpoint)
    }

    fn chunk_path(&self, chunk_index: u32) -> PathBuf {
        self.dir
            .join(CHUNKS_DIR)
            .join(format!("chunk_{chunk_index:08}.plain"))
    }

    /// Begin again, because the file of `receipt` is gone.
    fn fetch_again(&mut self, receipt: &RemoteTransferReceipt) {
        self.checkpoint = ReceiverCheckpoint {
            earlier_sha256: Some(receipt.plaintext_sha256.clone()),
            ..ReceiverCheckpoint::new(&receipt.transfer_id)
        };
    }

    /// One ID stands for one file. Whoever has the secret can seal another one under it.
    fn check_same_file(
        &self,
        manifest: &SealedEndToEndManifest,
    ) -> Result<(), RemoteTransferError> {
        let earlier = self.checkpoint.earlier_sha256.as_ref();
        if earlier.is_none_or(|earlier| *earlier == manifest.plaintext_sha256) {
            return Ok(());
        }
        Err(RemoteTransferError::IntegrityVerificationFailed {
            detail: format!(
                "transfer '{}' has been received before, with other content",
                manifest.transfer_id
            ),
        })
    }

    /// Whether the chunk is there, with the content that the manifest names.
    fn has_chunk(&self, chunk_index: u32, manifest: &SealedEndToEndManifest) -> bool {
        fs::read(self.chunk_path(chunk_index))
            .is_ok_and(|chunk| manifest.names_chunk(chunk_index, &chunk))
    }

    /// Not synced: a chunk that a power failure damaged is found by its digest and fetched again.
    fn stage_chunk(&self, chunk_index: u32, chunk: &[u8]) -> Result<(), RemoteTransferError> {
        let path = self.chunk_path(chunk_index);
        create_private_dir(&self.dir.join(CHUNKS_DIR))
            .and_then(|()| {
                let mut file = private_file().create(true).truncate(true).open(&path)?;
                file.write_all(chunk)
            })
            .map_err(|err| RemoteTransferError::Io {
                detail: format!("write '{}': {err}", path.display()),
            })
    }

    fn delete_staged_chunks(&self) {
        let _ = fs::remove_dir_all(self.dir.join(CHUNKS_DIR));
    }

    /// Put the staged chunks together and check the result.
    fn assemble(
        &self,
        total_chunks: u32,
        plaintext_len: u64,
        plaintext_sha256: &str,
    ) -> Result<Vec<u8>, RemoteTransferError> {
        let mut content = Vec::with_capacity(usize::try_from(plaintext_len).unwrap_or(0));
        for chunk_index in 0..total_chunks {
            let chunk =
                fs::read(self.chunk_path(chunk_index)).map_err(|err| RemoteTransferError::Io {
                    detail: format!("read staged chunk {chunk_index}: {err}"),
                })?;
            content.extend_from_slice(&chunk);
        }
        if is_content(&content, plaintext_len, plaintext_sha256) {
            Ok(content)
        } else {
            Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: "the assembled file is not the one that the manifest names".to_owned(),
            })
        }
    }

    /// All chunks are staged: check the whole file, put it in its place and remember that.
    fn publish(
        &mut self,
        manifest: SealedEndToEndManifest,
        how: Retrieval,
        dest_dir: &Path,
        options: ReceiveOptions,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        let content = self.assemble(
            manifest.total_chunks(),
            manifest.plaintext_len,
            &manifest.plaintext_sha256,
        )?;
        let path = publish_file(
            dest_dir,
            &manifest.logical_filename,
            &content,
            &manifest.transfer_id,
            options,
        )?;
        let receipt = RemoteTransferReceipt {
            schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
            verified_chunks: manifest.total_chunks(),
            transfer_id: manifest.transfer_id,
            mode: how.mode,
            sender_peer: manifest.sender_peer,
            recipient_peer: manifest.recipient_peer,
            stage: RemoteTransferStage::RecipientVerifiedCommit,
            intermediary_acceptance_id: how.intermediary_acceptance_id,
            destination_path: path.display().to_string(),
            logical_filename: manifest.logical_filename,
            verified_bytes: manifest.plaintext_len,
            plaintext_sha256: manifest.plaintext_sha256,
            resumed_chunks: how.resumed_chunks,
            duplicate_chunks_ignored: how.requests.misdirected,
            corrupt_chunks_rejected: how.requests.corrupt,
            timeout_retries: how.requests.unanswered,
            total_chunk_attempts: how.requests.sent + u64::from(how.resumed_chunks),
            negotiated_cipher_suite: cipher_suite_label(how.cipher_suite).to_owned(),
            evidence_provenance: how.evidence_provenance,
            committed_at_unix_ms: now_unix_ms(),
        };
        self.checkpoint.receipt = Some(receipt.clone());
        self.save()?;
        Ok(receipt)
    }

    /// Nobody needs the staged chunks any more.
    fn close(&mut self) -> Result<(), RemoteTransferError> {
        self.checkpoint.acknowledged = true;
        self.save()?;
        self.delete_staged_chunks();
        Ok(())
    }
}

fn is_content(content: &[u8], len: u64, sha256: &str) -> bool {
    u64::try_from(content.len()).is_ok_and(|found| found == len) && sha256_hex(content) == sha256
}

/// The received file, if it is still at `path` as it was received.
fn read_received(path: &Path, receipt: &RemoteTransferReceipt) -> Option<Vec<u8>> {
    let is_file = fs::symlink_metadata(path).is_ok_and(|found| found.is_file());
    let content = is_file.then(|| fs::read(path).ok()).flatten()?;
    is_content(&content, receipt.verified_bytes, &receipt.plaintext_sha256).then_some(content)
}

fn open_chunk(
    secret: &[u8],
    suite: TransportCipherSuite,
    manifest: &SealedEndToEndManifest,
    chunk_index: u32,
    sealed_chunk_hex: &str,
) -> Result<Vec<u8>, RemoteTransferError> {
    let sealed = hex::decode(sealed_chunk_hex).map_err(|err| {
        RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("invalid chunk hex: {err}"),
        }
    })?;
    let chunk = open_part(
        secret,
        &manifest.transfer_id,
        suite,
        &format!("chunk:{chunk_index}"),
        &sealed,
    )?;
    if manifest.names_chunk(chunk_index, &chunk) {
        Ok(chunk)
    } else {
        Err(RemoteTransferError::IntegrityVerificationFailed {
            detail: format!("chunk {chunk_index} is not the one that the manifest names"),
        })
    }
}

fn require_intermediary_mode(mode: RemoteTransferMode) -> Result<(), RemoteTransferError> {
    if matches!(
        mode,
        RemoteTransferMode::Relay | RemoteTransferMode::DeferredMailbox
    ) {
        return Ok(());
    }
    Err(RemoteTransferError::InvalidArgument {
        detail: format!(
            "an intermediary serves the modes relay and deferred_mailbox, not '{}'",
            mode.as_str()
        ),
    })
}

fn unexpected_answer(to: &str) -> RemoteTransferError {
    RemoteTransferError::Io {
        detail: format!("the answer to {to} does not fit the request"),
    }
}

/// The way to one service for as long as a call needs it. It connects for the first request, and
/// the next ones take the same connection.
struct Line<'a> {
    client: &'a RemoteTransferClient,
    service: ServiceName,
    addr: &'a str,
    /// The connection, and when its last answer came.
    open: Option<(BlockingSession, Instant)>,
}

impl Line<'_> {
    /// Ask for something and wait for the answer. The client's budget has the time for both and
    /// for the connection, whatever the service says in the meantime.
    ///
    /// Every request goes out once. If the connection breaks, nobody knows whether the service has
    /// acted on it.
    fn call(
        &mut self,
        request: &RemoteRpcRequest,
    ) -> Result<RemoteRpcResponse, RemoteTransferError> {
        let one_day_ms = 24 * 60 * 60 * 1000;
        let limit = self.client.budget.request_timeout_ms;
        let limit = Duration::from_millis(limit.clamp(50, one_day_ms));
        let request = service_session::encode(request)?;
        if request.len() > MAX_FRAME_BYTES {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "a request of {} bytes, where {MAX_FRAME_BYTES} are allowed; larger chunks \
                     make a shorter manifest",
                    request.len()
                ),
            });
        }
        let began = Instant::now();
        // The service hangs up after some time without a request.
        let open = self.open.take();
        let open = open.filter(|(_, used)| used.elapsed() < IDLE_TIME / 2);
        let mut session = match open {
            Some((session, _)) => session,
            None => self.connect(limit).map_err(|error| self.failed(error))?,
        };
        let left = limit.saturating_sub(began.elapsed());
        let answer = session.run(async |cx, session| {
            let exchange = async {
                session.send_encoded(cx, &request).await?;
                session.receive_message(cx, left, MAX_FRAME_BYTES).await
            };
            service_session::within(cx, left, "the answer", exchange).await
        });
        let answer: RemoteRpcResponse = answer.map_err(|error| self.failed(error))?;
        self.open = Some((session, Instant::now()));
        match answer {
            RemoteRpcResponse::Error { error } => Err(error),
            answer => Ok(answer),
        }
    }

    fn connect(&self, limit: Duration) -> Result<BlockingSession, SessionError> {
        let target = ServiceTarget {
            service: self.service,
            endpoint: self.addr.to_owned(),
            caller: self.client.caller_peer.clone(),
            token: self.client.auth_token.clone(),
            carrier: self.client.carrier.clone(),
        };
        BlockingSession::open(&target, limit)
    }

    /// What a broken connection means to the caller.
    fn failed(&self, error: SessionError) -> RemoteTransferError {
        match error {
            SessionError::Refused => RemoteTransferError::Unauthorized {
                detail: format!(
                    "authentication failed for caller '{}'",
                    self.client.caller_peer
                ),
            },
            SessionError::Connect(err) => RemoteTransferError::Io {
                detail: format!("connect '{}': {err}", self.addr),
            },
            error => error.into(),
        }
    }

    fn negotiate(
        &mut self,
        offer: ModeNegotiationOffer,
    ) -> Result<ModeNegotiationDecision, RemoteTransferError> {
        match self.call(&RemoteRpcRequest::Negotiate { offer })? {
            RemoteRpcResponse::Negotiated { decision } => Ok(decision),
            _ => Err(unexpected_answer("the offer")),
        }
    }

    fn is_stored(
        &mut self,
        transfer_id: &str,
        chunk_index: u32,
    ) -> Result<bool, RemoteTransferError> {
        let request = RemoteRpcRequest::TransferProgress {
            transfer_id: transfer_id.to_owned(),
        };
        match self.call(&request)? {
            RemoteRpcResponse::TransferProgress {
                stored_chunk_indexes,
                ..
            } => Ok(stored_chunk_indexes.contains(&chunk_index)),
            _ => Err(unexpected_answer("the question for the progress")),
        }
    }

    fn finalize(
        &mut self,
        transfer_id: &str,
        ttl_ms: Option<u64>,
    ) -> Result<IntermediaryAcceptanceReceipt, RemoteTransferError> {
        let request = RemoteRpcRequest::FinalizeIntermediaryAcceptance {
            transfer_id: transfer_id.to_owned(),
            ttl_ms,
        };
        match self.call(&request)? {
            RemoteRpcResponse::Accepted { receipt } => Ok(receipt),
            _ => Err(unexpected_answer("the end of the upload")),
        }
    }

    fn list(
        &mut self,
        mode: Option<RemoteTransferMode>,
        sent: bool,
    ) -> Result<Vec<IntermediaryTransferSummary>, RemoteTransferError> {
        let request = RemoteRpcRequest::ListRecipientTransfers { mode, sent };
        match self.call(&request)? {
            RemoteRpcResponse::TransferList { transfers } => Ok(transfers),
            _ => Err(unexpected_answer("the question for the transfers")),
        }
    }

    fn cancel(
        &mut self,
        transfer_id: &str,
        only_while_uploading: bool,
    ) -> Result<u64, RemoteTransferError> {
        let request = RemoteRpcRequest::CancelTransfer {
            transfer_id: transfer_id.to_owned(),
            only_while_uploading,
        };
        match self.call(&request)? {
            RemoteRpcResponse::Cancelled {
                reclaimed_bytes, ..
            } => Ok(reclaimed_bytes),
            _ => Err(unexpected_answer("the cancellation")),
        }
    }

    /// Upload these chunks of the transfer in `state` and have it accepted.
    fn upload(
        &mut self,
        state: &mut SenderState,
        chunks: Vec<(u32, Vec<u8>)>,
        ttl_ms: Option<u64>,
    ) -> Result<IntermediaryAcceptanceReceipt, RemoteTransferError> {
        let Some(mut checkpoint) = state.checkpoint.clone() else {
            return Err(unexpected_answer("an upload that was never begun"));
        };
        for (chunk_index, sealed) in chunks {
            let put = RemoteRpcRequest::PutOpaqueChunk {
                transfer_id: checkpoint.transfer_id.clone(),
                chunk_index,
                proof_tag_hex: hex::encode(sha256_bytes(&sealed)),
                sealed_chunk_hex: hex::encode(sealed),
            };
            match self.call(&put) {
                // A late request of an earlier run that was killed has brought the same chunk,
                // sealed with other random bytes. One is as good as the other.
                Err(RemoteTransferError::InvalidArgument { .. })
                    if self.is_stored(&checkpoint.transfer_id, chunk_index)? => {}
                answer => {
                    answer?;
                }
            }
        }
        let transfer_id = checkpoint.transfer_id.clone();
        checkpoint.finalize_sent = true;
        state.save(checkpoint)?;
        self.finalize(&transfer_id, ttl_ms)
    }

    /// Tell the intermediary that the file is in its place. A transfer that has ended there in
    /// the meantime, for whatever reason, has arrived all the same.
    fn acknowledge(
        &mut self,
        state: &mut ReceiverState,
        receipt: &RemoteTransferReceipt,
    ) -> Result<(), RemoteTransferError> {
        let request = RemoteRpcRequest::AckVerifiedCommit {
            transfer_id: receipt.transfer_id.clone(),
            receiver_pid: std::process::id(),
            committed_at_unix_ms: receipt.committed_at_unix_ms,
        };
        match self.call(&request) {
            Ok(RemoteRpcResponse::CommitAcknowledged { .. })
            | Err(
                RemoteTransferError::TransferExpired { .. }
                | RemoteTransferError::TransferCancelled { .. }
                | RemoteTransferError::NotFound { .. },
            ) => state.close(),
            Ok(_) => Err(unexpected_answer("the acknowledgement")),
            Err(err) => Err(err),
        }
    }
}

/// Continue the transfer that an interrupted run began. The inner error says what became of
/// it if it cannot be continued, so that a new one is needed.
fn resume_send(
    relay: &mut Line<'_>,
    state: &mut SenderState,
    old: SenderCheckpoint,
    secret: &[u8],
    plaintext: &[u8],
    ttl_ms: Option<u64>,
) -> Result<Result<IntermediarySendReport, EarlierTransfer>, RemoteTransferError> {
    let transfer_id = old.transfer_id;
    let suite = parse_cipher_suite(&old.negotiated_cipher_suite)?;
    // Another file or another secret must never be sealed under an ID that is in use.
    let unchanged = open_manifest(secret, &transfer_id, suite, &old.sealed_manifest_hex)
        .ok()
        .filter(|manifest| manifest.plaintext_sha256 == sha256_hex(plaintext));
    let request = RemoteRpcRequest::TransferProgress {
        transfer_id: transfer_id.clone(),
    };
    let (mut stage, stored) = match relay.call(&request) {
        Ok(RemoteRpcResponse::TransferProgress {
            summary,
            stored_chunk_indexes,
        }) => {
            let stage = if summary.recipient_commit_acknowledged {
                RemoteTransferStage::RecipientVerifiedCommit
            } else {
                summary.stage
            };
            (Some(stage), BTreeSet::from_iter(stored_chunk_indexes))
        }
        Ok(_) => return Err(unexpected_answer("the question for the progress")),
        Err(RemoteTransferError::NotFound { .. }) => (None, BTreeSet::new()),
        Err(err) => return Err(err),
    };
    match (stage, unchanged) {
        (Some(RemoteTransferStage::UploadingToIntermediary), Some(manifest)) => {
            let total_chunks = manifest.total_chunks();
            let file = OutgoingFile {
                secret,
                suite,
                manifest,
            };
            let missing = file.seal_chunks(plaintext, |index| !stored.contains(&index))?;
            let chunks_sent = u32::try_from(missing.len()).unwrap_or(u32::MAX);
            return Ok(Ok(IntermediarySendReport {
                receipt: relay.upload(state, missing, ttl_ms)?,
                chunks_sent,
                chunks_already_stored: total_chunks.saturating_sub(chunks_sent),
                earlier_transfer: None,
            }));
        }
        (
            Some(
                RemoteTransferStage::IntermediaryAccepted
                | RemoteTransferStage::RecipientVerifiedCommit,
            ),
            Some(manifest),
        ) => {
            return Ok(Ok(IntermediarySendReport {
                receipt: relay.finalize(&transfer_id, ttl_ms)?,
                chunks_sent: 0,
                chunks_already_stored: manifest.total_chunks(),
                earlier_transfer: None,
            }));
        }
        (Some(RemoteTransferStage::UploadingToIntermediary), None) => {
            // The killed run's request to accept the transfer may still be on its way. Then
            // the recipient has mail, and it stays.
            stage = match relay.cancel(&transfer_id, true) {
                Ok(_) | Err(RemoteTransferError::TransferCancelled { .. }) => {
                    Some(RemoteTransferStage::Cancelled)
                }
                Err(RemoteTransferError::WrongStage { stage, .. }) => Some(stage),
                Err(RemoteTransferError::TransferExpired { .. }) => {
                    Some(RemoteTransferStage::Expired)
                }
                Err(RemoteTransferError::NotFound { .. }) => None,
                Err(err) => return Err(err),
            };
        }
        _ => {}
    }
    Ok(Err(EarlierTransfer {
        transfer_id,
        stage,
        possibly_delivered: stage.is_none() && old.finalize_sent,
    }))
}

/// Authenticated client for live ATP relay, deferred mailbox, and swarm modes.
#[derive(Clone)]
pub struct RemoteTransferClient {
    caller_peer: String,
    auth_token: Zeroizing<String>,
    budget: RemoteTransferBudget,
    carrier: ServiceClientCarrier,
}

impl fmt::Debug for RemoteTransferClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteTransferClient")
            .field("caller_peer", &self.caller_peer)
            .field("auth_token", &"<redacted>")
            .field("budget", &self.budget)
            .field("carrier", &self.carrier)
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
            auth_token: Zeroizing::new(auth_token.into()),
            budget,
            carrier: ServiceClientCarrier::loopback(),
        }
    }

    /// Reach the services in another way than by plain connections to this machine.
    #[must_use]
    pub fn with_carrier(mut self, carrier: ServiceClientCarrier) -> Self {
        self.carrier = carrier;
        self
    }

    fn line<'a>(&'a self, service: ServiceName, addr: &'a str) -> Line<'a> {
        Line {
            client: self,
            service,
            addr,
            open: None,
        }
    }

    /// Explicitly negotiate a transfer mode and AEAD suite against a remote endpoint: a swarm
    /// donor for the swarm mode, a relay for the others.
    pub fn negotiate(
        &self,
        endpoint_addr: &str,
        offer: ModeNegotiationOffer,
    ) -> Result<ModeNegotiationDecision, RemoteTransferError> {
        let service = match offer.requested_mode {
            RemoteTransferMode::Swarm => DONOR_SERVICE,
            _ => RELAY_SERVICE,
        };
        self.line(service, endpoint_addr).negotiate(offer)
    }

    /// Query live intermediary quota/cleanup/recovery status.
    pub fn intermediary_status(
        &self,
        intermediary_addr: &str,
    ) -> Result<IntermediaryStatusSnapshot, RemoteTransferError> {
        let mut relay = self.line(RELAY_SERVICE, intermediary_addr);
        match relay.call(&RemoteRpcRequest::Status)? {
            RemoteRpcResponse::Status { snapshot } => Ok(snapshot),
            _ => Err(unexpected_answer("the question for the status")),
        }
    }

    /// Send a file via a live `Relay` or `DeferredMailbox` intermediary using
    /// end-to-end AEAD encryption.
    ///
    /// The result proves durable acceptance by the intermediary, not delivery. `state_dir` keeps
    /// what is needed to continue: after an interruption the same call uploads only the missing
    /// chunks, or repeats the receipt if the intermediary had already accepted the transfer. The
    /// caller ends that with [`AcceptedSend::finish`]. If the file or the secret has changed in
    /// between, a new transfer begins; [`IntermediarySendReport::earlier_transfer`] says what
    /// became of the old one.
    ///
    /// `e2e_shared_secret` needs at least 32 bytes that nobody can guess.
    #[allow(clippy::too_many_arguments)]
    pub fn send_via_intermediary(
        &self,
        intermediary_addr: &str,
        mode: RemoteTransferMode,
        recipient_peer: &str,
        source_path: &Path,
        e2e_shared_secret: &[u8],
        state_dir: &Path,
        options: &SendOptions,
    ) -> Result<AcceptedSend, IntermediarySendError> {
        let mut transfer_id = None;
        let mut earlier_transfer = None;
        let mut send = || -> Result<AcceptedSend, RemoteTransferError> {
            require_intermediary_mode(mode)?;
            check_secret(e2e_shared_secret)?;
            let name = name_to_send(source_path, options.name.as_deref())?;
            let source = absolute(source_path)?;
            let key = serde_json::json!([
                intermediary_addr,
                mode.as_str(),
                self.caller_peer,
                recipient_peer,
                hex::encode(source.as_os_str().as_encoded_bytes()),
                name,
            ]);
            let mut state = SenderState::open(state_dir, &key.to_string())?;
            let mut relay = self.line(RELAY_SERVICE, intermediary_addr);
            let decision = relay.negotiate(ModeNegotiationOffer::protected(mode))?;
            if let (Some(ttl_ms), Some(max_ttl_ms)) = (options.ttl_ms, decision.max_ttl_ms) {
                check_ttl(ttl_ms, max_ttl_ms)?;
            }
            let plaintext = read_source(source_path)?;
            let len = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
            if len > self.budget.max_payload_bytes {
                return Err(RemoteTransferError::BudgetExhausted {
                    detail: format!(
                        "payload {len} bytes exceeds budget {} bytes",
                        self.budget.max_payload_bytes
                    ),
                });
            }

            if let Some(old) = state.checkpoint.clone() {
                transfer_id = Some(old.transfer_id.clone());
                let resumed = resume_send(
                    &mut relay,
                    &mut state,
                    old,
                    e2e_shared_secret,
                    &plaintext,
                    options.ttl_ms,
                )?;
                match resumed {
                    Ok(report) => return Ok(AcceptedSend { report, state }),
                    Err(earlier) => earlier_transfer = Some(earlier),
                }
            }

            let file = OutgoingFile::new(
                e2e_shared_secret,
                parse_cipher_suite(&decision.negotiated_cipher_suite)?,
                [&self.caller_peer, recipient_peer],
                name,
                &mut plaintext.as_slice(),
                options.chunk_size,
            )?;
            let new_id = file.manifest.transfer_id.clone();
            transfer_id = Some(new_id.clone());
            let chunks = file.seal_chunks(&plaintext, |_| true)?;
            let checkpoint = SenderCheckpoint {
                schema_version: REMOTE_TRANSFER_SCHEMA_VERSION.to_owned(),
                transfer_id: new_id.clone(),
                negotiated_cipher_suite: decision.negotiated_cipher_suite,
                sealed_manifest_hex: hex::encode(file.seal_manifest()?),
                finalize_sent: false,
            };
            let begin = RemoteRpcRequest::BeginIntermediaryTransfer {
                transfer_id: new_id,
                mode,
                recipient_peer: recipient_peer.to_owned(),
                negotiated_cipher_suite: checkpoint.negotiated_cipher_suite.clone(),
                metadata_visibility: decision.metadata_visibility,
                total_chunks: file.manifest.total_chunks(),
                declared_ciphertext_bytes: chunks
                    .iter()
                    .map(|(_, sealed)| u64::try_from(sealed.len()).unwrap_or(u64::MAX))
                    .fold(0, u64::saturating_add),
                sender_pid: std::process::id(),
                sealed_manifest_hex: checkpoint.sealed_manifest_hex.clone(),
            };
            state.save(checkpoint)?;
            relay.call(&begin)?;
            let report = IntermediarySendReport {
                chunks_sent: file.manifest.total_chunks(),
                chunks_already_stored: 0,
                receipt: relay.upload(&mut state, chunks, options.ttl_ms)?,
                earlier_transfer: earlier_transfer.clone(),
            };
            Ok(AcceptedSend { report, state })
        };
        let sent = send();
        sent.map_err(|error| IntermediarySendError {
            transfer_id,
            earlier_transfer,
            error,
        })
    }

    /// List the transfers to the authenticated caller on the intermediary.
    pub fn list_recipient_transfers(
        &self,
        intermediary_addr: &str,
        mode: Option<RemoteTransferMode>,
    ) -> Result<Vec<IntermediaryTransferSummary>, RemoteTransferError> {
        self.line(RELAY_SERVICE, intermediary_addr)
            .list(mode, false)
    }

    /// List the transfers from the authenticated caller, with what has become of them. The
    /// intermediary forgets a transfer some time after its end.
    pub fn list_sent_transfers(
        &self,
        intermediary_addr: &str,
        mode: Option<RemoteTransferMode>,
    ) -> Result<Vec<IntermediaryTransferSummary>, RemoteTransferError> {
        self.line(RELAY_SERVICE, intermediary_addr).list(mode, true)
    }

    /// Cancel an uncommitted transfer on the intermediary and reclaim its quota.
    pub fn cancel_transfer(
        &self,
        intermediary_addr: &str,
        transfer_id: &str,
    ) -> Result<u64, RemoteTransferError> {
        self.line(RELAY_SERVICE, intermediary_addr)
            .cancel(transfer_id, false)
    }

    /// Trigger expiry cleanup on the intermediary and return `(expired_count, reclaimed_bytes)`.
    pub fn cleanup_expired(
        &self,
        intermediary_addr: &str,
    ) -> Result<(u64, u64), RemoteTransferError> {
        let mut relay = self.line(RELAY_SERVICE, intermediary_addr);
        match relay.call(&RemoteRpcRequest::CleanupExpired)? {
            RemoteRpcResponse::CleanupDone {
                expired_cleaned,
                reclaimed_bytes,
            } => Ok((expired_cleaned, reclaimed_bytes)),
            _ => Err(unexpected_answer("the order to clean up")),
        }
    }

    /// Open the manifest, which proves that the holder of the secret made it. The labels (sender
    /// and recipient) and the number of chunks come from the service and have to agree with it.
    fn open_labelled_manifest(
        &self,
        secret: &[u8],
        transfer_id: &str,
        suite: TransportCipherSuite,
        sealed_manifest_hex: &str,
        labels: [&str; 2],
        total_chunks: u32,
    ) -> Result<SealedEndToEndManifest, RemoteTransferError> {
        let manifest = open_manifest(secret, transfer_id, suite, sealed_manifest_hex)?;
        let sealed_labels = [&*manifest.sender_peer, &*manifest.recipient_peer];
        if labels != sealed_labels || manifest.recipient_peer != self.caller_peer {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: format!(
                    "the sender sealed this transfer as {sealed_labels:?}, but it came to '{}' \
                     labelled as {labels:?}",
                    self.caller_peer
                ),
            });
        }
        if manifest.total_chunks() != total_chunks {
            return Err(RemoteTransferError::IntegrityVerificationFailed {
                detail: format!(
                    "the manifest names {} chunks, not {total_chunks}",
                    manifest.total_chunks()
                ),
            });
        }
        Ok(manifest)
    }

    /// Refuse a file that is too large or that has a name which must not be created.
    fn check_file(
        &self,
        manifest: &SealedEndToEndManifest,
        options: ReceiveOptions,
    ) -> Result<(), RemoteTransferError> {
        if manifest.plaintext_len > self.budget.max_payload_bytes {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "manifest plaintext {} bytes exceeds budget {} bytes",
                    manifest.plaintext_len, self.budget.max_payload_bytes
                ),
            });
        }
        check_filename(&manifest.logical_filename, options.allow_hidden)
    }

    /// Finish what an earlier run left after it had put the file in its place. `None`: the
    /// content has to be fetched (again). `relay` is `None` for a swarm transfer, where nobody
    /// waits for an acknowledgement and the donors still have the content.
    fn answer_from_state(
        &self,
        state: &mut ReceiverState,
        mode: RemoteTransferMode,
        relay: Option<&mut Line<'_>>,
        dest_dir: &Path,
        options: ReceiveOptions,
    ) -> Result<Option<RemoteTransferReceipt>, RemoteTransferError> {
        let Some(mut receipt) = state.checkpoint.receipt.clone() else {
            return Ok(None);
        };
        if receipt.mode != mode || receipt.recipient_peer != self.caller_peer {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "transfer '{}' was received by '{}' in mode {}",
                    receipt.transfer_id,
                    receipt.recipient_peer,
                    receipt.mode.as_str()
                ),
            });
        }
        let publish = |content: &[u8]| {
            let name = &receipt.logical_filename;
            publish_file(dest_dir, name, content, &receipt.transfer_id, options)
        };
        let mut content = read_received(Path::new(&receipt.destination_path), &receipt);
        let from_swarm = relay.is_none();
        if let Some(relay) = relay
            && !state.checkpoint.acknowledged
        {
            if content.is_none() {
                // The file is gone, but the staged chunks and the intermediary's copy are not.
                let staged = state.assemble(
                    receipt.verified_chunks,
                    receipt.verified_bytes,
                    &receipt.plaintext_sha256,
                );
                let Ok(staged) = staged else {
                    state.fetch_again(&receipt);
                    return Ok(None);
                };
                receipt.destination_path = publish(&staged)?.display().to_string();
                state.checkpoint.receipt = Some(receipt.clone());
                state.save()?;
                content = Some(staged);
            }
            relay.acknowledge(state, &receipt)?;
        }
        let wanted = absolute(dest_dir)?.join(&receipt.logical_filename);
        if read_received(&wanted, &receipt).is_some() {
            receipt.destination_path = wanted.display().to_string();
        } else if let Some(content) = content {
            receipt.destination_path = publish(&content)?.display().to_string();
        } else if from_swarm {
            state.fetch_again(&receipt);
            return Ok(None);
        } else {
            return Err(RemoteTransferError::DeliveredFileMissing {
                transfer_id: receipt.transfer_id,
                path: receipt.destination_path,
                committed_at_unix_ms: receipt.committed_at_unix_ms,
            });
        }
        Ok(Some(receipt))
    }

    /// Receive a transfer from a `Relay` or `DeferredMailbox` intermediary: decrypt and verify
    /// it, put it into `dest_dir` in one step, and acknowledge it, on which the intermediary
    /// deletes its copy.
    ///
    /// `state_dir` keeps the verified chunks and the receipt, so that an interrupted call can be
    /// repeated. A call after the delivery checks that the file is still there. With another
    /// `dest_dir` it puts a copy there; if the file is gone, it fails with
    /// [`RemoteTransferError::DeliveredFileMissing`].
    ///
    /// `e2e_shared_secret` needs at least 32 bytes that nobody can guess.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_from_intermediary(
        &self,
        intermediary_addr: &str,
        mode: RemoteTransferMode,
        transfer_id: &str,
        dest_dir: &Path,
        state_dir: &Path,
        e2e_shared_secret: &[u8],
        options: ReceiveOptions,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        require_intermediary_mode(mode)?;
        validate_transfer_id(transfer_id)?;
        check_secret(e2e_shared_secret)?;
        let mut relay = self.line(RELAY_SERVICE, intermediary_addr);
        let mut state = ReceiverState::find(state_dir, transfer_id)?;
        if let Some(state) = &mut state {
            let relay = Some(&mut relay);
            if let Some(receipt) = self.answer_from_state(state, mode, relay, dest_dir, options)? {
                return Ok(receipt);
            }
        }
        let received = self.fetch_from_intermediary(
            &mut relay,
            mode,
            transfer_id,
            dest_dir,
            state_dir,
            e2e_shared_secret,
            options,
            &mut state,
        );
        discard_if_ended(&received, state.as_ref());
        received
    }

    /// `state` stays `None` until the intermediary has shown that the transfer exists.
    #[allow(clippy::too_many_arguments)]
    fn fetch_from_intermediary(
        &self,
        relay: &mut Line<'_>,
        mode: RemoteTransferMode,
        transfer_id: &str,
        dest_dir: &Path,
        state_dir: &Path,
        e2e_shared_secret: &[u8],
        options: ReceiveOptions,
        state: &mut Option<ReceiverState>,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        let decision = relay.negotiate(ModeNegotiationOffer::protected(mode))?;
        let request = RemoteRpcRequest::GetTransferMetadata {
            transfer_id: transfer_id.to_owned(),
        };
        let RemoteRpcResponse::TransferMetadata {
            summary,
            negotiated_cipher_suite,
            sender_pid,
            intermediary_accept_pid,
            intermediary_deliver_pid,
            sealed_manifest_hex,
        } = relay.call(&request)?
        else {
            return Err(unexpected_answer("the question for the metadata"));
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
        let suite = parse_cipher_suite(&negotiated_cipher_suite)?;
        let manifest = self.open_labelled_manifest(
            e2e_shared_secret,
            transfer_id,
            suite,
            &sealed_manifest_hex,
            [&summary.sender_peer, &summary.recipient_peer],
            summary.total_chunks,
        )?;
        self.check_file(&manifest, options)?;
        let state = match state {
            Some(state) => state,
            None => state.insert(ReceiverState::open(state_dir, transfer_id)?),
        };
        state.check_same_file(&manifest)?;

        let mut resumed_chunks = 0_u32;
        let mut requests = ChunkRequests::default();
        for chunk_index in 0..manifest.total_chunks() {
            if state.has_chunk(chunk_index, &manifest) {
                resumed_chunks += 1;
                continue;
            }
            let request = RemoteRpcRequest::FetchOpaqueChunk {
                transfer_id: transfer_id.to_owned(),
                chunk_index,
            };
            let RemoteRpcResponse::OpaqueChunk {
                sealed_chunk_hex, ..
            } = relay.call(&request)?
            else {
                return Err(unexpected_answer("the question for a chunk"));
            };
            requests.sent += 1;
            let chunk = open_chunk(
                e2e_shared_secret,
                suite,
                &manifest,
                chunk_index,
                &sealed_chunk_hex,
            )?;
            state.stage_chunk(chunk_index, &chunk)?;
        }

        let evidence_provenance = if mode == RemoteTransferMode::Relay {
            TransferEvidenceProvenance::LiveRelayIntermediary {
                relay_addr: relay.addr.to_owned(),
                intermediary_pid: intermediary_deliver_pid,
                sender_pid,
                receiver_pid: std::process::id(),
            }
        } else {
            TransferEvidenceProvenance::LiveDeferredMailbox {
                mailbox_addr: relay.addr.to_owned(),
                intermediary_accept_pid,
                intermediary_deliver_pid,
                sender_pid,
                receiver_pid: std::process::id(),
            }
        };
        let how = Retrieval {
            mode,
            intermediary_acceptance_id: summary.acceptance_id,
            cipher_suite: suite,
            resumed_chunks,
            requests,
            evidence_provenance,
        };
        let receipt = state.publish(manifest, how, dest_dir, options)?;
        relay.acknowledge(state, &receipt)?;
        Ok(receipt)
    }

    /// Receive a transfer from several swarm donors, of which one good one is enough: decrypt and
    /// verify every chunk and put the file into `dest_dir` in one step.
    ///
    /// The donor that has cost the least time so far is asked first, and one that failed to answer
    /// comes after all others. A donor that refuses, or that sends something else than what the
    /// sender sealed, is not asked again. Chunks of an interrupted call are not fetched again.
    ///
    /// `dest_dir`, `state_dir` and the secret work as in [`Self::receive_from_intermediary`],
    /// except that a file which is gone is fetched again.
    pub fn receive_from_swarm_donors(
        &self,
        donor_addrs: &[String],
        transfer_id: &str,
        dest_dir: &Path,
        state_dir: &Path,
        e2e_shared_secret: &[u8],
        options: ReceiveOptions,
    ) -> Result<RemoteTransferReceipt, SwarmReceiveError> {
        let mut swarm = Swarm {
            client: self,
            transfer_id,
            secret: e2e_shared_secret,
            donors: Vec::new(),
            requests: ChunkRequests::default(),
        };
        for addr in donor_addrs {
            if swarm.donors.iter().all(|donor| donor.report.addr != *addr) {
                swarm.donors.push(Donor::new(self.line(DONOR_SERVICE, addr)));
            }
        }
        let mut receive = || {
            if swarm.donors.is_empty() {
                return Err(RemoteTransferError::InvalidArgument {
                    detail: "at least one swarm donor address is required".to_owned(),
                });
            }
            validate_transfer_id(transfer_id)?;
            check_secret(e2e_shared_secret)?;
            let mut state = ReceiverState::find(state_dir, transfer_id)?;
            if let Some(state) = &mut state {
                let mode = RemoteTransferMode::Swarm;
                let receipt = self.answer_from_state(state, mode, None, dest_dir, options)?;
                if let Some(receipt) = receipt {
                    return Ok(receipt);
                }
            }
            let received = swarm.fetch(dest_dir, state_dir, options, &mut state);
            discard_if_ended(&received, state.as_ref());
            received
        };
        receive().map_err(|error| SwarmReceiveError {
            error,
            donors: swarm.reports(),
        })
    }
}

/// A failed [`RemoteTransferClient::receive_from_swarm_donors`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SwarmReceiveError {
    /// What went wrong.
    pub error: RemoteTransferError,
    /// What each donor did in this run.
    pub donors: Vec<SwarmDonorReport>,
}

impl fmt::Display for SwarmReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for SwarmReceiveError {}

/// One of the donors of a transfer.
struct Donor<'a> {
    line: Line<'a>,
    report: SwarmDonorReport,
    /// The chunks that it says it has. `None` until it has shown the manifest.
    chunks: Option<BTreeSet<u32>>,
    /// How long the requests to it have taken.
    time: Duration,
    failure: Option<RemoteTransferError>,
}

impl<'a> Donor<'a> {
    fn new(line: Line<'a>) -> Self {
        Self {
            report: SwarmDonorReport {
                addr: line.addr.to_owned(),
                ..SwarmDonorReport::default()
            },
            line,
            chunks: None,
            time: Duration::ZERO,
            failure: None,
        }
    }

    /// Note how a request ended that asked for `what`. Only a donor that did not answer, or that
    /// had a problem of its own, gets another chance.
    fn note<T>(
        &mut self,
        what: &str,
        began: Instant,
        answer: Result<T, RemoteTransferError>,
    ) -> Option<T> {
        let took = began.elapsed();
        self.time += took;
        match answer {
            Ok(answer) => {
                crate::tracing_compat::debug!(donor = %self.report.addr, "ATP swarm: {what} in {took:?}");
                Some(answer)
            }
            Err(err) => {
                crate::tracing_compat::debug!(donor = %self.report.addr, "ATP swarm: {what}: {err}");
                self.report.failures += 1;
                self.report.last_failure = Some(format!("{what}: {err}"));
                self.report.excluded = !matches!(err, RemoteTransferError::Io { .. });
                self.failure = Some(err);
                None
            }
        }
    }
}

/// The donors of one transfer. Each of them may be slow, broken or hostile.
struct Swarm<'a> {
    client: &'a RemoteTransferClient,
    transfer_id: &'a str,
    secret: &'a [u8],
    donors: Vec<Donor<'a>>,
    requests: ChunkRequests,
}

impl Swarm<'_> {
    fn reports(&self) -> Vec<SwarmDonorReport> {
        self.donors.iter().map(|d| d.report.clone()).collect()
    }

    /// `state` stays `None` until a donor has shown that the transfer exists.
    fn fetch(
        &mut self,
        dest_dir: &Path,
        state_dir: &Path,
        options: ReceiveOptions,
        state: &mut Option<ReceiverState>,
    ) -> Result<RemoteTransferReceipt, RemoteTransferError> {
        let (suite, manifest) = self.find_manifest()?;
        self.client.check_file(&manifest, options)?;
        let state = match state {
            Some(state) => state,
            None => state.insert(ReceiverState::open(state_dir, self.transfer_id)?),
        };
        state.check_same_file(&manifest)?;
        let mut resumed_chunks = 0_u32;
        for chunk_index in 0..manifest.total_chunks() {
            if state.has_chunk(chunk_index, &manifest) {
                resumed_chunks += 1;
                continue;
            }
            let (chunk, donor_pid) = self.fetch_chunk(suite, &manifest, chunk_index)?;
            if state.checkpoint.verified_donor_pids.insert(donor_pid) {
                state.save()?;
            }
            state.stage_chunk(chunk_index, &chunk)?;
        }
        let pids = &state.checkpoint.verified_donor_pids;
        let how = Retrieval {
            mode: RemoteTransferMode::Swarm,
            intermediary_acceptance_id: None,
            cipher_suite: suite,
            resumed_chunks,
            requests: self.requests,
            evidence_provenance: TransferEvidenceProvenance::LiveMultiDonorSwarm {
                donors: self.reports(),
                verified_donor_pids: pids.iter().copied().collect(),
                receiver_pid: std::process::id(),
            },
        };
        let receipt = state.publish(manifest, how, dest_dir, options)?;
        state.close()?;
        Ok(receipt)
    }

    /// Ask every donor what it has. The manifest of the first one that can show it counts.
    fn find_manifest(
        &mut self,
    ) -> Result<(TransportCipherSuite, SealedEndToEndManifest), RemoteTransferError> {
        let mut found = None;
        for _ in 0..=self.client.budget.max_retries_per_chunk {
            for index in 0..self.donors.len() {
                if !self.donors[index].report.excluded {
                    let shown = self.describe(index);
                    found = found.or(shown);
                }
            }
            if let Some(found) = found {
                return Ok(found);
            }
        }
        Err(self.common_failure().unwrap_or_else(|| {
            let detail = "each has another reason not to show the manifest".to_owned();
            RemoteTransferError::NoDonorLeft { detail }
        }))
    }

    /// Let a donor show the manifest and say which chunks it has.
    fn describe(&mut self, index: usize) -> Option<(TransportCipherSuite, SealedEndToEndManifest)> {
        let began = Instant::now();
        let answer = self.ask_for_manifest(index);
        let donor = &mut self.donors[index];
        let (suite, manifest, chunks) = donor.note("the manifest", began, answer)?;
        donor.chunks = Some(chunks);
        Some((suite, manifest))
    }

    fn ask_for_manifest(
        &mut self,
        index: usize,
    ) -> Result<(TransportCipherSuite, SealedEndToEndManifest, BTreeSet<u32>), RemoteTransferError>
    {
        let offer = ModeNegotiationOffer::protected(RemoteTransferMode::Swarm);
        let line = &mut self.donors[index].line;
        line.negotiate(offer)?;
        let request = RemoteRpcRequest::SwarmDescribe {
            transfer_id: self.transfer_id.to_owned(),
        };
        let RemoteRpcResponse::SwarmDescribed {
            sender_peer,
            recipient_peer,
            negotiated_cipher_suite,
            total_chunks,
            sealed_manifest_hex,
            available_chunks,
            ..
        } = line.call(&request)?
        else {
            return Err(unexpected_answer("the question for the manifest"));
        };
        let suite = parse_cipher_suite(&negotiated_cipher_suite)?;
        let manifest = self.client.open_labelled_manifest(
            self.secret,
            self.transfer_id,
            suite,
            &sealed_manifest_hex,
            [&sender_peer, &recipient_peer],
            total_chunks,
        )?;
        Ok((suite, manifest, available_chunks.into_iter().collect()))
    }

    /// The next donor to ask for a chunk, of which `tries` are the requests so far. A donor that
    /// has not answered yet may have the chunk.
    fn next_donor(&self, chunk_index: u32, tries: &[u32]) -> Option<usize> {
        let retries = self.client.budget.max_retries_per_chunk;
        let has_it = |donor: &Donor<'_>| {
            let chunks = donor.chunks.as_ref();
            chunks.is_none_or(|chunks| chunks.contains(&chunk_index))
        };
        let candidates = self.donors.iter().zip(tries).enumerate();
        candidates
            .filter(|(_, (donor, tries))| {
                !donor.report.excluded && **tries <= retries && has_it(donor)
            })
            .min_by_key(|(_, (donor, tries))| (**tries, donor.report.failures, donor.time))
            .map(|(index, _)| index)
    }

    /// Get a chunk from any donor, with the process ID of that donor.
    fn fetch_chunk(
        &mut self,
        suite: TransportCipherSuite,
        manifest: &SealedEndToEndManifest,
        chunk_index: u32,
    ) -> Result<(Vec<u8>, u32), RemoteTransferError> {
        let what = format!("chunk {chunk_index}");
        let request = RemoteRpcRequest::SwarmFetchChunk {
            transfer_id: self.transfer_id.to_owned(),
            chunk_index,
        };
        let mut tries = vec![0_u32; self.donors.len()];
        while let Some(index) = self.next_donor(chunk_index, &tries) {
            if self.donors[index].chunks.is_none() {
                if self.describe(index).is_none() {
                    tries[index] += 1;
                }
                continue;
            }
            tries[index] += 1;
            self.requests.sent += 1;
            let began = Instant::now();
            let answer = match self.donors[index].line.call(&request) {
                Ok(RemoteRpcResponse::SwarmChunk {
                    returned_chunk_index,
                    sealed_chunk_hex,
                    donor_pid,
                    ..
                }) if returned_chunk_index == chunk_index => {
                    open_chunk(self.secret, suite, manifest, chunk_index, &sealed_chunk_hex)
                        .map(|chunk| (chunk, donor_pid))
                        .inspect_err(|_| self.requests.corrupt += 1)
                }
                Ok(RemoteRpcResponse::SwarmChunk {
                    returned_chunk_index,
                    ..
                }) => {
                    self.requests.misdirected += 1;
                    Err(RemoteTransferError::Io {
                        detail: format!("chunk {returned_chunk_index} came instead"),
                    })
                }
                Ok(_) => Err(unexpected_answer("the question for a chunk")),
                Err(err) => {
                    if matches!(err, RemoteTransferError::Io { .. }) {
                        self.requests.unanswered += 1;
                    }
                    Err(err)
                }
            };
            let donor = &mut self.donors[index];
            if let Some((chunk, donor_pid)) = donor.note(&what, began, answer) {
                donor.report.chunks += 1;
                donor.report.bytes += u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                return Ok((chunk, donor_pid));
            }
        }
        if self.donors.iter().any(|donor| !donor.report.excluded) {
            return Err(RemoteTransferError::BudgetExhausted {
                detail: format!(
                    "no donor delivered {what}, each of them asked up to {} times",
                    self.client.budget.max_retries_per_chunk.saturating_add(1)
                ),
            });
        }
        Err(self.common_failure().unwrap_or_else(|| {
            let detail = format!("all were excluded before one of them delivered {what}");
            RemoteTransferError::NoDonorLeft { detail }
        }))
    }

    /// The failure, if all donors have failed in the same way.
    fn common_failure(&self) -> Option<RemoteTransferError> {
        let kind = |donor: &Donor<'_>| donor.failure.as_ref().map(std::mem::discriminant);
        let first = self.donors.first()?;
        let same = self.donors.iter().all(|donor| kind(donor) == kind(first));
        first.failure.clone().filter(|_| same)
    }
}

/// Do not leave decrypted parts of a file behind that can never become complete.
fn discard_if_ended(
    received: &Result<RemoteTransferReceipt, RemoteTransferError>,
    state: Option<&ReceiverState>,
) {
    if let Err(
        RemoteTransferError::TransferExpired { .. } | RemoteTransferError::TransferCancelled { .. },
    ) = received
        && let Some(state) = state
    {
        state.delete_staged_chunks();
    }
}

// ---------------------------------------------------------------------------
// Files with secrets: accounts, authentication tokens, end-to-end secrets
// ---------------------------------------------------------------------------

/// Read a file with secrets. On Unix it is refused if every local user can read it.
fn read_secret_file(path: &Path) -> Result<Vec<u8>, RemoteTransferError> {
    let failed = |err: io::Error| RemoteTransferError::Io {
        detail: format!("read '{}': {err}", path.display()),
    };
    let mut file = File::open(path).map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file.metadata().map_err(failed)?.permissions().mode();
        if mode & 0o004 != 0 {
            return Err(RemoteTransferError::InvalidArgument {
                detail: format!(
                    "every local user can read the secrets in '{}' (mode {:03o}); run chmod 600",
                    path.display(),
                    mode & 0o777
                ),
            });
        }
    }
    let mut content = Vec::new();
    file.read_to_end(&mut content).map_err(failed)?;
    Ok(content)
}

/// The content of a file without the line break that editors put at its end.
fn without_line_break(content: &[u8]) -> &[u8] {
    let line = content.strip_suffix(b"\n").unwrap_or(content);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Load registered accounts from a JSON file (`Vec<RemotePeerAccount>`).
///
/// The file holds the tokens of all peers. On Unix it is refused if every local user can read it.
pub fn load_accounts_file(path: &Path) -> Result<Vec<RemotePeerAccount>, RemoteTransferError> {
    serde_json::from_slice(&read_secret_file(path)?).map_err(|err| {
        RemoteTransferError::InvalidArgument {
            detail: format!("parse accounts JSON '{}': {err}", path.display()),
        }
    })
}

/// Load the authentication token of a peer: the content of the file up to a final line break.
///
/// On Unix the file is refused if every local user can read it.
pub fn load_token_file(path: &Path) -> Result<String, RemoteTransferError> {
    let content = read_secret_file(path)?;
    match std::str::from_utf8(without_line_break(&content)) {
        Ok(token) if !token.is_empty() => Ok(token.to_owned()),
        _ => Err(RemoteTransferError::InvalidArgument {
            detail: format!("there is no token in '{}'", path.display()),
        }),
    }
}

/// Load an end-to-end secret: the content of the file up to a final line break, and at least 32
/// bytes.
///
/// On Unix the file is refused if every local user can read it.
pub fn load_secret_file(path: &Path) -> Result<Vec<u8>, RemoteTransferError> {
    let content = read_secret_file(path)?;
    let secret = without_line_break(&content);
    check_secret(secret)?;
    Ok(secret.to_vec())
}

/// Create a file with 32 random bytes as hex digits, readable only for this user, and return the
/// digits. A file that exists stays as it is.
fn create_random_file(path: &Path) -> Result<String, RemoteTransferError> {
    let path = absolute(path)?;
    let failed = |err: io::Error| RemoteTransferError::Io {
        detail: format!("create '{}': {err}", path.display()),
    };
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random).map_err(|err| failed(io::Error::other(err.to_string())))?;
    let digits = hex::encode(random);
    let mut file = private_file()
        .create_new(true)
        .open(&path)
        .map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => RemoteTransferError::DestinationExists {
                path: path.display().to_string(),
            },
            _ => failed(err),
        })?;
    let written = file
        .write_all(format!("{digits}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| path.parent().map_or(Ok(()), sync_dir));
    if let Err(err) = written {
        let _ = fs::remove_file(&path);
        return Err(failed(err));
    }
    Ok(digits)
}

/// Create a new end-to-end secret for [`load_secret_file`]. Sender and recipient need the same
/// file. An existing file is refused with [`RemoteTransferError::DestinationExists`].
pub fn create_secret_file(path: &Path) -> Result<(), RemoteTransferError> {
    create_random_file(path).map(|_| ())
}

/// Give `peer_id` a new authentication token: for the peer in `token_file`, and for the services
/// in `accounts_file`, which is created if there is none and gets mode 0600 on Unix.
///
/// An existing token file and a peer that has an account are refused.
pub fn create_account(
    accounts_file: &Path,
    peer_id: &str,
    token_file: &Path,
) -> Result<(), RemoteTransferError> {
    let mut created = false;
    let added = add_account(accounts_file, peer_id, || {
        let token = create_random_file(token_file)?;
        created = true;
        Ok(token)
    });
    if added.is_err() && created {
        let _ = fs::remove_file(token_file);
    }
    added
}

/// Give `peer_id` the authentication token in `token_file` for the services in `accounts_file`,
/// which is created if there is none and gets mode 0600 on Unix.
///
/// Two machines that send files to each other share one token: one of them creates it with
/// [`create_account`], and the other one adopts it. A peer that has an account is refused.
pub fn adopt_account(
    accounts_file: &Path,
    peer_id: &str,
    token_file: &Path,
) -> Result<(), RemoteTransferError> {
    add_account(accounts_file, peer_id, || load_token_file(token_file))
}

/// Add an account for `peer_id` with what `token` gives, which is asked only if all else is well.
fn add_account(
    accounts_file: &Path,
    peer_id: &str,
    token: impl FnOnce() -> Result<String, RemoteTransferError>,
) -> Result<(), RemoteTransferError> {
    if peer_id.is_empty() || peer_id.contains(char::is_control) {
        return Err(RemoteTransferError::InvalidArgument {
            detail: format!("{peer_id:?} is no name for a peer"),
        });
    }
    let accounts_file = absolute(accounts_file)?;
    let mut lock_file = accounts_file.clone().into_os_string();
    lock_file.push(".lock");
    let _lock = CommandLock::take(lock_file.into(), "it changes the same accounts file")?;
    let mut accounts = if accounts_file.exists() {
        load_accounts_file(&accounts_file)?
    } else {
        Vec::new()
    };
    if accounts.iter().any(|account| account.peer_id == peer_id) {
        return Err(RemoteTransferError::InvalidArgument {
            detail: format!(
                "peer '{peer_id}' already has an account in '{}'",
                accounts_file.display()
            ),
        });
    }
    accounts.push(RemotePeerAccount {
        peer_id: peer_id.to_owned(),
        auth_token: token()?,
    });
    write_state_json(&accounts_file, &accounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Between its two passes `seal_swarm_dataset` cannot keep others from writing to the source.
    /// A data set of such a file would be refused by every recipient, or be one chunk short.
    #[test]
    fn a_source_that_changes_while_it_is_sealed_is_refused() {
        let secret = [7_u8; MIN_SECRET_BYTES];
        let suite = TransportCipherSuite::ChaCha20Poly1305;
        let content = b"0123456789".repeat(30);
        let name = "film.mkv".to_owned();
        let peers = ["alice", "bob"];
        let first_pass = &mut content.as_slice();
        let file = OutgoingFile::new(&secret, suite, peers, name, first_pass, Some(100)).unwrap();
        let header = SwarmDatasetHeader {
            schema_version: DATASET_SCHEMA_VERSION.to_owned(),
            transfer_id: file.manifest.transfer_id.clone(),
            sender_peer: "alice".to_owned(),
            recipient_peer: "bob".to_owned(),
            negotiated_cipher_suite: cipher_suite_label(suite).to_owned(),
            expires_at_unix_ms: u64::MAX,
            total_chunks: file.manifest.total_chunks(),
            sealed_manifest_hex: String::new(),
        };
        let second_pass = |content: &[u8]| {
            let unwritten = |err| panic!("a Vec takes everything: {err}");
            let mut content = Cursor::new(content);
            // The first pass left the source at its end.
            content.set_position(300);
            write_dataset(Vec::new(), &header, &file, &mut content, &unwritten)
        };
        assert_eq!(header.total_chunks, 3);
        assert!(second_pass(&content).unwrap().len() > 300);

        let mut changed = content.clone();
        changed[150] ^= 1;
        let longer = [&content[..], b"x"].concat();
        for other in [&changed, &longer, &content[..299], &content[..200], &[]] {
            let err = second_pass(other).expect_err("a data set of another file");
            let refused = matches!(err, RemoteTransferError::IntegrityVerificationFailed { .. });
            assert!(refused, "{err}");
        }
    }

    /// A transfer whose ID the caller chooses, which the commands do not allow.
    fn outgoing<'a>(secret: &'a [u8], transfer_id: &str, content: &[u8]) -> OutgoingFile<'a> {
        let suite = TransportCipherSuite::ChaCha20Poly1305;
        let (peers, name) = (["alice", "bob"], "film.mkv".to_owned());
        let source = &mut &*content;
        let mut file = OutgoingFile::new(secret, suite, peers, name, source, Some(100)).unwrap();
        file.manifest.transfer_id = transfer_id.to_owned();
        file
    }

    /// Key and nonce used to come from the secret, the transfer and the chunk number alone, so
    /// that a chunk sealed a second time was the same packet.
    #[test]
    fn a_part_sealed_twice_is_two_packets_that_both_open() {
        let secret = [7_u8; MIN_SECRET_BYTES];
        let content = [0x55; 100];
        let file = outgoing(
            &secret,
            &format!("{TRANSFER_ID_PREFIX}{:032x}", 1),
            &content,
        );
        let chunks = [(); 2].map(|()| file.seal_chunk(0, &content).unwrap());
        assert_ne!(chunks[0], chunks[1]);
        let manifests = [(); 2].map(|()| file.seal_manifest().unwrap());
        assert_ne!(manifests[0], manifests[1]);
        for (chunk, manifest) in chunks.iter().zip(&manifests) {
            let id = &file.manifest.transfer_id;
            let manifest = open_manifest(&secret, id, file.suite, &hex::encode(manifest)).unwrap();
            let opened = open_chunk(&secret, file.suite, &manifest, 0, &hex::encode(chunk));
            assert_eq!(opened.unwrap(), content);
        }
    }

    /// Bob has received a file, and it is gone. Under the same ID he gets that file again, but no
    /// other one, even if it is sealed with the right secret.
    #[test]
    fn an_id_never_brings_a_second_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [dest, state] = ["dest", "state"].map(|name| tmp.path().join(name));
        let secret = [7_u8; MIN_SECRET_BYTES];
        let id = format!("{TRANSFER_ID_PREFIX}{:032x}", 1);
        let account = RemotePeerAccount {
            peer_id: "bob".to_owned(),
            auth_token: "token".to_owned(),
        };
        let client = RemoteTransferClient::new("bob", "token", RemoteTransferBudget::default());
        // A donor for this one call serves `content` under the ID.
        let receive = |content: &[u8]| {
            let file = outgoing(&secret, &id, content);
            let header = SwarmDatasetHeader {
                schema_version: DATASET_SCHEMA_VERSION.to_owned(),
                transfer_id: id.clone(),
                sender_peer: "alice".to_owned(),
                recipient_peer: "bob".to_owned(),
                negotiated_cipher_suite: cipher_suite_label(file.suite).to_owned(),
                expires_at_unix_ms: u64::MAX,
                total_chunks: file.manifest.total_chunks(),
                sealed_manifest_hex: hex::encode(file.seal_manifest().unwrap()),
            };
            let unwritten = |err| panic!("a Vec takes everything: {err}");
            let source = &mut Cursor::new(content);
            let dataset = write_dataset(Vec::new(), &header, &file, source, &unwritten).unwrap();
            let path = tmp.path().join("dataset");
            fs::write(&path, dataset).unwrap();
            let donor = LiveSwarmDonorService::start(
                "127.0.0.1:0".parse().unwrap(),
                vec![SwarmDataset::open(&path).unwrap()],
                vec![account.clone()],
            )
            .unwrap();
            let addrs = [donor.local_addr().to_string()];
            let options = ReceiveOptions::default();
            client
                .receive_from_swarm_donors(&addrs, &id, &dest, &state, &secret, options)
                .map_err(|failed| failed.error)
        };
        let film = dest.join("film.mkv");
        let [first, other] = [[1_u8; 250], [2; 250]];

        receive(&first).unwrap();
        for interrupted in [false, true] {
            fs::remove_file(&film).unwrap();
            if interrupted {
                // An earlier run began to fetch the file again and was killed.
                let mut killed = ReceiverState::open(&state, &id).unwrap();
                let receipt = killed.checkpoint.receipt.clone().unwrap();
                killed.fetch_again(&receipt);
                killed.save().unwrap();
            }
            for _ in 0..2 {
                let refused = receive(&other).expect_err("another file under the same ID");
                let expected = matches!(
                    refused,
                    RemoteTransferError::IntegrityVerificationFailed { .. }
                );
                assert!(expected, "{refused}");
                assert!(!film.exists());
            }
            receive(&first).unwrap();
            assert_eq!(fs::read(&film).unwrap(), first);
        }
    }

    #[test]
    fn a_donor_is_asked_again_for_a_chunk_only_after_all_others() {
        let budget = RemoteTransferBudget::default();
        let last_try = budget.max_retries_per_chunk;
        let client = RemoteTransferClient::new("bob", "token", budget);
        let mut swarm = Swarm {
            client: &client,
            transfer_id: "",
            secret: &[],
            donors: ["failing", "slow", "fast"]
                .map(|addr| Donor::new(client.line(DONOR_SERVICE, addr)))
                .into(),
            requests: ChunkRequests::default(),
        };
        swarm.donors[0].report.failures = 5;
        swarm.donors[1].time = Duration::from_secs(2);
        swarm.donors[2].time = Duration::from_secs(1);
        assert_eq!(swarm.next_donor(7, &[0, 0, 0]), Some(2));
        assert_eq!(swarm.next_donor(7, &[0, 0, 1]), Some(1));
        assert_eq!(swarm.next_donor(7, &[0, 1, 1]), Some(0));
        assert_eq!(swarm.next_donor(7, &[1, 1, 1]), Some(2));
        assert_eq!(swarm.next_donor(7, &[last_try + 1; 3]), None);

        swarm.donors[2].chunks = Some(BTreeSet::from([8]));
        assert_eq!(swarm.next_donor(7, &[0, 0, 0]), Some(1));
        swarm.donors[1].report.excluded = true;
        assert_eq!(swarm.next_donor(7, &[last_try, 0, 0]), Some(0));
        assert_eq!(swarm.next_donor(8, &[0, 0, 0]), Some(2));
    }
}
