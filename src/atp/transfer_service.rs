//! Experimental: not used by the runtime, and no shipped program starts this service.
//! Open defects: `asupersync-bi2462.231`.
//!
//! Authenticated durable ATP transfer & inbox control service.
//!
//! Provides a real, loopback/TCP-backed control and resumable chunked data plane
//! for the `asupersync atp` CLI commands (`resume`, `cancel`, `transfer-status`,
//! and `inbox {list, accept, reject, clear}`).
//!
//! # Guarantees
//! - **Caller authentication & scoping:** Every control and data request carries an
//!   authenticated `caller_id` and constant-time verified HMAC-SHA256 MAC bound to
//!   `(protocol_domain, caller_id, transaction_id, payload)`. Callers can only view
//!   or mutate transfers and inbox entries they own or receive (unless granted
//!   [`CallerScope::Admin`]).
//! - **Durable checkpoints & restart recovery:** Receiver staging files and transfer
//!   / inbox / transaction-outcome state files are persisted atomically via temp file
//!   + `sync_all()` + rename. Restarting the service reloads state from disk and
//!   re-verifies staged prefix SHA-256 before resuming.
//! - **Idempotence & lost-reply recovery:** Mutating control operations commit both
//!   state and their exact response to a durable transaction ledger keyed by
//!   `(caller_id, transaction_id)` *before* replying on the socket. Replaying a
//!   transaction after a lost reply returns the exact original outcome without
//!   re-executing side effects.
//! - **Honest cancellation semantics:** Cancellation before publication transitions
//!   the transfer to `cancelled_before_publication` (`publication_count == 0`).
//!   Cancellation after publication records an audit note while preserving the
//!   original `published_before_cancel` outcome (`published == true`,
//!   `rolled_back == false`, `rollback_proven == false`). Acceptance of a cancel
//!   request is never presented as proof of rollback.
//! - **Explicit visibility states:** Robot/JSON outputs cleanly distinguish
//!   `"populated"`, `"empty"`, `"hidden"` (authenticated caller without access to
//!   existing entries), and `"unavailable"` (service unreachable / disconnected).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wire protocol version for the authenticated control and data planes.
pub const TRANSFER_SERVICE_PROTOCOL_VERSION: u32 = 1;

/// Maximum framed JSON/chunk message size accepted on control/data sockets (16 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default chunk size for resumable data-plane transfers (64 KiB).
pub const DEFAULT_RESUMABLE_CHUNK_SIZE: usize = 64 * 1024;

/// Default inbox entry TTL in seconds (24 hours).
pub const DEFAULT_INBOX_TTL_SECS: u64 = 86_400;

const CONTROL_AUTH_DOMAIN: &[u8] = b"asupersync-atp-ctrl-v1\0";
const DATA_AUTH_DOMAIN: &[u8] = b"asupersync-atp-data-v1\0";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Authorization scopes granted to an authenticated caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerScope {
    /// May initiate, resume, cancel, and inspect own transfers.
    TransferOwner,
    /// May inspect inbox entries addressed to or owned by the caller.
    InboxRead,
    /// May accept, reject, and clear inbox entries addressed to or owned by the caller.
    InboxOperate,
    /// May inspect and manage all transfers and inbox entries on this service.
    Admin,
}

/// Authenticated caller credential and scope set.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerCredential {
    /// Stable caller principal identifier.
    pub caller_id: String,
    /// Shared HMAC secret for authenticating requests.
    pub secret: String,
    /// Granted authorization scopes.
    pub scopes: BTreeSet<CallerScope>,
}

impl fmt::Debug for CallerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerCredential")
            .field("caller_id", &self.caller_id)
            .field("secret", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl CallerCredential {
    /// Create a caller credential with standard transfer + inbox scopes.
    #[must_use]
    pub fn standard(caller_id: impl Into<String>, secret: impl Into<String>) -> Self {
        let mut scopes = BTreeSet::new();
        scopes.insert(CallerScope::TransferOwner);
        scopes.insert(CallerScope::InboxRead);
        scopes.insert(CallerScope::InboxOperate);
        Self {
            caller_id: caller_id.into(),
            secret: secret.into(),
            scopes,
        }
    }

    /// Create a caller credential with explicit scopes.
    #[must_use]
    pub fn with_scopes(
        caller_id: impl Into<String>,
        secret: impl Into<String>,
        scopes: impl IntoIterator<Item = CallerScope>,
    ) -> Self {
        Self {
            caller_id: caller_id.into(),
            secret: secret.into(),
            scopes: scopes.into_iter().collect(),
        }
    }

    /// Return true when this caller holds `scope` or `Admin`.
    #[must_use]
    pub fn has_scope(&self, scope: CallerScope) -> bool {
        self.scopes.contains(&CallerScope::Admin) || self.scopes.contains(&scope)
    }

    /// Return true when this caller is an administrator.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.scopes.contains(&CallerScope::Admin)
    }
}

/// Configuration for starting an [`AtpTransferService`].
#[derive(Debug, Clone)]
pub struct TransferServiceConfig {
    /// Durable state, staging, and inbox root directory.
    pub data_dir: PathBuf,
    /// Authenticated control-plane bind address (use `127.0.0.1:0` for ephemeral).
    pub control_listen: SocketAddr,
    /// Authenticated resumable data-plane bind address (use `127.0.0.1:0` for ephemeral).
    pub data_listen: SocketAddr,
    /// Authorized callers keyed by `caller_id`.
    pub callers: BTreeMap<String, CallerCredential>,
    /// Chunk size used when streaming outbound transfers.
    pub chunk_size: usize,
    /// Default inbox entry TTL in seconds.
    pub default_inbox_ttl_secs: u64,
    /// Whether completed incoming transfers stay staged in inbox until `inbox accept`,
    /// or publish immediately into `<data_dir>/published/<transfer_id>/<file_name>`.
    pub staged_inbox: bool,
    /// Optional fixed clock override (seconds since Unix epoch) for deterministic expiry tests.
    pub initial_clock_override_secs: Option<u64>,
}

impl TransferServiceConfig {
    /// Create a loopback service configuration with one standard caller.
    #[must_use]
    pub fn loopback_with_caller(
        data_dir: impl Into<PathBuf>,
        caller: CallerCredential,
    ) -> Self {
        let mut callers = BTreeMap::new();
        callers.insert(caller.caller_id.clone(), caller);
        Self {
            data_dir: data_dir.into(),
            control_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            callers,
            chunk_size: DEFAULT_RESUMABLE_CHUNK_SIZE,
            default_inbox_ttl_secs: DEFAULT_INBOX_TTL_SECS,
            staged_inbox: false,
            initial_clock_override_secs: None,
        }
    }

    /// Insert or replace an authorized caller credential.
    pub fn add_caller(&mut self, caller: CallerCredential) {
        self.callers.insert(caller.caller_id.clone(), caller);
    }
}

/// Direction of a tracked transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Outbound transfer initiated from this service.
    Send,
    /// Inbound transfer received by this service.
    Receive,
}

impl TransferDirection {
    /// Stable lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

/// Durable lifecycle state of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferLifecycleState {
    /// Transfer is actively streaming.
    InProgress,
    /// Transfer paused or interrupted after a verified durable checkpoint.
    Checkpointed,
    /// Transfer completed verification and published atomically exactly once.
    Published,
    /// Transfer was cancelled prior to publication (`publication_count == 0`).
    CancelledBeforePublication,
    /// Transfer failed verification or encountered an unrecoverable error.
    Failed,
}

impl TransferLifecycleState {
    /// Stable lowercase string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Checkpointed => "checkpointed",
            Self::Published => "published",
            Self::CancelledBeforePublication => "cancelled_before_publication",
            Self::Failed => "failed",
        }
    }

    /// Return true if this state is terminal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Published | Self::CancelledBeforePublication | Self::Failed
        )
    }
}

/// Durable transfer checkpoint record persisted under `<data_dir>/state/transfers/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    /// Stable transfer identifier.
    pub transfer_id: String,
    /// Authenticated caller who owns this transfer.
    pub owner: String,
    /// Authenticated recipient allowed to view/operate the transfer in inbox.
    pub recipient: String,
    /// Send or Receive side.
    pub direction: TransferDirection,
    /// Original source file path (present on sender side).
    pub source_path: Option<PathBuf>,
    /// Remote receiver data-plane address (`host:port`) on sender side.
    pub remote_data_addr: Option<String>,
    /// Remote authentication caller secret reference (never serialized to public status).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_caller_id: Option<String>,
    /// File basename transferred.
    pub file_name: String,
    /// Total expected payload size in bytes.
    pub total_bytes: u64,
    /// Expected full-file SHA-256 hex digest.
    pub expected_sha256: String,
    /// Chunk size used for checkpointing.
    pub chunk_size: usize,
    /// Verified durably checkpointed bytes on disk.
    pub bytes_checkpointed: u64,
    /// Number of durably checkpointed chunks.
    pub chunks_checkpointed: u64,
    /// SHA-256 hex digest of the verified prefix `[0..bytes_checkpointed]`.
    pub verified_prefix_sha256: String,
    /// Staging file path on receiver (if any).
    pub staging_path: Option<PathBuf>,
    /// Final published artifact path (present only after publication).
    pub published_path: Option<PathBuf>,
    /// Verified full SHA-256 of the published artifact.
    pub published_sha256: Option<String>,
    /// Number of atomic publications performed (strictly 0 or 1).
    pub publication_count: u32,
    /// Current durable lifecycle state.
    pub state: TransferLifecycleState,
    /// Whether cancellation was requested.
    pub cancel_requested: bool,
    /// Recorded cancellation reason, if any.
    pub cancel_reason: Option<String>,
    /// True if cancellation arrived after publication already happened.
    pub cancel_recorded_after_publication: bool,
    /// Honest rollback indicator: ATP cancel never rolls back a published artifact.
    pub rolled_back: bool,
    /// Honest proof indicator: cancellation acceptance is never proof of rollback.
    pub rollback_proven: bool,
    /// Byte offset from which the latest resume continued, if resumed.
    pub resumed_from_bytes: Option<u64>,
    /// Number of resume continuations executed.
    pub resume_count: u32,
    /// Creation timestamp (seconds since Unix epoch).
    pub created_at_epoch_secs: u64,
    /// Last update timestamp (seconds since Unix epoch).
    pub updated_at_epoch_secs: u64,
    /// Optional expiry timestamp (seconds since Unix epoch).
    pub expires_at_epoch_secs: Option<u64>,
    /// Last failure detail, if any.
    pub failure_detail: Option<String>,
}

impl TransferRecord {
    /// Progress percentage in `0..=100`.
    #[must_use]
    pub fn progress_percent(&self) -> u8 {
        if self.total_bytes == 0 {
            if self.state == TransferLifecycleState::Published {
                100
            } else {
                0
            }
        } else {
            let pct = self
                .bytes_checkpointed
                .saturating_mul(100)
                .checked_div(self.total_bytes)
                .unwrap_or(0)
                .min(100);
            u8::try_from(pct).unwrap_or(100)
        }
    }

    /// Canonical terminal/current outcome tag.
    #[must_use]
    pub const fn outcome_label(&self) -> &'static str {
        match self.state {
            TransferLifecycleState::Published if self.cancel_recorded_after_publication => {
                "published_before_cancel"
            }
            TransferLifecycleState::Published => "published",
            TransferLifecycleState::CancelledBeforePublication => "cancelled_before_publication",
            TransferLifecycleState::Checkpointed => "checkpointed",
            TransferLifecycleState::InProgress => "in_progress",
            TransferLifecycleState::Failed => "failed",
        }
    }

    /// Return true when `caller` is permitted to inspect or control this transfer.
    #[must_use]
    pub fn visible_to(&self, caller: &CallerCredential) -> bool {
        caller.is_admin() || self.owner == caller.caller_id || self.recipient == caller.caller_id
    }
}

/// Durable lifecycle state of an inbox entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxEntryState {
    /// Staged and awaiting accept/reject action.
    Pending,
    /// Accepted and atomically published to its destination.
    Accepted,
    /// Explicitly rejected by an authorized caller.
    Rejected,
    /// Expired past `expires_at_epoch_secs` before acceptance.
    Expired,
}

impl InboxEntryState {
    /// Stable lowercase state label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }

    /// Return true if this entry is eligible for `inbox clear`.
    #[must_use]
    pub const fn is_clearable(self) -> bool {
        matches!(self, Self::Rejected | Self::Expired)
    }
}

/// Durable inbox entry persisted under `<data_dir>/state/inbox/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntryRecord {
    /// Stable transfer identifier.
    pub transfer_id: String,
    /// Owner/sender caller principal.
    pub owner: String,
    /// Recipient caller principal allowed to accept/reject/clear.
    pub recipient: String,
    /// Source peer label.
    pub source_peer: String,
    /// Basename of the staged file.
    pub file_name: String,
    /// Path to the verified staged file on disk.
    pub staged_path: PathBuf,
    /// Final destination path once accepted.
    pub accepted_path: Option<PathBuf>,
    /// Total file size in bytes.
    pub bytes_total: u64,
    /// Expected SHA-256 hex digest.
    pub sha256_hex: String,
    /// Current inbox lifecycle state.
    pub state: InboxEntryState,
    /// Rejection reason when state is `Rejected`.
    pub reject_reason: Option<String>,
    /// Creation timestamp (seconds since Unix epoch).
    pub created_at_epoch_secs: u64,
    /// Last update timestamp (seconds since Unix epoch).
    pub updated_at_epoch_secs: u64,
    /// Expiry timestamp (seconds since Unix epoch).
    pub expires_at_epoch_secs: u64,
    /// Number of publications for this inbox entry (0 or 1).
    pub publication_count: u32,
}

impl InboxEntryRecord {
    /// Return true if `caller` is allowed to see this inbox entry.
    #[must_use]
    pub fn visible_to(&self, caller: &CallerCredential) -> bool {
        caller.is_admin()
            || (caller.has_scope(CallerScope::InboxRead)
                && (self.recipient == caller.caller_id || self.owner == caller.caller_id))
    }

    /// Return true if `caller` is allowed to mutate (accept/reject/clear) this entry.
    #[must_use]
    pub fn operable_by(&self, caller: &CallerCredential) -> bool {
        caller.is_admin()
            || (caller.has_scope(CallerScope::InboxOperate)
                && (self.recipient == caller.caller_id || self.owner == caller.caller_id))
    }
}

/// Explicit machine-readable visibility state for robot/JSON outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityState {
    /// At least one entry/transfer is visible to the caller.
    Populated,
    /// Service is reachable, caller is authorized, and zero entries exist.
    Empty,
    /// Service is reachable, but entries exist that are hidden from this caller's scope.
    Hidden,
    /// Service could not be reached or is disconnected.
    Unavailable,
}

impl VisibilityState {
    /// Stable lowercase state string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Populated => "populated",
            Self::Empty => "empty",
            Self::Hidden => "hidden",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Typed errors returned by the control/data transfer service and client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum TransferServiceError {
    /// Service socket could not be reached or disconnected before reply.
    Unavailable { endpoint: String, detail: String },
    /// Service committed or processed a request, but the reply was lost on the wire.
    LostReply {
        endpoint: String,
        transaction_id: String,
        detail: String,
    },
    /// Caller authentication failed (missing/unknown caller or invalid HMAC).
    Unauthenticated { detail: String },
    /// Caller is authenticated but lacks permission to view or mutate the target.
    ForbiddenHidden {
        visibility_state: VisibilityState,
        detail: String,
    },
    /// Transfer or inbox entry was not found (and no hidden conflict).
    NotFound { transfer_id: String, detail: String },
    /// Conflicting duplicate entry or transaction reuse with different arguments.
    DuplicateConflict { transfer_id: String, detail: String },
    /// Inbox entry expired prior to acceptance.
    InboxEntryExpired {
        transfer_id: String,
        expired_at_epoch_secs: u64,
        observed_epoch_secs: u64,
    },
    /// Requested state transition is illegal for the current durable state.
    InvalidStateTransition {
        transfer_id: String,
        current_state: String,
        detail: String,
    },
    /// Durable checkpoint or payload integrity check failed.
    IntegrityFailed { transfer_id: String, detail: String },
    /// Invalid request parameter or unsafe path.
    InvalidArgument { detail: String },
    /// Local storage or protocol I/O error.
    Internal { detail: String },
}

impl TransferServiceError {
    /// Machine-readable CLI error type identifier.
    #[must_use]
    pub const fn cli_error_type(&self) -> &'static str {
        match self {
            Self::Unavailable { .. } => "atp_service_unavailable",
            Self::LostReply { .. } => "atp_service_lost_reply",
            Self::Unauthenticated { .. } => "atp_unauthenticated",
            Self::ForbiddenHidden { .. } => "atp_forbidden_hidden",
            Self::NotFound { .. } => "atp_transfer_not_found",
            Self::DuplicateConflict { .. } => "atp_duplicate_conflict",
            Self::InboxEntryExpired { .. } => "atp_inbox_entry_expired",
            Self::InvalidStateTransition { .. } => "atp_invalid_state_transition",
            Self::IntegrityFailed { .. } => "atp_integrity_failed",
            Self::InvalidArgument { .. } => "invalid_argument",
            Self::Internal { .. } => "atp_service_internal_error",
        }
    }

    /// Visibility state implied by this error for robot JSON consumers.
    #[must_use]
    pub const fn visibility_state(&self) -> Option<VisibilityState> {
        match self {
            Self::Unavailable { .. } | Self::LostReply { .. } => Some(VisibilityState::Unavailable),
            Self::ForbiddenHidden {
                visibility_state, ..
            } => Some(*visibility_state),
            _ => None,
        }
    }
}

impl fmt::Display for TransferServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { endpoint, detail } => {
                write!(f, "ATP transfer service unavailable at {endpoint}: {detail}")
            }
            Self::LostReply {
                endpoint,
                transaction_id,
                detail,
            } => write!(
                f,
                "lost reply from ATP transfer service at {endpoint} for transaction '{transaction_id}': {detail}"
            ),
            Self::Unauthenticated { detail } => write!(f, "authentication failed: {detail}"),
            Self::ForbiddenHidden { detail, .. } => write!(f, "access denied (hidden): {detail}"),
            Self::NotFound {
                transfer_id,
                detail,
            } => write!(f, "transfer '{transfer_id}' not found: {detail}"),
            Self::DuplicateConflict {
                transfer_id,
                detail,
            } => write!(f, "duplicate conflict for '{transfer_id}': {detail}"),
            Self::InboxEntryExpired {
                transfer_id,
                expired_at_epoch_secs,
                observed_epoch_secs,
            } => write!(
                f,
                "inbox entry '{transfer_id}' expired at {expired_at_epoch_secs} (now {observed_epoch_secs})"
            ),
            Self::InvalidStateTransition {
                transfer_id,
                current_state,
                detail,
            } => write!(
                f,
                "invalid state transition for '{transfer_id}' in state '{current_state}': {detail}"
            ),
            Self::IntegrityFailed {
                transfer_id,
                detail,
            } => write!(f, "integrity failure for '{transfer_id}': {detail}"),
            Self::InvalidArgument { detail } => write!(f, "invalid argument: {detail}"),
            Self::Internal { detail } => write!(f, "internal service error: {detail}"),
        }
    }
}

impl std::error::Error for TransferServiceError {}

/// Request payload for initiating a real resumable transfer between endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartTransferRequest {
    /// Stable transfer identifier.
    pub transfer_id: String,
    /// Recipient caller identity on the receiver endpoint.
    pub recipient: String,
    /// Local source file to stream.
    pub source_path: PathBuf,
    /// Receiver endpoint data-plane address (`host:port`).
    pub remote_data_addr: String,
    /// Optional explicit chunk size override.
    pub chunk_size: Option<usize>,
    /// Optional explicit inbox expiry timestamp (seconds since Unix epoch).
    pub expires_at_epoch_secs: Option<u64>,
    /// Optional deterministic test hook: stop streaming after N verified receiver checkpoints
    /// without closing cleanly, simulating mid-transfer interruption after durable checkpoint.
    pub stop_after_chunks: Option<u64>,
}

/// Request payload for registering an incoming staged inbox entry (or duplicate offer check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageInboxEntryRequest {
    /// Transfer identifier.
    pub transfer_id: String,
    /// Recipient caller principal.
    pub recipient: String,
    /// Source peer label.
    pub source_peer: String,
    /// File basename.
    pub file_name: String,
    /// Source file bytes copied into durable inbox staging.
    pub source_path: PathBuf,
    /// Optional explicit expiry timestamp (seconds since Unix epoch).
    pub expires_at_epoch_secs: Option<u64>,
}

/// Authenticated control-plane request variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Start a real resumable transfer to a remote data endpoint.
    StartTransfer(StartTransferRequest),
    /// Resume a paused/interrupted transfer by ID from its verified durable checkpoint.
    Resume {
        transfer_id: String,
        force: bool,
        verbose: bool,
        /// Optional updated remote data endpoint address if the peer restarted on a new port.
        remote_data_addr: Option<String>,
    },
    /// Cancel a transfer by ID with honest pre-/post-publication outcome preservation.
    Cancel {
        transfer_id: String,
        reason: String,
        force: bool,
    },
    /// Query status of one transfer or all visible transfers.
    TransferStatus {
        transfer_id: Option<String>,
        explain: bool,
    },
    /// List inbox entries visible to the authenticated caller.
    InboxList,
    /// Accept a staged pending inbox entry and atomically publish it to `destination`.
    InboxAccept {
        transfer_id: String,
        destination: Option<PathBuf>,
    },
    /// Reject a staged pending inbox entry.
    InboxReject {
        transfer_id: String,
        reason: Option<String>,
    },
    /// Clear all `rejected` and `expired` inbox entries owned by / addressed to this caller.
    InboxClear,
    /// Stage a verified local file into the durable inbox (validates duplicates & expiry).
    StageInboxEntry(StageInboxEntryRequest),
}

/// Summary view of one transfer returned by `transfer-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStatusView {
    pub transfer_id: String,
    pub direction: String,
    pub owner: String,
    pub recipient: String,
    pub object_name: String,
    pub peer: String,
    pub stage: String,
    pub outcome: String,
    pub progress_percent: u8,
    pub bytes_checkpointed: u64,
    pub total_bytes: u64,
    pub chunks_checkpointed: u64,
    pub expected_sha256: String,
    pub verified_prefix_sha256: String,
    pub published: bool,
    pub publication_count: u32,
    pub published_path: Option<String>,
    pub cancel_requested: bool,
    pub cancel_reason: Option<String>,
    pub cancel_recorded_after_publication: bool,
    pub rolled_back: bool,
    pub rollback_proven: bool,
    pub resumed_from_bytes: Option<u64>,
    pub resume_count: u32,
}

impl From<&TransferRecord> for TransferStatusView {
    fn from(record: &TransferRecord) -> Self {
        Self {
            transfer_id: record.transfer_id.clone(),
            direction: record.direction.as_str().to_string(),
            owner: record.owner.clone(),
            recipient: record.recipient.clone(),
            object_name: record.file_name.clone(),
            peer: record
                .remote_data_addr
                .clone()
                .unwrap_or_else(|| record.recipient.clone()),
            stage: record.state.as_str().to_string(),
            outcome: record.outcome_label().to_string(),
            progress_percent: record.progress_percent(),
            bytes_checkpointed: record.bytes_checkpointed,
            total_bytes: record.total_bytes,
            chunks_checkpointed: record.chunks_checkpointed,
            expected_sha256: record.expected_sha256.clone(),
            verified_prefix_sha256: record.verified_prefix_sha256.clone(),
            published: record.publication_count > 0,
            publication_count: record.publication_count,
            published_path: record
                .published_path
                .as_ref()
                .map(|p| p.display().to_string()),
            cancel_requested: record.cancel_requested,
            cancel_reason: record.cancel_reason.clone(),
            cancel_recorded_after_publication: record.cancel_recorded_after_publication,
            rolled_back: record.rolled_back,
            rollback_proven: record.rollback_proven,
            resumed_from_bytes: record.resumed_from_bytes,
            resume_count: record.resume_count,
        }
    }
}

/// Summary view of one visible inbox entry returned by `inbox list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntryView {
    pub transfer_id: String,
    pub owner: String,
    pub recipient: String,
    pub source_peer: String,
    pub file_name: String,
    pub state: String,
    pub bytes_total: u64,
    pub sha256_hex: String,
    pub expires_at_epoch_secs: u64,
    pub accepted_path: Option<String>,
    pub reject_reason: Option<String>,
    pub publication_count: u32,
}

impl From<&InboxEntryRecord> for InboxEntryView {
    fn from(entry: &InboxEntryRecord) -> Self {
        Self {
            transfer_id: entry.transfer_id.clone(),
            owner: entry.owner.clone(),
            recipient: entry.recipient.clone(),
            source_peer: entry.source_peer.clone(),
            file_name: entry.file_name.clone(),
            state: entry.state.as_str().to_string(),
            bytes_total: entry.bytes_total,
            sha256_hex: entry.sha256_hex.clone(),
            expires_at_epoch_secs: entry.expires_at_epoch_secs,
            accepted_path: entry
                .accepted_path
                .as_ref()
                .map(|p| p.display().to_string()),
            reject_reason: entry.reject_reason.clone(),
            publication_count: entry.publication_count,
        }
    }
}

/// Response payload for `start_transfer` and `resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOperationResponse {
    pub transfer_id: String,
    pub transaction_id: String,
    pub status: String,
    pub outcome: String,
    pub resumed_from_bytes: u64,
    pub bytes_transferred_this_attempt: u64,
    pub bytes_checkpointed: u64,
    pub total_bytes: u64,
    pub chunks_checkpointed: u64,
    pub expected_sha256: String,
    pub published: bool,
    pub publication_count: u32,
    pub published_path: Option<String>,
    pub force: bool,
    pub idempotent_replay: bool,
}

/// Response payload for `cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelResponse {
    pub transfer_id: String,
    pub transaction_id: String,
    pub reason: String,
    pub force: bool,
    /// Honest final outcome (`cancelled_before_publication` or `published_before_cancel`).
    pub status: String,
    pub final_outcome: String,
    /// True because the service durably accepted/recorded the cancellation request.
    pub cancel_accepted: bool,
    /// True if the transfer had already published before cancellation arrived.
    pub published: bool,
    pub publication_count: u32,
    pub published_path: Option<String>,
    pub published_sha256: Option<String>,
    /// Always false: cancellation never claims post-publication rollback.
    pub rolled_back: bool,
    /// Always false: cancel acceptance is explicitly not proof of rollback.
    pub rollback_proven: bool,
    pub cancel_effect: String,
    pub idempotent_replay: bool,
}

/// Response payload for `transfer-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStatusResponse {
    pub visibility_state: VisibilityState,
    pub service_reachable: bool,
    pub caller: String,
    pub daemon_status: String,
    pub transfers: Vec<TransferStatusView>,
    pub active_count: usize,
    pub total_visible: usize,
    pub hidden_entries_present: bool,
}

/// Response payload for `inbox list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxListResponse {
    pub visibility_state: VisibilityState,
    pub service_reachable: bool,
    pub caller: String,
    pub transfers: Vec<String>,
    pub entries: Vec<InboxEntryView>,
    pub count: usize,
    pub hidden_entries_present: bool,
}

/// Response payload for `inbox accept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxAcceptResponse {
    pub transfer_id: String,
    pub transaction_id: String,
    pub destination: String,
    pub sha256_hex: String,
    pub bytes_total: u64,
    pub publication_count: u32,
    pub status: String,
    pub idempotent_replay: bool,
}

/// Response payload for `inbox reject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxRejectResponse {
    pub transfer_id: String,
    pub transaction_id: String,
    pub reason: String,
    pub status: String,
    pub idempotent_replay: bool,
}

/// Response payload for `inbox clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxClearResponse {
    pub transaction_id: String,
    pub cleared_count: usize,
    pub cleared_transfer_ids: Vec<String>,
    pub remaining_visible_count: usize,
    pub idempotent_replay: bool,
}

/// Response payload for `stage_inbox_entry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageInboxEntryResponse {
    pub transfer_id: String,
    pub state: String,
    pub deduplicated: bool,
    pub sha256_hex: String,
    pub expires_at_epoch_secs: u64,
}

/// Control-plane response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControlResponse {
    TransferOperation(TransferOperationResponse),
    Cancel(CancelResponse),
    TransferStatus(TransferStatusResponse),
    InboxList(InboxListResponse),
    InboxAccept(InboxAcceptResponse),
    InboxReject(InboxRejectResponse),
    InboxClear(InboxClearResponse),
    StageInboxEntry(StageInboxEntryResponse),
    Error(TransferServiceError),
}

impl ControlResponse {
    fn with_idempotent_replay(mut self) -> Self {
        match &mut self {
            Self::TransferOperation(r) => r.idempotent_replay = true,
            Self::Cancel(r) => r.idempotent_replay = true,
            Self::InboxAccept(r) => r.idempotent_replay = true,
            Self::InboxReject(r) => r.idempotent_replay = true,
            Self::InboxClear(r) => r.idempotent_replay = true,
            Self::TransferStatus(_)
            | Self::InboxList(_)
            | Self::StageInboxEntry(_)
            | Self::Error(_) => {}
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthenticatedControlEnvelope {
    protocol_version: u32,
    caller_id: String,
    transaction_id: String,
    payload_json: String,
    auth_mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTransactionOutcome {
    request_fingerprint: String,
    recorded_at_epoch_secs: u64,
    response: ControlResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
enum DataFrame {
    Hello {
        protocol_version: u32,
        caller_id: String,
        transfer_id: String,
        recipient: String,
        file_name: String,
        total_bytes: u64,
        expected_sha256: String,
        chunk_size: usize,
        expires_at_epoch_secs: Option<u64>,
        force_restart: bool,
        auth_mac_hex: String,
    },
    HelloAck {
        resume_offset: u64,
        verified_prefix_sha256: String,
        already_published: bool,
        already_cancelled: bool,
        publication_count: u32,
        published_path: Option<String>,
        published_sha256: Option<String>,
    },
    Chunk {
        transfer_id: String,
        offset: u64,
        data: Vec<u8>,
        chunk_sha256: String,
    },
    ChunkAck {
        transfer_id: String,
        bytes_checkpointed: u64,
        chunks_checkpointed: u64,
        verified_prefix_sha256: String,
    },
    Finish {
        transfer_id: String,
    },
    Committed {
        transfer_id: String,
        published_path: String,
        published_sha256: String,
        publication_count: u32,
    },
    Cancelled {
        transfer_id: String,
        reason: String,
    },
    Error {
        error: TransferServiceError,
    },
}

/// Compute RFC 2104 HMAC-SHA256 as lowercase hex without extra crate dependencies.
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

fn ct_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn compute_control_mac(
    secret: &str,
    caller_id: &str,
    transaction_id: &str,
    payload_json: &str,
) -> String {
    let mut msg = Vec::with_capacity(
        CONTROL_AUTH_DOMAIN.len() + caller_id.len() + transaction_id.len() + payload_json.len() + 3,
    );
    msg.extend_from_slice(CONTROL_AUTH_DOMAIN);
    msg.extend_from_slice(caller_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(transaction_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload_json.as_bytes());
    hmac_sha256_hex(secret.as_bytes(), &msg)
}

fn compute_data_hello_mac(
    secret: &str,
    caller_id: &str,
    transfer_id: &str,
    recipient: &str,
    file_name: &str,
    total_bytes: u64,
    expected_sha256: &str,
) -> String {
    let payload = format!(
        "{caller_id}\0{transfer_id}\0{recipient}\0{file_name}\0{total_bytes}\0{expected_sha256}"
    );
    let mut msg = Vec::with_capacity(DATA_AUTH_DOMAIN.len() + payload.len());
    msg.extend_from_slice(DATA_AUTH_DOMAIN);
    msg.extend_from_slice(payload.as_bytes());
    hmac_sha256_hex(secret.as_bytes(), &msg)
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hash_file_prefix_hex(path: &Path, byte_limit: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut remaining = byte_limit;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "file {} ended before expected {byte_limit} bytes",
                    path.display()
                ),
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_entire_file_hex(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn validate_safe_id(value: &str, field: &str) -> Result<(), TransferServiceError> {
    if value.is_empty() || value.len() > 128 {
        return Err(TransferServiceError::InvalidArgument {
            detail: format!("{field} must be 1..=128 bytes"),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || value == "."
        || value == ".."
        || value.contains("..")
    {
        return Err(TransferServiceError::InvalidArgument {
            detail: format!("{field} contains disallowed characters: '{value}'"),
        });
    }
    Ok(())
}

fn validate_safe_filename(name: &str) -> Result<(), TransferServiceError> {
    if name.is_empty() || name.len() > 255 || name.contains('\0') || name == "." || name == ".." {
        return Err(TransferServiceError::InvalidArgument {
            detail: format!("unsafe filename '{name}'"),
        });
    }
    let path = Path::new(name);
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(TransferServiceError::InvalidArgument {
            detail: format!("filename must be a single normal component: '{name}'"),
        }),
    }
}

fn validate_no_parent_traversal(path: &Path) -> Result<(), TransferServiceError> {
    if path.as_os_str().is_empty() {
        return Err(TransferServiceError::InvalidArgument {
            detail: "destination path cannot be empty".to_string(),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(TransferServiceError::InvalidArgument {
                detail: format!(
                    "destination path must not contain '..': {}",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), TransferServiceError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| TransferServiceError::Internal {
        detail: format!("serialize {}: {err}", path.display()),
    })?;
    atomic_write_bytes(path, &bytes).map_err(|err| TransferServiceError::Internal {
        detail: format!("write {}: {err}", path.display()),
    })
}

fn atomic_copy_verified(
    src: &Path,
    dst: &Path,
    expected_sha256: &str,
    transfer_id: &str,
) -> Result<u64, TransferServiceError> {
    let (size, actual_sha) = hash_entire_file_hex(src).map_err(|err| {
        TransferServiceError::IntegrityFailed {
            transfer_id: transfer_id.to_string(),
            detail: format!("failed to read staged file {}: {err}", src.display()),
        }
    })?;
    if !ct_eq_bytes(actual_sha.as_bytes(), expected_sha256.as_bytes()) {
        return Err(TransferServiceError::IntegrityFailed {
            transfer_id: transfer_id.to_string(),
            detail: format!(
                "staged file SHA-256 mismatch: expected {expected_sha256}, observed {actual_sha}"
            ),
        });
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|err| TransferServiceError::Internal {
            detail: format!("create parent dir {}: {err}", parent.display()),
        })?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = dst.with_file_name(format!(".{file_name}.pub.{}.{seq}", std::process::id()));
    {
        let mut reader = File::open(src).map_err(|err| TransferServiceError::Internal {
            detail: format!("open {}: {err}", src.display()),
        })?;
        let mut writer = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| TransferServiceError::Internal {
                detail: format!("create temp publish file {}: {err}", tmp_path.display()),
            })?;
        io::copy(&mut reader, &mut writer).map_err(|err| TransferServiceError::Internal {
            detail: format!("copy to {}: {err}", tmp_path.display()),
        })?;
        writer
            .sync_all()
            .map_err(|err| TransferServiceError::Internal {
                detail: format!("sync {}: {err}", tmp_path.display()),
            })?;
    }
    fs::rename(&tmp_path, dst).map_err(|err| TransferServiceError::Internal {
        detail: format!("publish rename to {}: {err}", dst.display()),
    })?;
    if let Some(parent) = dst.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(size)
}

fn write_framed_json<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {} bytes", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

fn read_framed_json<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if len == 0 || len > MAX_WIRE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid wire frame length {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

struct DurableServiceState {
    data_dir: PathBuf,
    callers: BTreeMap<String, CallerCredential>,
    chunk_size: usize,
    default_inbox_ttl_secs: u64,
    staged_inbox: bool,
    clock_override_secs: Option<u64>,
    transfers: BTreeMap<String, TransferRecord>,
    inbox: BTreeMap<String, InboxEntryRecord>,
    transactions: BTreeMap<String, StoredTransactionOutcome>,
    drop_next_reply_txs: BTreeSet<String>,
}

impl DurableServiceState {
    fn state_dir(&self) -> PathBuf {
        self.data_dir.join("state")
    }

    fn transfers_dir(&self) -> PathBuf {
        self.state_dir().join("transfers")
    }

    fn inbox_state_dir(&self) -> PathBuf {
        self.state_dir().join("inbox")
    }

    fn transactions_path(&self) -> PathBuf {
        self.state_dir().join("transactions.json")
    }

    fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("staging")
    }

    fn inbox_staged_root(&self) -> PathBuf {
        self.data_dir.join("inbox").join("staged")
    }

    fn inbox_accepted_root(&self) -> PathBuf {
        self.data_dir.join("inbox").join("accepted")
    }

    fn published_root(&self) -> PathBuf {
        self.data_dir.join("published")
    }

    fn transfer_record_path(&self, transfer_id: &str) -> PathBuf {
        self.transfers_dir().join(format!("{transfer_id}.json"))
    }

    fn inbox_record_path(&self, transfer_id: &str) -> PathBuf {
        self.inbox_state_dir().join(format!("{transfer_id}.json"))
    }

    fn now_epoch_secs(&self) -> u64 {
        self.clock_override_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }

    fn load_or_init(config: &TransferServiceConfig) -> Result<Self, TransferServiceError> {
        let mut state = Self {
            data_dir: config.data_dir.clone(),
            callers: config.callers.clone(),
            chunk_size: config.chunk_size.max(1024),
            default_inbox_ttl_secs: config.default_inbox_ttl_secs.max(1),
            staged_inbox: config.staged_inbox,
            clock_override_secs: config.initial_clock_override_secs,
            transfers: BTreeMap::new(),
            inbox: BTreeMap::new(),
            transactions: BTreeMap::new(),
            drop_next_reply_txs: BTreeSet::new(),
        };

        for dir in [
            state.state_dir(),
            state.transfers_dir(),
            state.inbox_state_dir(),
            state.staging_dir(),
            state.inbox_staged_root(),
            state.inbox_accepted_root(),
            state.published_root(),
        ] {
            fs::create_dir_all(&dir).map_err(|err| TransferServiceError::Internal {
                detail: format!("create directory {}: {err}", dir.display()),
            })?;
        }

        // Reload durable transfer records and re-verify staged prefixes on restart.
        for entry in fs::read_dir(state.transfers_dir()).map_err(|err| {
            TransferServiceError::Internal {
                detail: format!("read transfers state dir: {err}"),
            }
        })? {
            let entry = entry.map_err(|err| TransferServiceError::Internal {
                detail: format!("read transfers dir entry: {err}"),
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|err| TransferServiceError::Internal {
                detail: format!("read {}: {err}", path.display()),
            })?;
            let mut record: TransferRecord = serde_json::from_slice(&raw).map_err(|err| {
                TransferServiceError::IntegrityFailed {
                    transfer_id: path.display().to_string(),
                    detail: format!("corrupt durable transfer checkpoint: {err}"),
                }
            })?;

            // Any in-flight transfer recovered across restart becomes Checkpointed
            // after verifying its staged prefix against bytes_checkpointed.
            if record.state == TransferLifecycleState::InProgress {
                record.state = TransferLifecycleState::Checkpointed;
            }
            if record.direction == TransferDirection::Receive
                && record.state == TransferLifecycleState::Checkpointed
                && let Some(staging_path) = &record.staging_path
                && staging_path.exists()
            {
                let meta = fs::metadata(staging_path).map_err(|err| {
                    TransferServiceError::IntegrityFailed {
                        transfer_id: record.transfer_id.clone(),
                        detail: format!("stat staging file: {err}"),
                    }
                })?;
                if meta.len() > record.bytes_checkpointed {
                    // Truncate uncheckpointed partial tail cleanly to verified boundary.
                    let file = OpenOptions::new().write(true).open(staging_path).map_err(
                        |err| TransferServiceError::IntegrityFailed {
                            transfer_id: record.transfer_id.clone(),
                            detail: format!("open staging for tail truncation: {err}"),
                        },
                    )?;
                    file.set_len(record.bytes_checkpointed).map_err(|err| {
                        TransferServiceError::IntegrityFailed {
                            transfer_id: record.transfer_id.clone(),
                            detail: format!("truncate uncheckpointed tail: {err}"),
                        }
                    })?;
                    let _ = file.sync_all();
                }
                if record.bytes_checkpointed > 0 {
                    let prefix_hash =
                        hash_file_prefix_hex(staging_path, record.bytes_checkpointed).map_err(
                            |err| TransferServiceError::IntegrityFailed {
                                transfer_id: record.transfer_id.clone(),
                                detail: format!("verify checkpoint prefix on restart: {err}"),
                            },
                        )?;
                    if !ct_eq_bytes(
                        prefix_hash.as_bytes(),
                        record.verified_prefix_sha256.as_bytes(),
                    ) {
                        record.state = TransferLifecycleState::Failed;
                        record.failure_detail = Some(format!(
                            "staging prefix mismatch on recovery: expected {}, observed {prefix_hash}",
                            record.verified_prefix_sha256
                        ));
                    }
                }
            }
            state.persist_transfer(&record)?;
            state.transfers.insert(record.transfer_id.clone(), record);
        }

        // Reload durable inbox entries.
        for entry in fs::read_dir(state.inbox_state_dir()).map_err(|err| {
            TransferServiceError::Internal {
                detail: format!("read inbox state dir: {err}"),
            }
        })? {
            let entry = entry.map_err(|err| TransferServiceError::Internal {
                detail: format!("read inbox dir entry: {err}"),
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|err| TransferServiceError::Internal {
                detail: format!("read {}: {err}", path.display()),
            })?;
            let record: InboxEntryRecord = serde_json::from_slice(&raw).map_err(|err| {
                TransferServiceError::IntegrityFailed {
                    transfer_id: path.display().to_string(),
                    detail: format!("corrupt durable inbox record: {err}"),
                }
            })?;
            state.inbox.insert(record.transfer_id.clone(), record);
        }

        // Reload durable transaction idempotency ledger.
        let tx_path = state.transactions_path();
        if tx_path.exists() {
            let raw = fs::read(&tx_path).map_err(|err| TransferServiceError::Internal {
                detail: format!("read transactions ledger: {err}"),
            })?;
            state.transactions = serde_json::from_slice(&raw).map_err(|err| {
                TransferServiceError::IntegrityFailed {
                    transfer_id: "transactions.json".to_string(),
                    detail: format!("corrupt transactions ledger: {err}"),
                }
            })?;
        }

        state.refresh_inbox_expirations()?;
        Ok(state)
    }

    fn persist_transfer(&self, record: &TransferRecord) -> Result<(), TransferServiceError> {
        atomic_write_json(&self.transfer_record_path(&record.transfer_id), record)
    }

    fn persist_inbox_entry(&self, entry: &InboxEntryRecord) -> Result<(), TransferServiceError> {
        atomic_write_json(&self.inbox_record_path(&entry.transfer_id), entry)
    }

    fn persist_transactions(&self) -> Result<(), TransferServiceError> {
        atomic_write_json(&self.transactions_path(), &self.transactions)
    }

    fn refresh_inbox_expirations(&mut self) -> Result<(), TransferServiceError> {
        let now = self.now_epoch_secs();
        let mut updated = Vec::new();
        for entry in self.inbox.values_mut() {
            if entry.state == InboxEntryState::Pending && now >= entry.expires_at_epoch_secs {
                entry.state = InboxEntryState::Expired;
                entry.updated_at_epoch_secs = now;
                updated.push(entry.clone());
            }
        }
        for entry in &updated {
            self.persist_inbox_entry(entry)?;
        }
        Ok(())
    }

    fn authenticate_control(
        &self,
        env: &AuthenticatedControlEnvelope,
    ) -> Result<CallerCredential, TransferServiceError> {
        if env.protocol_version != TRANSFER_SERVICE_PROTOCOL_VERSION {
            return Err(TransferServiceError::InvalidArgument {
                detail: format!(
                    "unsupported protocol version {}, expected {TRANSFER_SERVICE_PROTOCOL_VERSION}",
                    env.protocol_version
                ),
            });
        }
        let caller = self.callers.get(&env.caller_id).ok_or_else(|| {
            TransferServiceError::Unauthenticated {
                detail: "unknown caller identity".to_string(),
            }
        })?;
        let expected_mac = compute_control_mac(
            &caller.secret,
            &env.caller_id,
            &env.transaction_id,
            &env.payload_json,
        );
        if !ct_eq_bytes(env.auth_mac_hex.as_bytes(), expected_mac.as_bytes()) {
            return Err(TransferServiceError::Unauthenticated {
                detail: "invalid request authentication MAC".to_string(),
            });
        }
        Ok(caller.clone())
    }

    fn tx_key(caller_id: &str, transaction_id: &str) -> String {
        format!("{caller_id}:{transaction_id}")
    }

    fn lookup_transaction(
        &self,
        caller_id: &str,
        transaction_id: &str,
        fingerprint: &str,
    ) -> Result<Option<ControlResponse>, TransferServiceError> {
        let key = Self::tx_key(caller_id, transaction_id);
        let Some(stored) = self.transactions.get(&key) else {
            return Ok(None);
        };
        if stored.request_fingerprint != fingerprint {
            return Err(TransferServiceError::DuplicateConflict {
                transfer_id: transaction_id.to_string(),
                detail: format!(
                    "transaction_id '{transaction_id}' was already committed for a different request"
                ),
            });
        }
        Ok(Some(stored.response.clone().with_idempotent_replay()))
    }

    fn record_transaction(
        &mut self,
        caller_id: &str,
        transaction_id: &str,
        fingerprint: String,
        response: &ControlResponse,
    ) -> Result<(), TransferServiceError> {
        let key = Self::tx_key(caller_id, transaction_id);
        self.transactions.insert(
            key,
            StoredTransactionOutcome {
                request_fingerprint: fingerprint,
                recorded_at_epoch_secs: self.now_epoch_secs(),
                response: response.clone(),
            },
        );
        self.persist_transactions()
    }
}

/// Handle to a live running [`AtpTransferService`] with bound control and data addresses.
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::transfer_service).
pub struct AtpTransferService {
    control_addr: SocketAddr,
    data_addr: SocketAddr,
    state: Arc<Mutex<DurableServiceState>>,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<Mutex<ActiveConnections>>,
    control_thread: Option<JoinHandle<()>>,
    data_thread: Option<JoinHandle<()>>,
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

impl fmt::Debug for AtpTransferService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpTransferService")
            .field("control_addr", &self.control_addr)
            .field("data_addr", &self.data_addr)
            .finish()
    }
}

impl AtpTransferService {
    /// Start a live authenticated durable transfer & inbox service.
    ///
    /// Loads and verifies existing durable state under `config.data_dir` before
    /// accepting connections on `control_listen` and `data_listen`.
    pub fn start(config: TransferServiceConfig) -> Result<Self, TransferServiceError> {
        let state = Arc::new(Mutex::new(DurableServiceState::load_or_init(&config)?));

        let control_listener =
            TcpListener::bind(config.control_listen).map_err(|err| {
                TransferServiceError::Internal {
                    detail: format!(
                        "bind control listener {}: {err}",
                        config.control_listen
                    ),
                }
            })?;
        control_listener.set_nonblocking(true).map_err(|err| {
            TransferServiceError::Internal {
                detail: format!("set control listener nonblocking: {err}"),
            }
        })?;
        let control_addr =
            control_listener
                .local_addr()
                .map_err(|err| TransferServiceError::Internal {
                    detail: format!("control local_addr: {err}"),
                })?;

        let data_listener = TcpListener::bind(config.data_listen).map_err(|err| {
            TransferServiceError::Internal {
                detail: format!("bind data listener {}: {err}", config.data_listen),
            }
        })?;
        data_listener
            .set_nonblocking(true)
            .map_err(|err| TransferServiceError::Internal {
                detail: format!("set data listener nonblocking: {err}"),
            })?;
        let data_addr =
            data_listener
                .local_addr()
                .map_err(|err| TransferServiceError::Internal {
                    detail: format!("data local_addr: {err}"),
                })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(Mutex::new(ActiveConnections::new()));

        let ctrl_state = Arc::clone(&state);
        let ctrl_shutdown = Arc::clone(&shutdown);
        let ctrl_active = Arc::clone(&active_conns);
        let control_thread = thread::Builder::new()
            .name("asupersync-atp-ctrl-svc".to_string())
            .spawn(move || {
                run_control_accept_loop(
                    control_listener,
                    ctrl_state,
                    ctrl_shutdown,
                    ctrl_active,
                );
            })
            .map_err(|err| TransferServiceError::Internal {
                detail: format!("spawn control loop: {err}"),
            })?;

        let data_state = Arc::clone(&state);
        let data_shutdown = Arc::clone(&shutdown);
        let data_active = Arc::clone(&active_conns);
        let data_thread = thread::Builder::new()
            .name("asupersync-atp-data-svc".to_string())
            .spawn(move || {
                run_data_accept_loop(data_listener, data_state, data_shutdown, data_active);
            })
            .map_err(|err| TransferServiceError::Internal {
                detail: format!("spawn data loop: {err}"),
            })?;

        Ok(Self {
            control_addr,
            data_addr,
            state,
            shutdown,
            active_conns,
            control_thread: Some(control_thread),
            data_thread: Some(data_thread),
        })
    }

    /// Bound authenticated control-plane address.
    #[must_use]
    pub const fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Bound authenticated data-plane address.
    #[must_use]
    pub const fn data_addr(&self) -> SocketAddr {
        self.data_addr
    }

    /// Set a deterministic service clock override (seconds since Unix epoch).
    pub fn set_clock_override(&self, epoch_secs: Option<u64>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clock_override_secs = epoch_secs;
        let _ = guard.refresh_inbox_expirations();
    }

    /// Inject a deterministic lost reply: the next control call carrying
    /// `transaction_id` will durably commit its state & transaction outcome,
    /// then drop the TCP connection *before* writing response bytes.
    pub fn inject_drop_next_reply(&self, transaction_id: impl Into<String>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drop_next_reply_txs.insert(transaction_id.into());
    }

    /// Read a snapshot of a durable transfer record directly for diagnostics/tests.
    #[must_use]
    pub fn inspect_transfer(&self, transfer_id: &str) -> Option<TransferRecord> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.transfers.get(transfer_id).cloned()
    }

    /// Read a snapshot of a durable inbox entry directly for diagnostics/tests.
    #[must_use]
    pub fn inspect_inbox_entry(&self, transfer_id: &str) -> Option<InboxEntryRecord> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inbox.get(transfer_id).cloned()
    }

    /// Gracefully stop both control and data accept loops and wait for exit.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        {
            let mut active = self
                .active_conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.close_and_shutdown_streams();
        }
        let _ = TcpStream::connect_timeout(&self.control_addr, Duration::from_millis(50));
        let _ = TcpStream::connect_timeout(&self.data_addr, Duration::from_millis(50));
        if let Some(handle) = self.control_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.data_thread.take() {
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
}

impl Drop for AtpTransferService {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_control_accept_loop(
    listener: TcpListener,
    state: Arc<Mutex<DurableServiceState>>,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<Mutex<ActiveConnections>>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let conn_id = {
                    let mut active = active_conns
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    active.register_stream(&stream)
                };
                let Some(id) = conn_id else {
                    break;
                };
                let _guard = ActiveStreamGuard {
                    active: Arc::clone(&active_conns),
                    id,
                };
                handle_control_connection(stream, &state);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn run_data_accept_loop(
    listener: TcpListener,
    state: Arc<Mutex<DurableServiceState>>,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<Mutex<ActiveConnections>>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                let mut active = active_conns
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(id) = active.register_stream(&stream) else {
                    break;
                };
                let state = Arc::clone(&state);
                let guard = ActiveStreamGuard {
                    active: Arc::clone(&active_conns),
                    id,
                };
                match thread::Builder::new()
                    .name("asupersync-atp-data-conn".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        handle_data_connection(stream, peer, &state);
                    }) {
                    Ok(handle) => active.push_handle(handle),
                    Err(_) => active.remove_stream(id),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn handle_control_connection(mut stream: TcpStream, state: &Arc<Mutex<DurableServiceState>>) {
    let envelope: AuthenticatedControlEnvelope = match read_framed_json(&mut stream) {
        Ok(env) => env,
        Err(err) => {
            let _ = write_framed_json(
                &mut stream,
                &ControlResponse::Error(TransferServiceError::InvalidArgument {
                    detail: format!("malformed control request: {err}"),
                }),
            );
            return;
        }
    };

    let (caller, request) = {
        let guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let caller = match guard.authenticate_control(&envelope) {
            Ok(c) => c,
            Err(err) => {
                let _ = write_framed_json(&mut stream, &ControlResponse::Error(err));
                return;
            }
        };
        let request: ControlRequest = match serde_json::from_str(&envelope.payload_json) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_framed_json(
                    &mut stream,
                    &ControlResponse::Error(TransferServiceError::InvalidArgument {
                        detail: format!("invalid control payload JSON: {err}"),
                    }),
                );
                return;
            }
        };
        (caller, request)
    };

    let response = dispatch_control_request(
        state,
        &caller,
        &envelope.transaction_id,
        &envelope.payload_json,
        request,
    );

    // Deterministic lost-reply test hook: state and transaction ledger are already
    // durably persisted on disk; dropping the socket here models a network cut right
    // after durable commit and before the client receives its reply.
    let drop_reply = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drop_next_reply_txs.remove(&envelope.transaction_id)
    };
    if drop_reply {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }

    let _ = write_framed_json(&mut stream, &response);
}

fn dispatch_control_request(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    payload_fingerprint: &str,
    request: ControlRequest,
) -> ControlResponse {
    if let Err(err) = validate_safe_id(transaction_id, "transaction_id") {
        return ControlResponse::Error(err);
    }

    match request {
        ControlRequest::StartTransfer(req) => {
            handle_start_transfer(state, caller, transaction_id, payload_fingerprint, req)
        }
        ControlRequest::Resume {
            transfer_id,
            force,
            verbose: _,
            remote_data_addr,
        } => handle_resume(
            state,
            caller,
            transaction_id,
            payload_fingerprint,
            &transfer_id,
            force,
            remote_data_addr,
        ),
        ControlRequest::Cancel {
            transfer_id,
            reason,
            force,
        } => handle_cancel(
            state,
            caller,
            transaction_id,
            payload_fingerprint,
            &transfer_id,
            &reason,
            force,
        ),
        ControlRequest::TransferStatus {
            transfer_id,
            explain: _,
        } => handle_transfer_status(state, caller, transfer_id.as_deref()),
        ControlRequest::InboxList => handle_inbox_list(state, caller),
        ControlRequest::InboxAccept {
            transfer_id,
            destination,
        } => handle_inbox_accept(
            state,
            caller,
            transaction_id,
            payload_fingerprint,
            &transfer_id,
            destination,
        ),
        ControlRequest::InboxReject {
            transfer_id,
            reason,
        } => handle_inbox_reject(
            state,
            caller,
            transaction_id,
            payload_fingerprint,
            &transfer_id,
            reason,
        ),
        ControlRequest::InboxClear => {
            handle_inbox_clear(state, caller, transaction_id, payload_fingerprint)
        }
        ControlRequest::StageInboxEntry(req) => {
            handle_stage_inbox_entry(state, caller, transaction_id, payload_fingerprint, req)
        }
    }
}

fn handle_start_transfer(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    req: StartTransferRequest,
) -> ControlResponse {
    if !caller.has_scope(CallerScope::TransferOwner) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller lacks transfer_owner scope".to_string(),
        });
    }
    if let Err(err) = validate_safe_id(&req.transfer_id, "transfer_id") {
        return ControlResponse::Error(err);
    }
    if !req.source_path.is_file() {
        return ControlResponse::Error(TransferServiceError::InvalidArgument {
            detail: format!("source file does not exist: {}", req.source_path.display()),
        });
    }
    let file_name = match req.source_path.file_name().and_then(|n| n.to_str()) {
        Some(name) => name.to_string(),
        None => {
            return ControlResponse::Error(TransferServiceError::InvalidArgument {
                detail: "source path has no valid UTF-8 filename".to_string(),
            });
        }
    };
    if let Err(err) = validate_safe_filename(&file_name) {
        return ControlResponse::Error(err);
    }

    let (total_bytes, expected_sha256) = match hash_entire_file_hex(&req.source_path) {
        Ok(pair) => pair,
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::Internal {
                detail: format!("hash source file: {err}"),
            });
        }
    };

    let (record, secret) = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
            Ok(Some(replay)) => return replay,
            Ok(None) => {}
            Err(err) => return ControlResponse::Error(err),
        }

        if let Some(existing) = guard.transfers.get(&req.transfer_id) {
            if !existing.visible_to(caller) {
                return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
                    visibility_state: VisibilityState::Hidden,
                    detail: "transfer_id is owned by another caller".to_string(),
                });
            }
            if existing.expected_sha256 != expected_sha256 {
                return ControlResponse::Error(TransferServiceError::DuplicateConflict {
                    transfer_id: req.transfer_id,
                    detail: "transfer_id already exists with a different content SHA-256"
                        .to_string(),
                });
            }
            (existing.clone(), caller.secret.clone())
        } else {
            let now = guard.now_epoch_secs();
            let chunk_size = req.chunk_size.unwrap_or(guard.chunk_size).max(1024);
            let record = TransferRecord {
                transfer_id: req.transfer_id.clone(),
                owner: caller.caller_id.clone(),
                recipient: req.recipient.clone(),
                direction: TransferDirection::Send,
                source_path: Some(req.source_path.clone()),
                remote_data_addr: Some(req.remote_data_addr.clone()),
                remote_caller_id: Some(caller.caller_id.clone()),
                file_name,
                total_bytes,
                expected_sha256,
                chunk_size,
                bytes_checkpointed: 0,
                chunks_checkpointed: 0,
                verified_prefix_sha256: sha256_bytes_hex(&[]),
                staging_path: None,
                published_path: None,
                published_sha256: None,
                publication_count: 0,
                state: TransferLifecycleState::InProgress,
                cancel_requested: false,
                cancel_reason: None,
                cancel_recorded_after_publication: false,
                rolled_back: false,
                rollback_proven: false,
                resumed_from_bytes: None,
                resume_count: 0,
                created_at_epoch_secs: now,
                updated_at_epoch_secs: now,
                expires_at_epoch_secs: req.expires_at_epoch_secs,
                failure_detail: None,
            };
            if let Err(err) = guard.persist_transfer(&record) {
                return ControlResponse::Error(err);
            }
            guard.transfers.insert(record.transfer_id.clone(), record.clone());
            (record, caller.secret.clone())
        }
    };

    let response = execute_sender_transfer_attempt(
        state,
        &record,
        &secret,
        transaction_id,
        false,
        req.stop_after_chunks,
    );

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !matches!(response, ControlResponse::Error(TransferServiceError::Unavailable { .. })) {
        let _ = guard.record_transaction(
            &caller.caller_id,
            transaction_id,
            fingerprint.to_string(),
            &response,
        );
    }
    response
}

fn handle_resume(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    transfer_id: &str,
    force: bool,
    remote_data_addr_override: Option<String>,
) -> ControlResponse {
    if !caller.has_scope(CallerScope::TransferOwner) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller lacks transfer_owner scope".to_string(),
        });
    }
    if let Err(err) = validate_safe_id(transfer_id, "transfer_id") {
        return ControlResponse::Error(err);
    }

    let (record, secret) = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
            Ok(Some(replay)) => return replay,
            Ok(None) => {}
            Err(err) => return ControlResponse::Error(err),
        }

        let Some(existing) = guard.transfers.get(transfer_id).cloned() else {
            return ControlResponse::Error(TransferServiceError::NotFound {
                transfer_id: transfer_id.to_string(),
                detail: "no durable transfer checkpoint found for this ID".to_string(),
            });
        };

        if !existing.visible_to(caller) {
            return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
                visibility_state: VisibilityState::Hidden,
                detail: "transfer belongs to another caller".to_string(),
            });
        }

        // Idempotent: resuming an already-published transfer NEVER publishes a second time.
        if existing.state == TransferLifecycleState::Published {
            let response = ControlResponse::TransferOperation(TransferOperationResponse {
                transfer_id: existing.transfer_id.clone(),
                transaction_id: transaction_id.to_string(),
                status: "already_published".to_string(),
                outcome: existing.outcome_label().to_string(),
                resumed_from_bytes: existing
                    .resumed_from_bytes
                    .unwrap_or(existing.bytes_checkpointed),
                bytes_transferred_this_attempt: 0,
                bytes_checkpointed: existing.bytes_checkpointed,
                total_bytes: existing.total_bytes,
                chunks_checkpointed: existing.chunks_checkpointed,
                expected_sha256: existing.expected_sha256.clone(),
                published: true,
                publication_count: existing.publication_count,
                published_path: existing
                    .published_path
                    .as_ref()
                    .map(|p| p.display().to_string()),
                force,
                idempotent_replay: false,
            });
            if let Err(err) = guard.record_transaction(
                &caller.caller_id,
                transaction_id,
                fingerprint.to_string(),
                &response,
            ) {
                return ControlResponse::Error(err);
            }
            return response;
        }

        if existing.state == TransferLifecycleState::CancelledBeforePublication {
            let response = ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: transfer_id.to_string(),
                current_state: existing.state.as_str().to_string(),
                detail: "cannot resume a transfer that was cancelled before publication"
                    .to_string(),
            });
            let _ = guard.record_transaction(
                &caller.caller_id,
                transaction_id,
                fingerprint.to_string(),
                &response,
            );
            return response;
        }

        if existing.direction != TransferDirection::Send {
            return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: transfer_id.to_string(),
                current_state: existing.state.as_str().to_string(),
                detail: "resume must be invoked against the sender transfer service holding the source file"
                    .to_string(),
            });
        }

        let mut updated = existing;
        if let Some(addr) = remote_data_addr_override {
            updated.remote_data_addr = Some(addr);
        }
        updated.resume_count = updated.resume_count.saturating_add(1);
        updated.updated_at_epoch_secs = guard.now_epoch_secs();
        if let Err(err) = guard.persist_transfer(&updated) {
            return ControlResponse::Error(err);
        }
        guard.transfers.insert(updated.transfer_id.clone(), updated.clone());

        let owner_secret = guard
            .callers
            .get(&updated.owner)
            .map_or_else(|| caller.secret.clone(), |c| c.secret.clone());
        (updated, owner_secret)
    };

    let response = execute_sender_transfer_attempt(
        state,
        &record,
        &secret,
        transaction_id,
        force,
        None,
    );

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !matches!(response, ControlResponse::Error(TransferServiceError::Unavailable { .. })) {
        let _ = guard.record_transaction(
            &caller.caller_id,
            transaction_id,
            fingerprint.to_string(),
            &response,
        );
    }
    response
}

fn execute_sender_transfer_attempt(
    state: &Arc<Mutex<DurableServiceState>>,
    initial_record: &TransferRecord,
    secret: &str,
    transaction_id: &str,
    force_restart: bool,
    stop_after_chunks: Option<u64>,
) -> ControlResponse {
    let Some(source_path) = &initial_record.source_path else {
        return ControlResponse::Error(TransferServiceError::InvalidArgument {
            detail: "transfer record has no source_path for sending".to_string(),
        });
    };
    let Some(remote_addr_str) = &initial_record.remote_data_addr else {
        return ControlResponse::Error(TransferServiceError::InvalidArgument {
            detail: "transfer record has no remote_data_addr".to_string(),
        });
    };
    if !source_path.is_file() {
        return ControlResponse::Error(TransferServiceError::IntegrityFailed {
            transfer_id: initial_record.transfer_id.clone(),
            detail: format!("source file missing on resume: {}", source_path.display()),
        });
    }

    // Re-verify source file digest before transmitting so source drift never silently corrupts.
    match hash_entire_file_hex(source_path) {
        Ok((len, sha)) if len == initial_record.total_bytes && sha == initial_record.expected_sha256 => {}
        Ok((len, sha)) => {
            return ControlResponse::Error(TransferServiceError::IntegrityFailed {
                transfer_id: initial_record.transfer_id.clone(),
                detail: format!(
                    "source file changed since transfer start: expected {} bytes ({}), observed {len} bytes ({sha})",
                    initial_record.total_bytes, initial_record.expected_sha256
                ),
            });
        }
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::Internal {
                detail: format!("read source file: {err}"),
            });
        }
    }

    let remote_addr = match remote_addr_str
        .to_socket_addrs()
        .ok()
        .and_then(|mut iter| iter.next())
    {
        Some(addr) => addr,
        None => {
            return ControlResponse::Error(TransferServiceError::Unavailable {
                endpoint: remote_addr_str.clone(),
                detail: "failed to resolve remote data endpoint".to_string(),
            });
        }
    };

    let mut stream = match TcpStream::connect_timeout(&remote_addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::Unavailable {
                endpoint: remote_addr_str.clone(),
                detail: format!("failed to connect to remote data endpoint: {err}"),
            });
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let auth_mac_hex = compute_data_hello_mac(
        secret,
        &initial_record.owner,
        &initial_record.transfer_id,
        &initial_record.recipient,
        &initial_record.file_name,
        initial_record.total_bytes,
        &initial_record.expected_sha256,
    );

    let hello = DataFrame::Hello {
        protocol_version: TRANSFER_SERVICE_PROTOCOL_VERSION,
        caller_id: initial_record.owner.clone(),
        transfer_id: initial_record.transfer_id.clone(),
        recipient: initial_record.recipient.clone(),
        file_name: initial_record.file_name.clone(),
        total_bytes: initial_record.total_bytes,
        expected_sha256: initial_record.expected_sha256.clone(),
        chunk_size: initial_record.chunk_size,
        expires_at_epoch_secs: initial_record.expires_at_epoch_secs,
        force_restart,
        auth_mac_hex,
    };
    if let Err(err) = write_framed_json(&mut stream, &hello) {
        return ControlResponse::Error(TransferServiceError::Unavailable {
            endpoint: remote_addr_str.clone(),
            detail: format!("send DataHello failed: {err}"),
        });
    }

    let ack: DataFrame = match read_framed_json(&mut stream) {
        Ok(frame) => frame,
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::Unavailable {
                endpoint: remote_addr_str.clone(),
                detail: format!("read HelloAck failed: {err}"),
            });
        }
    };

    let (resume_offset, peer_prefix_sha) = match ack {
        DataFrame::HelloAck {
            already_published: true,
            publication_count,
            published_path,
            published_sha256,
            ..
        } => {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = guard.now_epoch_secs();
            if let Some(rec) = guard.transfers.get_mut(&initial_record.transfer_id) {
                rec.state = TransferLifecycleState::Published;
                rec.bytes_checkpointed = rec.total_bytes;
                rec.publication_count = publication_count.max(1);
                rec.published_path = published_path.as_ref().map(PathBuf::from);
                rec.published_sha256 = published_sha256.clone();
                rec.updated_at_epoch_secs = now;
                let snapshot = rec.clone();
                let _ = guard.persist_transfer(&snapshot);
                return ControlResponse::TransferOperation(TransferOperationResponse {
                    transfer_id: snapshot.transfer_id.clone(),
                    transaction_id: transaction_id.to_string(),
                    status: "completed".to_string(),
                    outcome: snapshot.outcome_label().to_string(),
                    resumed_from_bytes: snapshot.bytes_checkpointed,
                    bytes_transferred_this_attempt: 0,
                    bytes_checkpointed: snapshot.bytes_checkpointed,
                    total_bytes: snapshot.total_bytes,
                    chunks_checkpointed: snapshot.chunks_checkpointed,
                    expected_sha256: snapshot.expected_sha256,
                    published: true,
                    publication_count: snapshot.publication_count,
                    published_path,
                    force: force_restart,
                    idempotent_replay: false,
                });
            }
            return ControlResponse::Error(TransferServiceError::Internal {
                detail: "transfer record disappeared during publish sync".to_string(),
            });
        }
        DataFrame::HelloAck {
            already_cancelled: true,
            ..
        } => {
            return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: initial_record.transfer_id.clone(),
                current_state: "cancelled_before_publication".to_string(),
                detail: "remote receiver already cancelled this transfer before publication"
                    .to_string(),
            });
        }
        DataFrame::HelloAck {
            resume_offset,
            verified_prefix_sha256,
            ..
        } => (resume_offset, verified_prefix_sha256),
        DataFrame::Error { error } => return ControlResponse::Error(error),
        other => {
            return ControlResponse::Error(TransferServiceError::Internal {
                detail: format!("unexpected response to DataHello: {other:?}"),
            });
        }
    };

    // Verify our local source prefix matches the receiver's verified checkpoint prefix.
    let local_prefix_sha = if resume_offset == 0 {
        sha256_bytes_hex(&[])
    } else {
        match hash_file_prefix_hex(source_path, resume_offset) {
            Ok(h) => h,
            Err(err) => {
                return ControlResponse::Error(TransferServiceError::IntegrityFailed {
                    transfer_id: initial_record.transfer_id.clone(),
                    detail: format!("verify local prefix at offset {resume_offset}: {err}"),
                });
            }
        }
    };
    if !ct_eq_bytes(local_prefix_sha.as_bytes(), peer_prefix_sha.as_bytes()) {
        return ControlResponse::Error(TransferServiceError::IntegrityFailed {
            transfer_id: initial_record.transfer_id.clone(),
            detail: format!(
                "checkpoint prefix SHA-256 mismatch at byte {resume_offset}: local {local_prefix_sha}, peer {peer_prefix_sha}"
            ),
        });
    }

    let mut source_file = match File::open(source_path) {
        Ok(f) => f,
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::Internal {
                detail: format!("open source file: {err}"),
            });
        }
    };
    if let Err(err) = source_file.seek(SeekFrom::Start(resume_offset)) {
        return ControlResponse::Error(TransferServiceError::Internal {
            detail: format!("seek source file to {resume_offset}: {err}"),
        });
    }

    let mut offset = resume_offset;
    let mut bytes_sent_this_attempt = 0u64;
    let mut chunks_sent_this_attempt = 0u64;
    let mut buf = vec![0u8; initial_record.chunk_size.max(1024)];

    while offset < initial_record.total_bytes {
        // Check local cancellation before sending each chunk.
        {
            let guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rec) = guard.transfers.get(&initial_record.transfer_id)
                && rec.cancel_requested
                && rec.publication_count == 0
            {
                return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                    transfer_id: initial_record.transfer_id.clone(),
                    current_state: "cancelled_before_publication".to_string(),
                    detail: "transfer was cancelled before publication".to_string(),
                });
            }
        }

        let remaining = initial_record.total_bytes - offset;
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = match source_file.read(&mut buf[..want]) {
            Ok(0) => {
                return ControlResponse::Error(TransferServiceError::IntegrityFailed {
                    transfer_id: initial_record.transfer_id.clone(),
                    detail: format!("source file ended prematurely at byte {offset}"),
                });
            }
            Ok(n) => n,
            Err(err) => {
                return ControlResponse::Error(TransferServiceError::Internal {
                    detail: format!("read source chunk at {offset}: {err}"),
                });
            }
        };

        let chunk_data = buf[..n].to_vec();
        let chunk_sha256 = sha256_bytes_hex(&chunk_data);
        let frame = DataFrame::Chunk {
            transfer_id: initial_record.transfer_id.clone(),
            offset,
            data: chunk_data,
            chunk_sha256,
        };
        if let Err(err) = write_framed_json(&mut stream, &frame) {
            return ControlResponse::Error(TransferServiceError::Unavailable {
                endpoint: remote_addr_str.clone(),
                detail: format!("send chunk at offset {offset} failed: {err}"),
            });
        }

        match read_framed_json::<_, DataFrame>(&mut stream) {
            Ok(DataFrame::ChunkAck {
                bytes_checkpointed,
                chunks_checkpointed,
                verified_prefix_sha256,
                ..
            }) => {
                offset = bytes_checkpointed;
                bytes_sent_this_attempt = bytes_sent_this_attempt.saturating_add(n as u64);
                chunks_sent_this_attempt = chunks_sent_this_attempt.saturating_add(1);

                // Durably persist sender checkpoint only after receiver confirms sync_all.
                {
                    let mut guard = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = guard.now_epoch_secs();
                    if let Some(rec) = guard.transfers.get_mut(&initial_record.transfer_id) {
                        rec.bytes_checkpointed = bytes_checkpointed;
                        rec.chunks_checkpointed = chunks_checkpointed;
                        rec.verified_prefix_sha256 = verified_prefix_sha256;
                        rec.resumed_from_bytes = Some(resume_offset);
                        rec.updated_at_epoch_secs = now;
                        let snapshot = rec.clone();
                        if let Err(err) = guard.persist_transfer(&snapshot) {
                            return ControlResponse::Error(err);
                        }
                    }
                }

                if stop_after_chunks.is_some_and(|limit| chunks_sent_this_attempt >= limit)
                    && offset < initial_record.total_bytes
                {
                    // Simulate real mid-transfer network interruption right after a verified checkpoint.
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    let mut guard = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = guard.now_epoch_secs();
                    if let Some(rec) = guard.transfers.get_mut(&initial_record.transfer_id) {
                        rec.state = TransferLifecycleState::Checkpointed;
                        rec.updated_at_epoch_secs = now;
                        let snapshot = rec.clone();
                        let _ = guard.persist_transfer(&snapshot);
                        return ControlResponse::TransferOperation(TransferOperationResponse {
                            transfer_id: snapshot.transfer_id.clone(),
                            transaction_id: transaction_id.to_string(),
                            status: "interrupted_checkpointed".to_string(),
                            outcome: snapshot.outcome_label().to_string(),
                            resumed_from_bytes: resume_offset,
                            bytes_transferred_this_attempt: bytes_sent_this_attempt,
                            bytes_checkpointed: snapshot.bytes_checkpointed,
                            total_bytes: snapshot.total_bytes,
                            chunks_checkpointed: snapshot.chunks_checkpointed,
                            expected_sha256: snapshot.expected_sha256,
                            published: false,
                            publication_count: 0,
                            published_path: None,
                            force: force_restart,
                            idempotent_replay: false,
                        });
                    }
                }
            }
            Ok(DataFrame::Cancelled { reason, .. }) => {
                let mut guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = guard.now_epoch_secs();
                if let Some(rec) = guard.transfers.get_mut(&initial_record.transfer_id) {
                    rec.state = TransferLifecycleState::CancelledBeforePublication;
                    rec.cancel_requested = true;
                    rec.cancel_reason = Some(reason.clone());
                    rec.updated_at_epoch_secs = now;
                    let snapshot = rec.clone();
                    let _ = guard.persist_transfer(&snapshot);
                }
                return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                    transfer_id: initial_record.transfer_id.clone(),
                    current_state: "cancelled_before_publication".to_string(),
                    detail: format!("receiver cancelled transfer before publication: {reason}"),
                });
            }
            Ok(DataFrame::Error { error }) => return ControlResponse::Error(error),
            Ok(other) => {
                return ControlResponse::Error(TransferServiceError::Internal {
                    detail: format!("unexpected chunk response: {other:?}"),
                });
            }
            Err(err) => {
                return ControlResponse::Error(TransferServiceError::Unavailable {
                    endpoint: remote_addr_str.clone(),
                    detail: format!("lost connection waiting for ChunkAck at offset {offset}: {err}"),
                });
            }
        }
    }

    if let Err(err) = write_framed_json(
        &mut stream,
        &DataFrame::Finish {
            transfer_id: initial_record.transfer_id.clone(),
        },
    ) {
        return ControlResponse::Error(TransferServiceError::Unavailable {
            endpoint: remote_addr_str.clone(),
            detail: format!("send Finish failed: {err}"),
        });
    }

    match read_framed_json::<_, DataFrame>(&mut stream) {
        Ok(DataFrame::Committed {
            published_path,
            published_sha256,
            publication_count,
            ..
        }) => {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = guard.now_epoch_secs();
            if let Some(rec) = guard.transfers.get_mut(&initial_record.transfer_id) {
                rec.state = TransferLifecycleState::Published;
                rec.bytes_checkpointed = rec.total_bytes;
                rec.published_path = Some(PathBuf::from(&published_path));
                rec.published_sha256 = Some(published_sha256);
                rec.publication_count = publication_count;
                rec.resumed_from_bytes = Some(resume_offset);
                rec.updated_at_epoch_secs = now;
                let snapshot = rec.clone();
                if let Err(err) = guard.persist_transfer(&snapshot) {
                    return ControlResponse::Error(err);
                }
                ControlResponse::TransferOperation(TransferOperationResponse {
                    transfer_id: snapshot.transfer_id.clone(),
                    transaction_id: transaction_id.to_string(),
                    status: "completed".to_string(),
                    outcome: snapshot.outcome_label().to_string(),
                    resumed_from_bytes: resume_offset,
                    bytes_transferred_this_attempt: bytes_sent_this_attempt,
                    bytes_checkpointed: snapshot.bytes_checkpointed,
                    total_bytes: snapshot.total_bytes,
                    chunks_checkpointed: snapshot.chunks_checkpointed,
                    expected_sha256: snapshot.expected_sha256,
                    published: true,
                    publication_count: snapshot.publication_count,
                    published_path: Some(published_path),
                    force: force_restart,
                    idempotent_replay: false,
                })
            } else {
                ControlResponse::Error(TransferServiceError::Internal {
                    detail: "transfer record missing on commit".to_string(),
                })
            }
        }
        Ok(DataFrame::Cancelled { reason, .. }) => {
            ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: initial_record.transfer_id.clone(),
                current_state: "cancelled_before_publication".to_string(),
                detail: format!("cancelled before publication: {reason}"),
            })
        }
        Ok(DataFrame::Error { error }) => ControlResponse::Error(error),
        Ok(other) => ControlResponse::Error(TransferServiceError::Internal {
            detail: format!("unexpected Finish response: {other:?}"),
        }),
        Err(err) => ControlResponse::Error(TransferServiceError::Unavailable {
            endpoint: remote_addr_str.clone(),
            detail: format!("read Committed reply failed: {err}"),
        }),
    }
}

fn handle_data_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: &Arc<Mutex<DurableServiceState>>,
) {
    let hello: DataFrame = match read_framed_json(&mut stream) {
        Ok(frame) => frame,
        Err(_) => return,
    };

    let (
        transfer_id,
        owner,
        recipient,
        file_name,
        total_bytes,
        expected_sha256,
        chunk_size,
        expires_at_epoch_secs,
        force_restart,
    ) = match hello {
        DataFrame::Hello {
            protocol_version,
            caller_id,
            transfer_id,
            recipient,
            file_name,
            total_bytes,
            expected_sha256,
            chunk_size,
            expires_at_epoch_secs,
            force_restart,
            auth_mac_hex,
        } => {
            if protocol_version != TRANSFER_SERVICE_PROTOCOL_VERSION {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::InvalidArgument {
                            detail: format!("unsupported data protocol version {protocol_version}"),
                        },
                    },
                );
                return;
            }
            if let Err(err) = validate_safe_id(&transfer_id, "transfer_id")
                .and_then(|()| validate_safe_filename(&file_name))
            {
                let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                return;
            }
            let auth_ok = {
                let guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.callers.get(&caller_id).is_some_and(|cred| {
                    let expected = compute_data_hello_mac(
                        &cred.secret,
                        &caller_id,
                        &transfer_id,
                        &recipient,
                        &file_name,
                        total_bytes,
                        &expected_sha256,
                    );
                    ct_eq_bytes(auth_mac_hex.as_bytes(), expected.as_bytes())
                })
            };
            if !auth_ok {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::Unauthenticated {
                            detail: "data-plane authentication failed".to_string(),
                        },
                    },
                );
                return;
            }
            (
                transfer_id,
                caller_id,
                recipient,
                file_name,
                total_bytes,
                expected_sha256,
                chunk_size.max(1024),
                expires_at_epoch_secs,
                force_restart,
            )
        }
        _ => {
            let _ = write_framed_json(
                &mut stream,
                &DataFrame::Error {
                    error: TransferServiceError::InvalidArgument {
                        detail: "expected DataHello frame".to_string(),
                    },
                },
            );
            return;
        }
    };

    let (staging_path, mut current_offset, mut current_chunks, ack_frame) = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = guard.now_epoch_secs();
        let staging_path = guard.staging_dir().join(format!("{transfer_id}.part"));

        if let Some(existing) = guard.transfers.get_mut(&transfer_id) {
            if existing.owner != owner {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::ForbiddenHidden {
                            visibility_state: VisibilityState::Hidden,
                            detail: "transfer_id is owned by another caller".to_string(),
                        },
                    },
                );
                return;
            }
            if existing.expected_sha256 != expected_sha256 || existing.total_bytes != total_bytes {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::DuplicateConflict {
                            transfer_id: transfer_id.clone(),
                            detail: "transfer_id already bound to different payload metadata"
                                .to_string(),
                        },
                    },
                );
                return;
            }
            if existing.state == TransferLifecycleState::Published {
                let ack = DataFrame::HelloAck {
                    resume_offset: existing.total_bytes,
                    verified_prefix_sha256: existing.expected_sha256.clone(),
                    already_published: true,
                    already_cancelled: false,
                    publication_count: existing.publication_count,
                    published_path: existing
                        .published_path
                        .as_ref()
                        .map(|p| p.display().to_string()),
                    published_sha256: existing.published_sha256.clone(),
                };
                let _ = write_framed_json(&mut stream, &ack);
                return;
            }
            if existing.state == TransferLifecycleState::CancelledBeforePublication {
                let ack = DataFrame::HelloAck {
                    resume_offset: 0,
                    verified_prefix_sha256: sha256_bytes_hex(&[]),
                    already_published: false,
                    already_cancelled: true,
                    publication_count: 0,
                    published_path: None,
                    published_sha256: None,
                };
                let _ = write_framed_json(&mut stream, &ack);
                return;
            }
            if force_restart {
                existing.bytes_checkpointed = 0;
                existing.chunks_checkpointed = 0;
                existing.verified_prefix_sha256 = sha256_bytes_hex(&[]);
                existing.state = TransferLifecycleState::InProgress;
                existing.failure_detail = None;
                if let Ok(file) = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&staging_path)
                {
                    let _ = file.sync_all();
                }
            } else {
                existing.state = TransferLifecycleState::InProgress;
            }
            existing.updated_at_epoch_secs = now;
            let snapshot = existing.clone();
            if let Err(err) = guard.persist_transfer(&snapshot) {
                let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                return;
            }
            let ack = DataFrame::HelloAck {
                resume_offset: snapshot.bytes_checkpointed,
                verified_prefix_sha256: snapshot.verified_prefix_sha256.clone(),
                already_published: false,
                already_cancelled: false,
                publication_count: snapshot.publication_count,
                published_path: None,
                published_sha256: None,
            };
            (
                staging_path,
                snapshot.bytes_checkpointed,
                snapshot.chunks_checkpointed,
                ack,
            )
        } else {
            if let Err(err) = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&staging_path)
                .and_then(|f| f.sync_all())
            {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::Internal {
                            detail: format!("create staging file: {err}"),
                        },
                    },
                );
                return;
            }
            let record = TransferRecord {
                transfer_id: transfer_id.clone(),
                owner: owner.clone(),
                recipient: recipient.clone(),
                direction: TransferDirection::Receive,
                source_path: None,
                remote_data_addr: Some(peer.to_string()),
                remote_caller_id: Some(owner.clone()),
                file_name: file_name.clone(),
                total_bytes,
                expected_sha256: expected_sha256.clone(),
                chunk_size,
                bytes_checkpointed: 0,
                chunks_checkpointed: 0,
                verified_prefix_sha256: sha256_bytes_hex(&[]),
                staging_path: Some(staging_path.clone()),
                published_path: None,
                published_sha256: None,
                publication_count: 0,
                state: TransferLifecycleState::InProgress,
                cancel_requested: false,
                cancel_reason: None,
                cancel_recorded_after_publication: false,
                rolled_back: false,
                rollback_proven: false,
                resumed_from_bytes: None,
                resume_count: 0,
                created_at_epoch_secs: now,
                updated_at_epoch_secs: now,
                expires_at_epoch_secs,
                failure_detail: None,
            };
            if let Err(err) = guard.persist_transfer(&record) {
                let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                return;
            }
            guard.transfers.insert(transfer_id.clone(), record);
            let ack = DataFrame::HelloAck {
                resume_offset: 0,
                verified_prefix_sha256: sha256_bytes_hex(&[]),
                already_published: false,
                already_cancelled: false,
                publication_count: 0,
                published_path: None,
                published_sha256: None,
            };
            (staging_path, 0, 0, ack)
        }
    };

    if write_framed_json(&mut stream, &ack_frame).is_err() {
        return;
    }

    loop {
        let frame: DataFrame = match read_framed_json(&mut stream) {
            Ok(f) => f,
            Err(_) => {
                // Connection interrupted: transition from InProgress -> Checkpointed durably.
                let mut guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = guard.now_epoch_secs();
                if let Some(rec) = guard.transfers.get_mut(&transfer_id)
                    && rec.state == TransferLifecycleState::InProgress
                {
                    rec.state = TransferLifecycleState::Checkpointed;
                    rec.updated_at_epoch_secs = now;
                    let snapshot = rec.clone();
                    let _ = guard.persist_transfer(&snapshot);
                }
                return;
            }
        };

        match frame {
            DataFrame::Chunk {
                transfer_id: frame_id,
                offset,
                data,
                chunk_sha256,
            } => {
                if frame_id != transfer_id || offset != current_offset {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Error {
                            error: TransferServiceError::InvalidArgument {
                                detail: format!(
                                    "non-contiguous chunk offset {offset}, expected {current_offset}"
                                ),
                            },
                        },
                    );
                    return;
                }
                let actual_chunk_sha = sha256_bytes_hex(&data);
                if !ct_eq_bytes(actual_chunk_sha.as_bytes(), chunk_sha256.as_bytes()) {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Error {
                            error: TransferServiceError::IntegrityFailed {
                                transfer_id: transfer_id.clone(),
                                detail: format!("chunk SHA-256 mismatch at offset {offset}"),
                            },
                        },
                    );
                    return;
                }

                // Check if cancelled before accepting the chunk.
                {
                    let guard = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(rec) = guard.transfers.get(&transfer_id)
                        && (rec.cancel_requested
                            || rec.state == TransferLifecycleState::CancelledBeforePublication)
                        && rec.publication_count == 0
                    {
                        let reason = rec
                            .cancel_reason
                            .clone()
                            .unwrap_or_else(|| "cancelled".to_string());
                        let _ = write_framed_json(
                            &mut stream,
                            &DataFrame::Cancelled {
                                transfer_id: transfer_id.clone(),
                                reason,
                            },
                        );
                        return;
                    }
                }

                // Write and fsync chunk to staging file.
                let write_res = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(&staging_path)
                    .and_then(|mut file| {
                        file.seek(SeekFrom::Start(offset))?;
                        file.write_all(&data)?;
                        file.sync_all()
                    });
                if let Err(err) = write_res {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Error {
                            error: TransferServiceError::Internal {
                                detail: format!("write staging chunk: {err}"),
                            },
                        },
                    );
                    return;
                }

                current_offset = current_offset.saturating_add(data.len() as u64);
                current_chunks = current_chunks.saturating_add(1);
                let prefix_sha = match hash_file_prefix_hex(&staging_path, current_offset) {
                    Ok(h) => h,
                    Err(err) => {
                        let _ = write_framed_json(
                            &mut stream,
                            &DataFrame::Error {
                                error: TransferServiceError::Internal {
                                    detail: format!("hash staging prefix: {err}"),
                                },
                            },
                        );
                        return;
                    }
                };

                {
                    let mut guard = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = guard.now_epoch_secs();
                    if let Some(rec) = guard.transfers.get_mut(&transfer_id) {
                        rec.bytes_checkpointed = current_offset;
                        rec.chunks_checkpointed = current_chunks;
                        rec.verified_prefix_sha256 = prefix_sha.clone();
                        rec.updated_at_epoch_secs = now;
                        let snapshot = rec.clone();
                        if let Err(err) = guard.persist_transfer(&snapshot) {
                            let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                            return;
                        }
                    }
                }

                if write_framed_json(
                    &mut stream,
                    &DataFrame::ChunkAck {
                        transfer_id: transfer_id.clone(),
                        bytes_checkpointed: current_offset,
                        chunks_checkpointed: current_chunks,
                        verified_prefix_sha256: prefix_sha,
                    },
                )
                .is_err()
                {
                    return;
                }
            }
            DataFrame::Finish {
                transfer_id: frame_id,
            } => {
                if frame_id != transfer_id || current_offset != total_bytes {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Error {
                            error: TransferServiceError::IntegrityFailed {
                                transfer_id: transfer_id.clone(),
                                detail: format!(
                                    "Finish received with {current_offset}/{total_bytes} bytes"
                                ),
                            },
                        },
                    );
                    return;
                }

                let mut guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = guard.now_epoch_secs();
                let staged_inbox = guard.staged_inbox;
                let default_ttl = guard.default_inbox_ttl_secs;
                let inbox_staged_path = guard
                    .inbox_staged_root()
                    .join(&transfer_id)
                    .join(&file_name);
                let published_dest = if staged_inbox {
                    inbox_staged_path.clone()
                } else {
                    guard.published_root().join(&transfer_id).join(&file_name)
                };

                let Some(existing) = guard.transfers.get(&transfer_id).cloned() else {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Error {
                            error: TransferServiceError::Internal {
                                detail: "transfer record disappeared before Finish".to_string(),
                            },
                        },
                    );
                    return;
                };

                if existing.state == TransferLifecycleState::CancelledBeforePublication
                    || (existing.cancel_requested && existing.publication_count == 0)
                {
                    let reason = existing
                        .cancel_reason
                        .unwrap_or_else(|| "cancelled_before_publication".to_string());
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Cancelled {
                            transfer_id: transfer_id.clone(),
                            reason,
                        },
                    );
                    return;
                }

                // Single-publication invariant: if already published, do NOT publish again.
                if existing.publication_count >= 1 {
                    let _ = write_framed_json(
                        &mut stream,
                        &DataFrame::Committed {
                            transfer_id: transfer_id.clone(),
                            published_path: existing
                                .published_path
                                .as_ref()
                                .map_or_else(String::new, |p| p.display().to_string()),
                            published_sha256: existing
                                .published_sha256
                                .unwrap_or_else(|| expected_sha256.clone()),
                            publication_count: existing.publication_count,
                        },
                    );
                    return;
                }

                if let Err(err) = atomic_copy_verified(
                    &staging_path,
                    &published_dest,
                    &expected_sha256,
                    &transfer_id,
                ) {
                    let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                    return;
                }

                let mut updated = existing;
                updated.state = TransferLifecycleState::Published;
                updated.bytes_checkpointed = total_bytes;
                updated.verified_prefix_sha256 = expected_sha256.clone();
                updated.published_path = Some(published_dest.clone());
                updated.published_sha256 = Some(expected_sha256.clone());
                updated.publication_count = 1;
                updated.updated_at_epoch_secs = now;
                if let Err(err) = guard.persist_transfer(&updated) {
                    let _ = write_framed_json(&mut stream, &DataFrame::Error { error: err });
                    return;
                }
                guard.transfers.insert(transfer_id.clone(), updated);

                // Register durable inbox entry if staged_inbox is enabled.
                if staged_inbox && !guard.inbox.contains_key(&transfer_id) {
                    let expires = expires_at_epoch_secs.unwrap_or_else(|| now.saturating_add(default_ttl));
                    let entry = InboxEntryRecord {
                        transfer_id: transfer_id.clone(),
                        owner: owner.clone(),
                        recipient: recipient.clone(),
                        source_peer: peer.to_string(),
                        file_name: file_name.clone(),
                        staged_path: published_dest.clone(),
                        accepted_path: None,
                        bytes_total: total_bytes,
                        sha256_hex: expected_sha256.clone(),
                        state: InboxEntryState::Pending,
                        reject_reason: None,
                        created_at_epoch_secs: now,
                        updated_at_epoch_secs: now,
                        expires_at_epoch_secs: expires,
                        publication_count: 0,
                    };
                    let _ = guard.persist_inbox_entry(&entry);
                    guard.inbox.insert(transfer_id.clone(), entry);
                }

                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Committed {
                        transfer_id: transfer_id.clone(),
                        published_path: published_dest.display().to_string(),
                        published_sha256: expected_sha256.clone(),
                        publication_count: 1,
                    },
                );
                return;
            }
            _ => {
                let _ = write_framed_json(
                    &mut stream,
                    &DataFrame::Error {
                        error: TransferServiceError::InvalidArgument {
                            detail: "unexpected data-plane frame".to_string(),
                        },
                    },
                );
                return;
            }
        }
    }
}

fn handle_cancel(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    transfer_id: &str,
    reason: &str,
    force: bool,
) -> ControlResponse {
    if !caller.has_scope(CallerScope::TransferOwner) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller lacks transfer_owner scope".to_string(),
        });
    }
    if let Err(err) = validate_safe_id(transfer_id, "transfer_id") {
        return ControlResponse::Error(err);
    }

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
        Ok(Some(replay)) => return replay,
        Ok(None) => {}
        Err(err) => return ControlResponse::Error(err),
    }

    let Some(existing) = guard.transfers.get(transfer_id).cloned() else {
        return ControlResponse::Error(TransferServiceError::NotFound {
            transfer_id: transfer_id.to_string(),
            detail: "transfer not found".to_string(),
        });
    };

    if !existing.visible_to(caller) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "transfer belongs to another caller".to_string(),
        });
    }

    let now = guard.now_epoch_secs();
    let mut updated = existing;
    updated.cancel_requested = true;
    if updated.cancel_reason.is_none() {
        updated.cancel_reason = Some(reason.to_string());
    }
    updated.updated_at_epoch_secs = now;
    // Honest invariant: cancel acceptance is NEVER rollback or proof of rollback.
    updated.rolled_back = false;
    updated.rollback_proven = false;

    let (status, final_outcome, cancel_effect) =
        if updated.state == TransferLifecycleState::Published || updated.publication_count > 0 {
            updated.cancel_recorded_after_publication = true;
            (
                "published_before_cancel".to_string(),
                "published_before_cancel".to_string(),
                "already_published_no_rollback".to_string(),
            )
        } else {
            updated.state = TransferLifecycleState::CancelledBeforePublication;
            (
                "cancelled_before_publication".to_string(),
                "cancelled_before_publication".to_string(),
                "stopped_before_publication".to_string(),
            )
        };

    if let Err(err) = guard.persist_transfer(&updated) {
        return ControlResponse::Error(err);
    }
    guard.transfers.insert(updated.transfer_id.clone(), updated.clone());

    let response = ControlResponse::Cancel(CancelResponse {
        transfer_id: updated.transfer_id.clone(),
        transaction_id: transaction_id.to_string(),
        reason: updated
            .cancel_reason
            .unwrap_or_else(|| reason.to_string()),
        force,
        status,
        final_outcome,
        cancel_accepted: true,
        published: updated.publication_count > 0,
        publication_count: updated.publication_count,
        published_path: updated
            .published_path
            .as_ref()
            .map(|p| p.display().to_string()),
        published_sha256: updated.published_sha256.clone(),
        rolled_back: false,
        rollback_proven: false,
        cancel_effect,
        idempotent_replay: false,
    });

    if let Err(err) = guard.record_transaction(
        &caller.caller_id,
        transaction_id,
        fingerprint.to_string(),
        &response,
    ) {
        return ControlResponse::Error(err);
    }
    response
}

fn handle_transfer_status(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transfer_id: Option<&str>,
) -> ControlResponse {
    let guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(id) = transfer_id {
        if let Err(err) = validate_safe_id(id, "transfer_id") {
            return ControlResponse::Error(err);
        }
        let Some(record) = guard.transfers.get(id) else {
            return ControlResponse::Error(TransferServiceError::NotFound {
                transfer_id: id.to_string(),
                detail: "no durable transfer record found".to_string(),
            });
        };
        if !record.visible_to(caller) {
            return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
                visibility_state: VisibilityState::Hidden,
                detail: "caller is not authorized to inspect this transfer".to_string(),
            });
        }
        let view = TransferStatusView::from(record);
        let active_count = usize::from(!record.state.is_terminal());
        return ControlResponse::TransferStatus(TransferStatusResponse {
            visibility_state: VisibilityState::Populated,
            service_reachable: true,
            caller: caller.caller_id.clone(),
            daemon_status: if active_count > 0 {
                "active".to_string()
            } else {
                "idle".to_string()
            },
            transfers: vec![view],
            active_count,
            total_visible: 1,
            hidden_entries_present: false,
        });
    }

    let mut visible = Vec::new();
    let mut hidden_entries_present = false;
    for record in guard.transfers.values() {
        if record.visible_to(caller) {
            visible.push(TransferStatusView::from(record));
        } else {
            hidden_entries_present = true;
        }
    }

    let active_count = visible
        .iter()
        .filter(|v| v.stage == "in_progress" || v.stage == "checkpointed")
        .count();
    let visibility_state = if !visible.is_empty() {
        VisibilityState::Populated
    } else if hidden_entries_present {
        VisibilityState::Hidden
    } else {
        VisibilityState::Empty
    };

    ControlResponse::TransferStatus(TransferStatusResponse {
        visibility_state,
        service_reachable: true,
        caller: caller.caller_id.clone(),
        daemon_status: if active_count > 0 {
            "active".to_string()
        } else {
            "idle".to_string()
        },
        total_visible: visible.len(),
        transfers: visible,
        active_count,
        hidden_entries_present,
    })
}

fn handle_inbox_list(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
) -> ControlResponse {
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.refresh_inbox_expirations() {
        return ControlResponse::Error(err);
    }

    let has_read_scope = caller.has_scope(CallerScope::InboxRead);
    let mut entries = Vec::new();
    let mut hidden_entries_present = false;

    for entry in guard.inbox.values() {
        if has_read_scope && entry.visible_to(caller) {
            entries.push(InboxEntryView::from(entry));
        } else {
            hidden_entries_present = true;
        }
    }

    // An authenticated caller who lacks InboxRead scope when entries exist (or
    // who cannot read entries belonging to other owners) explicitly sees `hidden`,
    // never misleading `empty`.
    let visibility_state = if !entries.is_empty() {
        VisibilityState::Populated
    } else if hidden_entries_present || !has_read_scope {
        VisibilityState::Hidden
    } else {
        VisibilityState::Empty
    };
    let hidden_flag = hidden_entries_present || !has_read_scope;
    let transfers: Vec<String> = entries.iter().map(|e| e.transfer_id.clone()).collect();
    let count = entries.len();

    ControlResponse::InboxList(InboxListResponse {
        visibility_state,
        service_reachable: true,
        caller: caller.caller_id.clone(),
        transfers,
        entries,
        count,
        hidden_entries_present: hidden_flag,
    })
}

fn handle_inbox_accept(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    transfer_id: &str,
    destination: Option<PathBuf>,
) -> ControlResponse {
    if let Err(err) = validate_safe_id(transfer_id, "transfer_id") {
        return ControlResponse::Error(err);
    }
    if let Some(dest) = &destination
        && let Err(err) = validate_no_parent_traversal(dest)
    {
        return ControlResponse::Error(err);
    }

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.refresh_inbox_expirations() {
        return ControlResponse::Error(err);
    }
    match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
        Ok(Some(replay)) => return replay,
        Ok(None) => {}
        Err(err) => return ControlResponse::Error(err),
    }

    let Some(entry) = guard.inbox.get(transfer_id).cloned() else {
        return ControlResponse::Error(TransferServiceError::NotFound {
            transfer_id: transfer_id.to_string(),
            detail: "inbox entry not found".to_string(),
        });
    };

    if !entry.operable_by(caller) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller is not authorized to accept this inbox entry".to_string(),
        });
    }

    let now = guard.now_epoch_secs();
    match entry.state {
        InboxEntryState::Expired => {
            return ControlResponse::Error(TransferServiceError::InboxEntryExpired {
                transfer_id: transfer_id.to_string(),
                expired_at_epoch_secs: entry.expires_at_epoch_secs,
                observed_epoch_secs: now,
            });
        }
        InboxEntryState::Rejected => {
            return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: transfer_id.to_string(),
                current_state: "rejected".to_string(),
                detail: "cannot accept a rejected inbox entry".to_string(),
            });
        }
        InboxEntryState::Accepted => {
            return ControlResponse::Error(TransferServiceError::DuplicateConflict {
                transfer_id: transfer_id.to_string(),
                detail: format!(
                    "inbox entry '{transfer_id}' was already accepted (publication_count={})",
                    entry.publication_count
                ),
            });
        }
        InboxEntryState::Pending => {}
    }

    let target_path = match destination {
        Some(dest) if dest.is_dir() => dest.join(&entry.file_name),
        Some(dest) => dest,
        None => guard
            .inbox_accepted_root()
            .join(&entry.transfer_id)
            .join(&entry.file_name),
    };

    let size = match atomic_copy_verified(
        &entry.staged_path,
        &target_path,
        &entry.sha256_hex,
        &entry.transfer_id,
    ) {
        Ok(s) => s,
        Err(err) => return ControlResponse::Error(err),
    };

    let mut updated = entry;
    updated.state = InboxEntryState::Accepted;
    updated.accepted_path = Some(target_path.clone());
    updated.publication_count = 1;
    updated.updated_at_epoch_secs = now;
    if let Err(err) = guard.persist_inbox_entry(&updated) {
        return ControlResponse::Error(err);
    }
    guard.inbox.insert(updated.transfer_id.clone(), updated.clone());

    let response = ControlResponse::InboxAccept(InboxAcceptResponse {
        transfer_id: updated.transfer_id,
        transaction_id: transaction_id.to_string(),
        destination: target_path.display().to_string(),
        sha256_hex: updated.sha256_hex,
        bytes_total: size,
        publication_count: updated.publication_count,
        status: "accepted".to_string(),
        idempotent_replay: false,
    });
    if let Err(err) = guard.record_transaction(
        &caller.caller_id,
        transaction_id,
        fingerprint.to_string(),
        &response,
    ) {
        return ControlResponse::Error(err);
    }
    response
}

fn handle_inbox_reject(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    transfer_id: &str,
    reason: Option<String>,
) -> ControlResponse {
    if let Err(err) = validate_safe_id(transfer_id, "transfer_id") {
        return ControlResponse::Error(err);
    }

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.refresh_inbox_expirations() {
        return ControlResponse::Error(err);
    }
    match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
        Ok(Some(replay)) => return replay,
        Ok(None) => {}
        Err(err) => return ControlResponse::Error(err),
    }

    let Some(entry) = guard.inbox.get(transfer_id).cloned() else {
        return ControlResponse::Error(TransferServiceError::NotFound {
            transfer_id: transfer_id.to_string(),
            detail: "inbox entry not found".to_string(),
        });
    };

    if !entry.operable_by(caller) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller is not authorized to reject this inbox entry".to_string(),
        });
    }

    let now = guard.now_epoch_secs();
    match entry.state {
        InboxEntryState::Accepted => {
            return ControlResponse::Error(TransferServiceError::InvalidStateTransition {
                transfer_id: transfer_id.to_string(),
                current_state: "accepted".to_string(),
                detail: "cannot reject an inbox entry that has already been accepted".to_string(),
            });
        }
        InboxEntryState::Expired => {
            return ControlResponse::Error(TransferServiceError::InboxEntryExpired {
                transfer_id: transfer_id.to_string(),
                expired_at_epoch_secs: entry.expires_at_epoch_secs,
                observed_epoch_secs: now,
            });
        }
        InboxEntryState::Rejected | InboxEntryState::Pending => {}
    }

    let reason_text = reason.unwrap_or_else(|| "rejected_by_user".to_string());
    let mut updated = entry;
    updated.state = InboxEntryState::Rejected;
    updated.reject_reason = Some(reason_text.clone());
    updated.updated_at_epoch_secs = now;
    if let Err(err) = guard.persist_inbox_entry(&updated) {
        return ControlResponse::Error(err);
    }
    guard.inbox.insert(updated.transfer_id.clone(), updated);

    let response = ControlResponse::InboxReject(InboxRejectResponse {
        transfer_id: transfer_id.to_string(),
        transaction_id: transaction_id.to_string(),
        reason: reason_text,
        status: "rejected".to_string(),
        idempotent_replay: false,
    });
    if let Err(err) = guard.record_transaction(
        &caller.caller_id,
        transaction_id,
        fingerprint.to_string(),
        &response,
    ) {
        return ControlResponse::Error(err);
    }
    response
}

fn handle_inbox_clear(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
) -> ControlResponse {
    if !caller.has_scope(CallerScope::InboxOperate) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller lacks inbox_operate scope".to_string(),
        });
    }

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.refresh_inbox_expirations() {
        return ControlResponse::Error(err);
    }
    match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
        Ok(Some(replay)) => return replay,
        Ok(None) => {}
        Err(err) => return ControlResponse::Error(err),
    }

    let mut cleared_ids = Vec::new();
    for (id, entry) in &guard.inbox {
        if entry.operable_by(caller) && entry.state.is_clearable() {
            cleared_ids.push(id.clone());
        }
    }

    for id in &cleared_ids {
        guard.inbox.remove(id);
        let record_path = guard.inbox_record_path(id);
        let _ = fs::remove_file(&record_path);
    }

    let remaining_visible_count = guard
        .inbox
        .values()
        .filter(|entry| entry.visible_to(caller))
        .count();

    let response = ControlResponse::InboxClear(InboxClearResponse {
        transaction_id: transaction_id.to_string(),
        cleared_count: cleared_ids.len(),
        cleared_transfer_ids: cleared_ids,
        remaining_visible_count,
        idempotent_replay: false,
    });
    if let Err(err) = guard.record_transaction(
        &caller.caller_id,
        transaction_id,
        fingerprint.to_string(),
        &response,
    ) {
        return ControlResponse::Error(err);
    }
    response
}

fn handle_stage_inbox_entry(
    state: &Arc<Mutex<DurableServiceState>>,
    caller: &CallerCredential,
    transaction_id: &str,
    fingerprint: &str,
    req: StageInboxEntryRequest,
) -> ControlResponse {
    if !caller.has_scope(CallerScope::TransferOwner) {
        return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
            visibility_state: VisibilityState::Hidden,
            detail: "caller lacks transfer_owner scope".to_string(),
        });
    }
    if let Err(err) = validate_safe_id(&req.transfer_id, "transfer_id")
        .and_then(|()| validate_safe_filename(&req.file_name))
    {
        return ControlResponse::Error(err);
    }

    let (size, sha256_hex) = match hash_entire_file_hex(&req.source_path) {
        Ok(v) => v,
        Err(err) => {
            return ControlResponse::Error(TransferServiceError::InvalidArgument {
                detail: format!("failed to read {}: {err}", req.source_path.display()),
            });
        }
    };

    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.refresh_inbox_expirations() {
        return ControlResponse::Error(err);
    }
    match guard.lookup_transaction(&caller.caller_id, transaction_id, fingerprint) {
        Ok(Some(replay)) => return replay,
        Ok(None) => {}
        Err(err) => return ControlResponse::Error(err),
    }

    if let Some(existing) = guard.inbox.get(&req.transfer_id) {
        if existing.owner != caller.caller_id && !caller.is_admin() {
            return ControlResponse::Error(TransferServiceError::ForbiddenHidden {
                visibility_state: VisibilityState::Hidden,
                detail: "transfer_id already registered by another caller".to_string(),
            });
        }
        if !ct_eq_bytes(existing.sha256_hex.as_bytes(), sha256_hex.as_bytes())
            || existing.recipient != req.recipient
            || existing.file_name != req.file_name
        {
            return ControlResponse::Error(TransferServiceError::DuplicateConflict {
                transfer_id: req.transfer_id,
                detail: "duplicate inbox transfer_id with conflicting digest or metadata"
                    .to_string(),
            });
        }
        let response = ControlResponse::StageInboxEntry(StageInboxEntryResponse {
            transfer_id: existing.transfer_id.clone(),
            state: existing.state.as_str().to_string(),
            deduplicated: true,
            sha256_hex: existing.sha256_hex.clone(),
            expires_at_epoch_secs: existing.expires_at_epoch_secs,
        });
        let _ = guard.record_transaction(
            &caller.caller_id,
            transaction_id,
            fingerprint.to_string(),
            &response,
        );
        return response;
    }

    let now = guard.now_epoch_secs();
    let expires = req
        .expires_at_epoch_secs
        .unwrap_or_else(|| now.saturating_add(guard.default_inbox_ttl_secs));
    let staged_path = guard
        .inbox_staged_root()
        .join(&req.transfer_id)
        .join(&req.file_name);
    if let Err(err) =
        atomic_copy_verified(&req.source_path, &staged_path, &sha256_hex, &req.transfer_id)
    {
        return ControlResponse::Error(err);
    }

    let initial_state = if now >= expires {
        InboxEntryState::Expired
    } else {
        InboxEntryState::Pending
    };
    let entry = InboxEntryRecord {
        transfer_id: req.transfer_id.clone(),
        owner: caller.caller_id.clone(),
        recipient: req.recipient,
        source_peer: req.source_peer,
        file_name: req.file_name,
        staged_path,
        accepted_path: None,
        bytes_total: size,
        sha256_hex: sha256_hex.clone(),
        state: initial_state,
        reject_reason: None,
        created_at_epoch_secs: now,
        updated_at_epoch_secs: now,
        expires_at_epoch_secs: expires,
        publication_count: 0,
    };
    if let Err(err) = guard.persist_inbox_entry(&entry) {
        return ControlResponse::Error(err);
    }
    guard.inbox.insert(entry.transfer_id.clone(), entry);

    let response = ControlResponse::StageInboxEntry(StageInboxEntryResponse {
        transfer_id: req.transfer_id,
        state: initial_state.as_str().to_string(),
        deduplicated: false,
        sha256_hex,
        expires_at_epoch_secs: expires,
    });
    let _ = guard.record_transaction(
        &caller.caller_id,
        transaction_id,
        fingerprint.to_string(),
        &response,
    );
    response
}

/// Authenticated client for communicating with [`AtpTransferService`].
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::transfer_service).
#[derive(Clone)]
pub struct AtpTransferClient {
    endpoint: String,
    caller_id: String,
    auth_token: String,
    timeout: Duration,
}

impl fmt::Debug for AtpTransferClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpTransferClient")
            .field("endpoint", &self.endpoint)
            .field("caller_id", &self.caller_id)
            .field("auth_token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AtpTransferClient {
    /// Construct an authenticated client bound to `endpoint`, `caller_id`, and `auth_token`.
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        caller_id: impl Into<String>,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            caller_id: caller_id.into(),
            auth_token: auth_token.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Override the connect/read/write timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Generate a unique caller transaction ID for idempotent requests.
    #[must_use]
    pub fn generate_transaction_id(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
    }

    /// Send an authenticated control request and decode its response.
    pub fn call(
        &self,
        transaction_id: &str,
        request: &ControlRequest,
    ) -> Result<ControlResponse, TransferServiceError> {
        let addr = self
            .endpoint
            .to_socket_addrs()
            .map_err(|err| TransferServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("could not resolve service address: {err}"),
            })?
            .next()
            .ok_or_else(|| TransferServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: "service address resolved to zero endpoints".to_string(),
            })?;

        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|err| {
            TransferServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("could not connect to ATP transfer service: {err}"),
            }
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let payload_json =
            serde_json::to_string(request).map_err(|err| TransferServiceError::Internal {
                detail: format!("serialize control request: {err}"),
            })?;
        let auth_mac_hex = compute_control_mac(
            &self.auth_token,
            &self.caller_id,
            transaction_id,
            &payload_json,
        );
        let envelope = AuthenticatedControlEnvelope {
            protocol_version: TRANSFER_SERVICE_PROTOCOL_VERSION,
            caller_id: self.caller_id.clone(),
            transaction_id: transaction_id.to_string(),
            payload_json,
            auth_mac_hex,
        };

        write_framed_json(&mut stream, &envelope).map_err(|err| {
            TransferServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("failed to send request to ATP transfer service: {err}"),
            }
        })?;

        let response: ControlResponse = read_framed_json(&mut stream).map_err(|err| {
            TransferServiceError::LostReply {
                endpoint: self.endpoint.clone(),
                transaction_id: transaction_id.to_string(),
                detail: format!(
                    "connection closed before receiving reply ({err}); retry with the same transaction_id or query transfer-status to read back the committed outcome"
                ),
            }
        })?;

        match response {
            ControlResponse::Error(err) => Err(err),
            ok => Ok(ok),
        }
    }
}
