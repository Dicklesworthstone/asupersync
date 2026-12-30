//! Experimental: `asupersync atp serve` runs this service if it is asked to. `atpd` does not yet
//! (`asupersync-bi2462.231.1`), and nothing else in the runtime uses it.
//!
//! Durable ATP transfers and the inbox, for the `asupersync atp` commands `resume`, `cancel`,
//! `transfer-status` and `inbox {list, accept, reject, clear}`.
//!
//! A service has two listeners. On the *control plane* callers start, resume, cancel and inspect
//! transfers and work on their inbox. On the *data plane* the service of the sender hands a file to
//! the service of the receiver, piece by piece.
//!
//! # What it promises
//!
//! - **Callers are known.** Both planes run over a session that shows both sides that the other one
//!   has the token of the caller. Recorded requests and altered answers are refused there. A caller
//!   sees and changes only transfers and inbox entries that it owns or receives, unless it has
//!   [`CallerScope::Admin`]. Other addresses than loopback need TLS, see
//!   [`ServiceCarrier`](crate::atp::service_session::ServiceCarrier).
//! - **Services know each other by accounts of their own.** To hand over a file, the service of the
//!   sender needs an account at the service of the recipient. It is best one that the two machines
//!   share and that nobody else uses, see
//!   [`accounts_at_peers`](TransferServiceConfig::accounts_at_peers). The secret of an administrator
//!   is never used for it.
//! - **Paths stay where they belong.** A request can name a file to send and a place to put one.
//!   An administrator on the machine of the service may name any. Everybody else stays below the
//!   [`source_root`](CallerCredential::source_root) and
//!   [`destination_root`](CallerCredential::destination_root) of its account, and no link leads out
//!   of there. Without a root, it cannot name a path at all. The places of files that arrive are
//!   chosen by the service, below its own directory.
//! - **What was confirmed is on the disk.** The receiver confirms a piece when the piece and the
//!   record of it are synchronized. After a restart both sides go on from the last confirmed piece,
//!   once the digests of what they have agree.
//! - **A file is published once, and whole.** It gets its name in one step, after its digest has
//!   been checked again.
//! - **A request is carried out once.** Its answer is recorded under the transaction id before it is
//!   sent. The same request under the same id gets the recorded answer, or waits for the one that is
//!   under way. Requests that failed are not recorded, so they can be repeated.
//! - **A cancel says what it achieved.** Before publication it stops the transfer
//!   (`cancelled_before_publication`). Afterwards it changes nothing (`published_before_cancel`).
//!   While the receiver may be publishing and has not said so yet, the answer is
//!   `publication_in_progress`, and the next question finds the outcome.
//! - **Nobody waits for others.** Each connection is a task of its own, long work runs beside it, and
//!   a transfer goes on when the one who started it leaves.
//!
//! # What it does not do
//!
//! Files of cancelled transfers and of cleared inbox entries stay in the directory of the service,
//! and the record of transactions only grows. A receiver that does not hear of a cancel at once is
//! told later, a few times within two minutes. If it cannot be reached by then, or if the service of
//! the sender stops before, its record of the transfer stays as it is.

use crate::atp::discovery_service::is_safe_single_filename;
use crate::atp::remote_transfer_service::{
    create_dir_durably, create_private_dir, private_file, remove_leftovers, replace_file, sync_dir,
};
use crate::atp::service_session::{
    self, BlockingSession, Frame, FrameLimits, IDLE_TIME, OwnRuntime, Service, ServiceCarrier,
    ServiceClientCarrier, ServiceName, ServiceTarget, Session, SessionError, decode,
};
use crate::cx::Cx;
use crate::runtime::spawn_blocking;
use crate::sync::Notify;
use crate::util::path_security::{Directory, StagedFile, open_regular_file};
use parking_lot::{Mutex, MutexGuard};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Wire protocol version of the control and data planes.
pub const TRANSFER_SERVICE_PROTOCOL_VERSION: u32 = 2;

/// Largest answer of the control plane (16 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default chunk size for resumable data-plane transfers (64 KiB).
pub const DEFAULT_RESUMABLE_CHUNK_SIZE: usize = 64 * 1024;

/// Default inbox entry TTL in seconds (24 hours).
pub const DEFAULT_INBOX_TTL_SECS: u64 = 86_400;

/// Largest request of either plane.
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Smallest and largest piece of a file that is sent at a time.
const MIN_PIECE_BYTES: usize = 1024;
const MAX_PIECE_BYTES: usize = 1024 * 1024;
/// How long the receiver may take to accept a connection.
const CONNECT_TIME: Duration = Duration::from_secs(5);
/// How long the other side of a transfer may be silent. It speaks up every two seconds while it is
/// at work.
const QUIET_TIME: Duration = Duration::from_secs(15);
/// How long a transfer that was cancelled has to tell the other side, before the one who wanted it
/// sent gets an answer.
const WITHDRAWAL_GRACE: Duration = Duration::from_secs(1);
/// The pauses before each attempt to tell a receiver of a cancel that it has not heard of.
const TELLING_PAUSES: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(60),
];
/// How long a new connection of a transfer waits for the end of the earlier one.
const TAKEOVER_TIME: Duration = Duration::from_secs(5);
/// How long a cancel waits to learn whether the file has been published. It writes to the disk
/// before and after, and all of it together is to take less than a second.
const OUTCOME_TIME: Duration = Duration::from_millis(500);
/// Requests of one caller that are carried out at the same time.
const MAX_UNDERWAY_PER_CALLER: usize = 32;

const CONTROL_SERVICE: ServiceName = ServiceName {
    name: "transfer-control",
    version: TRANSFER_SERVICE_PROTOCOL_VERSION,
};
const DATA_SERVICE: ServiceName = ServiceName {
    name: "transfer-data",
    version: TRANSFER_SERVICE_PROTOCOL_VERSION,
};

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
    /// Shared secret with which the caller and the service recognize each other.
    pub secret: String,
    /// Granted authorization scopes.
    pub scopes: BTreeSet<CallerScope>,
    /// The directory below which this caller may name files to send. Without one it can name none.
    /// An administrator on the machine of the service may name any file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<PathBuf>,
    /// The directory below which this caller may name places for accepted files. Without one it can
    /// name none. An administrator on the machine of the service may name any place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_root: Option<PathBuf>,
}

impl fmt::Debug for CallerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerCredential")
            .field("caller_id", &self.caller_id)
            .field("secret", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("source_root", &self.source_root)
            .field("destination_root", &self.destination_root)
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
            source_root: None,
            destination_root: None,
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
            source_root: None,
            destination_root: None,
        }
    }

    /// Let this caller send files below `root`.
    #[must_use]
    pub fn with_source_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.source_root = Some(root.into());
        self
    }

    /// Let this caller put accepted files below `root`.
    #[must_use]
    pub fn with_destination_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.destination_root = Some(root.into());
        self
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

/// The account under which the service of a recipient knows this one.
///
/// Its secret is between the two services. Whoever runs the other one can read it, so it should
/// open nothing here that they may not do.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountAtPeer {
    /// The caller as which this service introduces itself there.
    pub caller_id: String,
    /// The secret of that caller.
    pub secret: String,
}

impl fmt::Debug for AccountAtPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountAtPeer")
            .field("caller_id", &self.caller_id)
            .field("secret", &"[REDACTED]")
            .finish()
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
    /// The accounts of this service at the services of recipients, by recipient.
    ///
    /// For a recipient without one, the sending caller introduces itself with its own name and
    /// secret, and needs the same account there. An administrator cannot do that, because the
    /// recipient would be an administrator here with it.
    pub accounts_at_peers: BTreeMap<String, AccountAtPeer>,
    /// Chunk size used when streaming outbound transfers.
    pub chunk_size: usize,
    /// Default inbox entry TTL in seconds.
    pub default_inbox_ttl_secs: u64,
    /// Whether completed incoming transfers stay staged in inbox until `inbox accept`,
    /// or publish immediately into `<data_dir>/published/<transfer_id>/<file_name>`.
    pub staged_inbox: bool,
    /// Optional fixed clock override (seconds since Unix epoch) for deterministic expiry tests.
    pub initial_clock_override_secs: Option<u64>,
    /// How callers and senders reach this service. Without TLS, only on this machine.
    pub carrier: ServiceCarrier,
    /// How this service reaches the services that it sends to. Without TLS, only on this machine.
    pub outbound_carrier: ServiceClientCarrier,
}

impl TransferServiceConfig {
    /// Create a loopback service configuration with one standard caller.
    #[must_use]
    pub fn loopback_with_caller(data_dir: impl Into<PathBuf>, caller: CallerCredential) -> Self {
        let mut callers = BTreeMap::new();
        callers.insert(caller.caller_id.clone(), caller);
        Self {
            data_dir: data_dir.into(),
            control_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            callers,
            accounts_at_peers: BTreeMap::new(),
            chunk_size: DEFAULT_RESUMABLE_CHUNK_SIZE,
            default_inbox_ttl_secs: DEFAULT_INBOX_TTL_SECS,
            staged_inbox: false,
            initial_clock_override_secs: None,
            carrier: ServiceCarrier::loopback(),
            outbound_carrier: ServiceClientCarrier::loopback(),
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
    /// The [`source_root`](CallerCredential::source_root) that the source was named below. `None` if
    /// an administrator on the sender's machine named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<PathBuf>,
    /// Remote receiver data-plane address (`host:port`) on sender side.
    pub remote_data_addr: Option<String>,
    /// The caller as which the sender is known to the receiver (never part of a public status).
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
    /// On the sender's side: the receiver was asked to publish and has not answered yet.
    #[serde(default)]
    pub publication_requested: bool,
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
    ///
    /// The sender may withdraw it (reject/clear). To accept it takes the recipient or an
    /// administrator.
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
    /// Caller authentication failed (unknown caller or wrong secret).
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
                write!(
                    f,
                    "ATP transfer service unavailable at {endpoint}: {detail}"
                )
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
    /// Honest final outcome: `cancelled_before_publication`, `published_before_cancel`, or, while
    /// the receiver may be publishing and has not answered, `publication_in_progress`.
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

/// Durable record of an executed idempotent control transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTransactionOutcome {
    request_fingerprint: String,
    recorded_at_epoch_secs: u64,
    response: ControlResponse,
}

// ---------------------------------------------------------------------------
// Between callers and the service, and between two services
// ---------------------------------------------------------------------------

/// What a caller sends. The answer is a [`ControlResponse`].
#[derive(Serialize)]
struct ControlMessage<'a> {
    transaction_id: &'a str,
    request: &'a ControlRequest,
}

/// The same as it arrives.
#[derive(Deserialize)]
struct ReceivedControlMessage {
    transaction_id: String,
    request: ControlRequest,
}

/// The first message on the data plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Offer {
    transfer_id: String,
    recipient: String,
    file_name: String,
    total_bytes: u64,
    expected_sha256: String,
    chunk_size: usize,
    expires_at_epoch_secs: Option<u64>,
    /// Forget what has arrived so far.
    force_restart: bool,
}

/// What the sender says. Pieces of the file go between these messages.
#[derive(Serialize, Deserialize)]
#[serde(tag = "says", rename_all = "snake_case")]
enum SenderSays {
    Offer(Offer),
    /// Every piece has been sent, and the file may be published.
    Finish,
    /// The transfer was cancelled on this side.
    Withdraw {
        reason: String,
    },
}

/// How much of a file has arrived, and is on the disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Position {
    bytes: u64,
    chunks: u64,
    sha256: String,
}

/// What the receiver answers to each message and to each piece.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "says", rename_all = "snake_case")]
enum ReceiverSays {
    Stored(Position),
    Published {
        path: PathBuf,
        sha256: String,
        count: u32,
    },
    Cancelled {
        reason: String,
    },
    Refused {
        error: TransferServiceError,
    },
}

impl ControlRequest {
    /// For the log.
    const fn name(&self) -> &'static str {
        match self {
            Self::StartTransfer(_) => "start_transfer",
            Self::Resume { .. } => "resume",
            Self::Cancel { .. } => "cancel",
            Self::TransferStatus { .. } => "transfer_status",
            Self::InboxList => "inbox_list",
            Self::InboxAccept { .. } => "inbox_accept",
            Self::InboxReject { .. } => "inbox_reject",
            Self::InboxClear => "inbox_clear",
            Self::StageInboxEntry(_) => "stage_inbox_entry",
        }
    }

    /// For the log.
    fn transfer_id(&self) -> &str {
        match self {
            Self::StartTransfer(StartTransferRequest { transfer_id, .. })
            | Self::StageInboxEntry(StageInboxEntryRequest { transfer_id, .. })
            | Self::Resume { transfer_id, .. }
            | Self::Cancel { transfer_id, .. }
            | Self::InboxAccept { transfer_id, .. }
            | Self::InboxReject { transfer_id, .. } => transfer_id,
            Self::TransferStatus { transfer_id, .. } => transfer_id.as_deref().unwrap_or(""),
            Self::InboxList | Self::InboxClear => "",
        }
    }

    /// Whether the request leaves everything as it is.
    const fn only_looks(&self) -> bool {
        matches!(self, Self::TransferStatus { .. } | Self::InboxList)
    }

    /// Tells two requests under one transaction id apart.
    fn fingerprint(&self) -> Result<String, TransferServiceError> {
        let request = serde_json::to_vec(self)
            .map_err(|error| internal(format!("encode the request: {error}")))?;
        Ok(hex::encode(Sha256::digest(request)))
    }
}

// ---------------------------------------------------------------------------
// Errors and names
// ---------------------------------------------------------------------------

const CANCELLED: &str = "cancelled_before_publication";
const PUBLISHED_BEFORE_CANCEL: &str = "published_before_cancel";
const PUBLICATION_IN_PROGRESS: &str = "publication_in_progress";

fn internal(detail: impl Into<String>) -> TransferServiceError {
    TransferServiceError::Internal {
        detail: detail.into(),
    }
}

fn invalid(detail: impl Into<String>) -> TransferServiceError {
    TransferServiceError::InvalidArgument {
        detail: detail.into(),
    }
}

fn hidden(detail: impl Into<String>) -> TransferServiceError {
    TransferServiceError::ForbiddenHidden {
        visibility_state: VisibilityState::Hidden,
        detail: detail.into(),
    }
}

fn not_found(transfer_id: &str, detail: &str) -> TransferServiceError {
    TransferServiceError::NotFound {
        transfer_id: transfer_id.to_owned(),
        detail: detail.to_owned(),
    }
}

fn conflict(transfer_id: &str, detail: impl Into<String>) -> TransferServiceError {
    TransferServiceError::DuplicateConflict {
        transfer_id: transfer_id.to_owned(),
        detail: detail.into(),
    }
}

fn integrity(transfer_id: &str, detail: impl Into<String>) -> TransferServiceError {
    TransferServiceError::IntegrityFailed {
        transfer_id: transfer_id.to_owned(),
        detail: detail.into(),
    }
}

fn wrong_state(
    transfer_id: &str,
    current_state: &str,
    detail: impl Into<String>,
) -> TransferServiceError {
    TransferServiceError::InvalidStateTransition {
        transfer_id: transfer_id.to_owned(),
        current_state: current_state.to_owned(),
        detail: detail.into(),
    }
}

/// For names that become names of files.
fn check_id(value: &str, field: &str) -> Result<(), TransferServiceError> {
    if value.is_empty() || value.len() > 128 {
        return Err(invalid(format!("{field} must be 1..=128 bytes")));
    }
    let usual = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    if !value.bytes().all(usual) || value == "." || value.contains("..") {
        return Err(invalid(format!(
            "{field} contains disallowed characters: '{value}'"
        )));
    }
    Ok(())
}

fn check_label(value: &str, field: &str) -> Result<(), TransferServiceError> {
    if value.is_empty() || value.len() > 255 {
        return Err(invalid(format!("{field} must be 1..=255 bytes")));
    }
    Ok(())
}

fn check_file_name(name: &str) -> Result<(), TransferServiceError> {
    if is_safe_single_filename(name) {
        Ok(())
    } else {
        Err(invalid(format!("unsafe filename '{name}'")))
    }
}

// ---------------------------------------------------------------------------
// Callers and the paths that they name
// ---------------------------------------------------------------------------

/// The one that a request comes from.
struct Caller {
    credential: CallerCredential,
    /// Whether the caller is on this machine.
    local: bool,
}

impl Caller {
    fn needs(&self, scope: CallerScope, name: &str) -> Result<(), TransferServiceError> {
        if self.credential.has_scope(scope) {
            Ok(())
        } else {
            Err(hidden(format!("caller lacks {name} scope")))
        }
    }

    /// Whether the caller may work with what `owner` has.
    fn acts_for(&self, owner: &str) -> bool {
        self.credential.is_admin() || self.credential.caller_id == owner
    }
}

/// A path of a request that the caller may name.
#[derive(Debug, Clone)]
struct NamedPath {
    /// No link may lead out of here. `None` for an administrator on this machine.
    root: Option<PathBuf>,
    path: PathBuf,
}

impl NamedPath {
    /// Decides by the names alone. Links show up when the path is used.
    fn new(
        caller: &Caller,
        root: Option<&PathBuf>,
        path: &Path,
    ) -> Result<Self, TransferServiceError> {
        if path.as_os_str().is_empty() {
            return Err(invalid("a path cannot be empty"));
        }
        if path.components().any(|part| part == Component::ParentDir) {
            return Err(invalid(format!(
                "a path must not contain '..': {}",
                path.display()
            )));
        }
        if caller.local && caller.credential.is_admin() {
            let path = root.map_or_else(|| path.to_path_buf(), |root| root.join(path));
            if !path.is_absolute() {
                return Err(invalid(format!(
                    "a path must be absolute: {}",
                    path.display()
                )));
            }
            return Ok(Self { root: None, path });
        }
        let Some(root) = root else {
            return Err(hidden(
                "this caller has no directory below which it may name a path",
            ));
        };
        let way = if path.has_root() || path.is_absolute() {
            // A path can also be given as the system spells it.
            let spelled = path.strip_prefix(root).map(Path::to_path_buf);
            spelled.or_else(|error| {
                let root = fs::canonicalize(root).map_err(|_| error.clone())?;
                path.strip_prefix(root).map(Path::to_path_buf)
            })
        } else {
            Ok(path.to_path_buf())
        };
        let way = way.map_err(|_| {
            hidden(format!(
                "'{}' is not below the directory of this caller",
                path.display()
            ))
        })?;
        Ok(Self {
            root: Some(root.clone()),
            path: root.join(way),
        })
    }

    /// Opens the file for reading, if it is a regular one, and gives its length.
    fn open(&self) -> io::Result<(File, u64)> {
        let Some(root) = &self.root else {
            return open_regular_file(&self.path);
        };
        let way = self.path.strip_prefix(root).map_err(io::Error::other)?;
        let (Some(directory), Some(name)) = (way.parent(), way.file_name()) else {
            return Err(io::Error::other("not a regular file"));
        };
        Directory::open(root)?
            .beneath(directory, false)?
            .open_file(name)
    }

    /// Where a file goes that has the name `file_name`, unless the path gives it another one.
    fn place(&self, file_name: &str) -> io::Result<(Directory, OsString)> {
        let no_name = || io::Error::new(io::ErrorKind::InvalidInput, "the path names no file");
        let Some(root) = &self.root else {
            if self.path.is_dir() {
                return Ok((Directory::open(&self.path)?, file_name.into()));
            }
            let directory = self.path.parent().ok_or_else(no_name)?;
            let name = self.path.file_name().ok_or_else(no_name)?;
            create_dir_durably(directory, |directory| fs::create_dir_all(directory))?;
            return Ok((Directory::open(directory)?, name.to_owned()));
        };
        let way = self.path.strip_prefix(root).map_err(io::Error::other)?;
        let root = Directory::open(root)?;
        if let Ok(directory) = root.beneath(way, false) {
            return Ok((directory, file_name.into()));
        }
        let directory = root.beneath(way.parent().ok_or_else(no_name)?, true)?;
        let name = way.file_name().ok_or_else(no_name)?;
        Ok((directory, name.to_owned()))
    }

    /// What it means that the path could not be used.
    fn unusable(&self, what: &str, error: &io::Error) -> TransferServiceError {
        let detail = format!("{what} '{}': {error}", self.path.display());
        if error.kind() == io::ErrorKind::PermissionDenied {
            hidden(detail)
        } else {
            invalid(detail)
        }
    }
}

// ---------------------------------------------------------------------------
// Contents
// ---------------------------------------------------------------------------

/// Reads the next `len` bytes of `file` and hands them on piece by piece.
fn read_bytes(
    file: &mut File,
    len: u64,
    mut piece_read: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let sized =
        |len: u64| usize::try_from(len).map_or(MAX_PIECE_BYTES, |len| len.min(MAX_PIECE_BYTES));
    let mut buffer = vec![0; sized(len)];
    let mut rest = len;
    while rest > 0 {
        let piece = &mut buffer[..sized(rest)];
        file.read_exact(piece)?;
        piece_read(piece)?;
        rest -= piece.len() as u64;
    }
    Ok(())
}

fn hash_bytes(file: &mut File, len: u64) -> io::Result<Sha256> {
    let mut hasher = Sha256::new();
    read_bytes(file, len, |piece| {
        hasher.update(piece);
        Ok(())
    })?;
    Ok(hasher)
}

/// The digest of what `hasher` has seen so far.
fn digest(hasher: &Sha256) -> String {
    hex::encode(hasher.clone().finalize())
}

/// A file that is sent, or about to be.
struct Source {
    file: File,
    len: u64,
    sha256: String,
    /// What has been read, and its digest.
    read: u64,
    hasher: Sha256,
}

impl Source {
    /// Reads the file once. What is sent afterwards comes from the same open file.
    fn open(named: &NamedPath) -> io::Result<Self> {
        let (mut file, len) = named.open()?;
        let sha256 = digest(&hash_bytes(&mut file, len)?);
        Ok(Self {
            file,
            len,
            sha256,
            read: 0,
            hasher: Sha256::new(),
        })
    }

    /// Goes to `position`, over what is before it.
    fn skip_to(&mut self, position: u64) -> io::Result<()> {
        self.file.rewind()?;
        self.hasher = hash_bytes(&mut self.file, position)?;
        self.read = position;
        Ok(())
    }

    fn next_piece(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let rest = usize::try_from(self.len - self.read).unwrap_or(usize::MAX);
        let mut piece = vec![0; size.min(rest)];
        self.file.read_exact(&mut piece)?;
        self.hasher.update(&piece);
        self.read += piece.len() as u64;
        Ok(piece)
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Why somebody who works on a transfer has to stop.
#[derive(Debug, Clone)]
enum Withdrawn {
    Cancelled {
        reason: String,
    },
    /// A new connection of the sender goes on with it.
    Replaced,
}

impl Withdrawn {
    fn error(&self, transfer_id: &str) -> TransferServiceError {
        match self {
            Self::Cancelled { reason } => {
                let detail = format!("cancelled before publication: {reason}");
                wrong_state(transfer_id, CANCELLED, detail)
            }
            Self::Replaced => wrong_state(
                transfer_id,
                "in_progress",
                "a new connection has taken this transfer over",
            ),
        }
    }
}

type Running = service_session::Running<Withdrawn>;

/// A request that is being carried out.
struct Underway {
    fingerprint: String,
    answer: OnceLock<ControlResponse>,
    changed: Notify,
}

impl Underway {
    async fn answer(&self) -> ControlResponse {
        let mut answer = None;
        self.changed
            .wait_until(|| {
                answer = self.answer.get().cloned();
                answer.is_some()
            })
            .await;
        answer.unwrap_or_else(|| ControlResponse::Error(internal("no answer")))
    }
}

/// Belongs to the task that carries out a request. Whoever waits for the answer gets one, also when
/// the task ends early.
struct Settle {
    shared: Arc<Shared>,
    key: String,
    underway: Arc<Underway>,
}

impl Drop for Settle {
    fn drop(&mut self) {
        let interrupted = internal("the service stopped before the request was carried out");
        let _ = self
            .underway
            .answer
            .set(ControlResponse::Error(interrupted));
        self.shared.state.lock().underway.remove(&self.key);
        self.underway.changed.notify_waiters();
    }
}

#[derive(Default)]
struct State {
    clock_override_secs: Option<u64>,
    transfers: BTreeMap<String, TransferRecord>,
    inbox: BTreeMap<String, InboxEntryRecord>,
    /// The answers that were recorded, by [`transaction_key`].
    transactions: BTreeMap<String, StoredTransactionOutcome>,
    /// The requests that are being carried out, by [`transaction_key`].
    underway: BTreeMap<String, Arc<Underway>>,
    /// The transfers that somebody is working on.
    running: BTreeMap<String, Arc<Running>>,
    drop_next_reply_txs: BTreeSet<String>,
}

impl State {
    fn now(&self) -> u64 {
        self.clock_override_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        })
    }
}

fn transaction_key(caller: &str, transaction_id: &str) -> String {
    format!("{caller}:{transaction_id}")
}

/// The only one who works on a transfer, on this side of it.
struct Attempt {
    shared: Arc<Shared>,
    transfer_id: String,
    running: Arc<Running>,
    /// Whether the receiver has heard of a cancel, or has cancelled the transfer itself.
    receiver_knows: AtomicBool,
}

impl Attempt {
    /// Fails with the one who is at work already.
    fn begin(shared: &Arc<Shared>, transfer_id: &str) -> Result<Self, Arc<Running>> {
        let mut state = shared.state.lock();
        if let Some(running) = state.running.get(transfer_id) {
            return Err(Arc::clone(running));
        }
        let running = Arc::new(Running::default());
        let transfer_id = transfer_id.to_owned();
        state
            .running
            .insert(transfer_id.clone(), Arc::clone(&running));
        Ok(Self {
            shared: Arc::clone(shared),
            transfer_id,
            running,
            receiver_knows: AtomicBool::new(false),
        })
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.running.remove(&self.transfer_id);
        // On the disk it may still be in progress. That means the same after a restart.
        if let Some(record) = state.transfers.get_mut(&self.transfer_id)
            && record.state == TransferLifecycleState::InProgress
        {
            record.state = TransferLifecycleState::Checkpointed;
        }
        drop(state);
        self.running.finish();
    }
}

/// What the connections of a service share. The methods that are not `async` and touch files block,
/// so they run in the blocking pool.
struct Shared {
    data_dir: PathBuf,
    callers: BTreeMap<String, CallerCredential>,
    accounts_at_peers: BTreeMap<String, AccountAtPeer>,
    chunk_size: usize,
    default_inbox_ttl_secs: u64,
    staged_inbox: bool,
    outbound: ServiceClientCarrier,
    /// Held while something changes that is on the disk, and taken before `state`.
    files: Mutex<()>,
    /// Never held while a file is read or written.
    state: Mutex<State>,
}

/// The one who may change what is on the disk. The disk comes first, then the memory, so nobody
/// sees what a crash could undo.
struct Writer<'a> {
    shared: &'a Shared,
    _files: MutexGuard<'a, ()>,
}

const TRANSFERS: &str = "state/transfers";
const INBOX: &str = "state/inbox";
const LEDGER: &str = "transactions.json";
const STAGING: &str = "staging";
const INBOX_STAGED: &str = "inbox/staged";
const INBOX_ACCEPTED: &str = "inbox/accepted";
const PUBLISHED: &str = "published";

/// Reads the records in `directory`, which are named after their ids.
fn load_records<T: DeserializeOwned>(
    directory: &Path,
    what: &str,
    id_of: impl Fn(&T) -> &str,
) -> Result<BTreeMap<String, T>, TransferServiceError> {
    let failed = |error: io::Error| internal(format!("read '{}': {error}", directory.display()));
    let mut records = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(failed)? {
        let path = entry.map_err(failed)?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.starts_with('.') && name.ends_with(".tmp") {
            // Left by a service that was killed while it wrote.
            fs::remove_file(&path).map_err(failed)?;
        } else if let Some(id) = name.strip_suffix(".json") {
            let corrupt = |why: &str| integrity(id, format!("corrupt durable {what}: {why}"));
            let record: T = serde_json::from_slice(&fs::read(&path).map_err(failed)?)
                .map_err(|error| corrupt(&error.to_string()))?;
            if id_of(&record) != id {
                return Err(corrupt("it belongs to another id"));
            }
            records.insert(id.to_owned(), record);
        }
    }
    Ok(records)
}

fn load_ledger(
    directory: &Path,
) -> Result<BTreeMap<String, StoredTransactionOutcome>, TransferServiceError> {
    let failed = |error: io::Error| internal(format!("read '{}': {error}", directory.display()));
    remove_leftovers(directory, LEDGER).map_err(failed)?;
    match fs::read(directory.join(LEDGER)) {
        Ok(ledger) => serde_json::from_slice(&ledger).map_err(|error| {
            integrity(
                "transactions",
                format!("corrupt transactions ledger: {error}"),
            )
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(failed(error)),
    }
}

impl Shared {
    fn open(config: &TransferServiceConfig) -> Result<Self, TransferServiceError> {
        for (name, caller) in &config.callers {
            check_label(name, "caller_id")?;
            if *name != caller.caller_id {
                let known_as = &caller.caller_id;
                return Err(invalid(format!(
                    "caller '{known_as}' is listed as '{name}'"
                )));
            }
            if caller.secret.is_empty() {
                return Err(invalid(format!("the secret of caller '{name}' is empty")));
            }
            for root in [&caller.source_root, &caller.destination_root] {
                if root.as_ref().is_some_and(|root| !root.is_absolute()) {
                    return Err(invalid(format!(
                        "a root of caller '{name}' is not absolute"
                    )));
                }
            }
        }
        for (recipient, account) in &config.accounts_at_peers {
            check_label(recipient, "recipient")?;
            check_label(&account.caller_id, "caller_id")?;
            let secret = &account.secret;
            let administrator =
                |caller: &&CallerCredential| caller.is_admin() && caller.secret == *secret;
            if secret.is_empty() {
                return Err(invalid(format!(
                    "the secret of the account at the service of '{recipient}' is empty"
                )));
            }
            if let Some(caller) = config.callers.values().find(administrator) {
                let caller = &caller.caller_id;
                return Err(invalid(format!(
                    "the account at the service of '{recipient}' has the secret of the \
                     administrator '{caller}'"
                )));
            }
        }
        let data_dir = std::path::absolute(&config.data_dir)
            .map_err(|error| internal(format!("find the data directory: {error}")))?;
        for name in [
            TRANSFERS,
            INBOX,
            STAGING,
            INBOX_STAGED,
            INBOX_ACCEPTED,
            PUBLISHED,
        ] {
            let directory = data_dir.join(name);
            create_dir_durably(&directory, create_private_dir)
                .map_err(|error| internal(format!("create '{}': {error}", directory.display())))?;
        }

        let mut transfers =
            load_records(&data_dir.join(TRANSFERS), "transfer checkpoint", |record| {
                let record: &TransferRecord = record;
                &record.transfer_id
            })?;
        for record in transfers.values_mut() {
            if record.state == TransferLifecycleState::InProgress {
                record.state = TransferLifecycleState::Checkpointed;
            }
        }
        let inbox = load_records(&data_dir.join(INBOX), "inbox record", |entry| {
            let entry: &InboxEntryRecord = entry;
            &entry.transfer_id
        })?;
        let state = State {
            clock_override_secs: config.initial_clock_override_secs,
            transactions: load_ledger(&data_dir.join("state"))?,
            transfers,
            inbox,
            ..State::default()
        };
        let shared = Self {
            data_dir,
            callers: config.callers.clone(),
            accounts_at_peers: config.accounts_at_peers.clone(),
            chunk_size: config.chunk_size,
            default_inbox_ttl_secs: config.default_inbox_ttl_secs.max(1),
            staged_inbox: config.staged_inbox,
            outbound: config.outbound_carrier.clone(),
            files: Mutex::new(()),
            state: Mutex::new(state),
        };

        let writer = shared.writer();
        let records: Vec<_> = shared.state.lock().transfers.values().cloned().collect();
        for record in records {
            writer.complete_publication(record)?;
        }
        writer.expire_entries()?;
        drop(writer);
        Ok(shared)
    }

    fn writer(&self) -> Writer<'_> {
        Writer {
            shared: self,
            _files: self.files.lock(),
        }
    }

    fn transfer(&self, transfer_id: &str) -> Option<TransferRecord> {
        self.state.lock().transfers.get(transfer_id).cloned()
    }

    /// Where the file of a transfer goes that arrives here.
    fn arrival_path(&self, record: &TransferRecord) -> PathBuf {
        let to = if self.staged_inbox {
            INBOX_STAGED
        } else {
            PUBLISHED
        };
        self.data_dir
            .join(to)
            .join(&record.transfer_id)
            .join(&record.file_name)
    }

    /// Runs `work`, which blocks, in the blocking pool.
    async fn in_pool<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Arc<Self>) -> T + Send + 'static,
    ) -> T {
        let shared = Arc::clone(self);
        spawn_blocking(move || work(&shared)).await
    }
}

impl Writer<'_> {
    fn write<T: Serialize>(
        &self,
        kind: &str,
        id: &str,
        record: &T,
    ) -> Result<(), TransferServiceError> {
        let path = self.shared.data_dir.join(kind).join(format!("{id}.json"));
        serde_json::to_vec_pretty(record)
            .map_err(io::Error::from)
            .and_then(|json| replace_file(&path, &json, private_file()))
            .map_err(|error| internal(format!("write '{}': {error}", path.display())))
    }

    fn put_transfer(
        &self,
        mut record: TransferRecord,
    ) -> Result<TransferRecord, TransferServiceError> {
        record.updated_at_epoch_secs = self.shared.state.lock().now();
        self.write(TRANSFERS, &record.transfer_id, &record)?;
        let id = record.transfer_id.clone();
        let mut state = self.shared.state.lock();
        state.transfers.insert(id, record.clone());
        Ok(record)
    }

    fn put_entry(
        &self,
        mut entry: InboxEntryRecord,
    ) -> Result<InboxEntryRecord, TransferServiceError> {
        entry.updated_at_epoch_secs = self.shared.state.lock().now();
        self.write(INBOX, &entry.transfer_id, &entry)?;
        let id = entry.transfer_id.clone();
        self.shared.state.lock().inbox.insert(id, entry.clone());
        Ok(entry)
    }

    /// Records the answer to a request, so that a repetition gets it too.
    fn put_answer(
        &self,
        key: &str,
        fingerprint: &str,
        response: &ControlResponse,
    ) -> Result<(), TransferServiceError> {
        // The request is still under way, so nobody gets the answer from here yet.
        let ledger = {
            let mut state = self.shared.state.lock();
            let outcome = StoredTransactionOutcome {
                request_fingerprint: fingerprint.to_owned(),
                recorded_at_epoch_secs: state.now(),
                response: response.clone(),
            };
            state.transactions.insert(key.to_owned(), outcome);
            serde_json::to_vec(&state.transactions)
        };
        let path = self.shared.data_dir.join("state").join(LEDGER);
        ledger
            .map_err(io::Error::from)
            .and_then(|ledger| replace_file(&path, &ledger, private_file()))
            .map_err(|error| {
                self.shared.state.lock().transactions.remove(key);
                internal(format!("write '{}': {error}", path.display()))
            })
    }

    /// Whether a new transfer or inbox entry can have this id. Files are named after ids, and not
    /// every file system tells upper and lower case apart.
    fn check_unused(&self, id: &str) -> Result<(), TransferServiceError> {
        let state = self.shared.state.lock();
        let mut known = state.transfers.keys().chain(state.inbox.keys());
        if known.any(|known| known.eq_ignore_ascii_case(id)) {
            return Err(conflict(id, "transfer_id is already in use"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// How a request under a transaction id stands.
enum Standing {
    Recorded(ControlResponse),
    Underway(Arc<Underway>),
    New(Settle),
}

impl Shared {
    fn standing(
        self: &Arc<Self>,
        caller: &Caller,
        transaction_id: &str,
        fingerprint: &str,
    ) -> Result<Standing, TransferServiceError> {
        let other = || {
            conflict(
                transaction_id,
                format!(
                    "transaction_id '{transaction_id}' was already committed for a different request"
                ),
            )
        };
        let owner = &caller.credential.caller_id;
        let key = transaction_key(owner, transaction_id);
        let mut state = self.state.lock();
        if let Some(underway) = state.underway.get(&key) {
            return if underway.fingerprint == fingerprint {
                Ok(Standing::Underway(Arc::clone(underway)))
            } else {
                Err(other())
            };
        }
        if let Some(recorded) = state.transactions.get(&key) {
            return if recorded.request_fingerprint == fingerprint {
                let response = recorded.response.clone();
                Ok(Standing::Recorded(response.with_idempotent_replay()))
            } else {
                Err(other())
            };
        }
        // An id has no colon, so everything up to the last one is the caller.
        let of_caller = |key: &&String| {
            key.rsplit_once(':')
                .is_some_and(|(caller, _)| caller == owner)
        };
        if state.underway.keys().filter(of_caller).count() >= MAX_UNDERWAY_PER_CALLER {
            return Err(TransferServiceError::Unavailable {
                endpoint: CONTROL_SERVICE.name.to_owned(),
                detail: "too many requests of this caller are being carried out".to_owned(),
            });
        }
        let underway = Arc::new(Underway {
            fingerprint: fingerprint.to_owned(),
            answer: OnceLock::new(),
            changed: Notify::new(),
        });
        state.underway.insert(key.clone(), Arc::clone(&underway));
        Ok(Standing::New(Settle {
            shared: Arc::clone(self),
            key,
            underway,
        }))
    }

    /// Carries out a request that changes something, once, and in a task of its own: it goes on
    /// when the caller leaves.
    async fn carry_out(
        self: &Arc<Self>,
        cx: &Cx,
        session: &mut Session,
        caller: Caller,
        transaction_id: String,
        request: ControlRequest,
    ) -> Result<ControlResponse, SessionError> {
        let standing = request
            .fingerprint()
            .and_then(|fingerprint| self.standing(&caller, &transaction_id, &fingerprint));
        let settle = match standing {
            Ok(Standing::New(settle)) => settle,
            Ok(Standing::Underway(underway)) => {
                let answer = session.working(cx, underway.answer()).await?;
                return Ok(answer.with_idempotent_replay());
            }
            Ok(Standing::Recorded(response)) => return Ok(response),
            Err(error) => return Ok(ControlResponse::Error(error)),
        };
        let underway = Arc::clone(&settle.underway);
        let shared = Arc::clone(self);
        let task = cx.spawn(move |cx| async move {
            let done = Box::pin(shared.perform(&cx, caller, &transaction_id, request)).await;
            let response = done.unwrap_or_else(ControlResponse::Error);
            shared.in_pool(move |_| settle.with(response)).await;
        });
        if let Err(error) = task {
            return Ok(ControlResponse::Error(internal(format!(
                "start a task for the request: {error}"
            ))));
        }
        session.working(cx, underway.answer()).await
    }

    /// Does what `request` asks for.
    async fn perform(
        self: &Arc<Self>,
        cx: &Cx,
        caller: Caller,
        transaction_id: &str,
        request: ControlRequest,
    ) -> Result<ControlResponse, TransferServiceError> {
        let tx = transaction_id.to_owned();
        match request {
            ControlRequest::StartTransfer(request) => {
                let stop_after = request.stop_after_chunks;
                let begun = self.in_pool(move |shared| shared.begin_start(&caller, request));
                let begun = begun.await?;
                self.send(cx, tx, begun, false, stop_after).await
            }
            ControlRequest::Resume {
                transfer_id,
                force,
                verbose: _,
                remote_data_addr,
            } => {
                let begun = self.in_pool(move |shared| {
                    shared.begin_resume(&caller, &transfer_id, remote_data_addr)
                });
                let begun = begun.await?;
                self.send(cx, tx, begun, force, None).await
            }
            ControlRequest::Cancel {
                transfer_id,
                reason,
                force,
            } => {
                let caller = Arc::new(caller);
                self.cancel(cx, &caller, tx, transfer_id, reason, force)
                    .await
            }
            ControlRequest::TransferStatus {
                transfer_id,
                explain: _,
            } => self.status(&caller, transfer_id.as_deref()),
            ControlRequest::InboxList => {
                self.in_pool(move |shared| shared.inbox_list(&caller)).await
            }
            ControlRequest::InboxAccept {
                transfer_id,
                destination,
            } => {
                let accepted = self.in_pool(move |shared| {
                    shared.inbox_accept(&caller, tx, &transfer_id, destination.as_deref())
                });
                accepted.await
            }
            ControlRequest::InboxReject {
                transfer_id,
                reason,
            } => {
                let rejected = self
                    .in_pool(move |shared| shared.inbox_reject(&caller, tx, &transfer_id, reason));
                rejected.await
            }
            ControlRequest::InboxClear => {
                self.in_pool(move |shared| shared.inbox_clear(&caller, tx))
                    .await
            }
            ControlRequest::StageInboxEntry(request) => {
                self.in_pool(move |shared| shared.stage(&caller, request))
                    .await
            }
        }
    }
}

impl Settle {
    /// Records `response`, unless it settles nothing, and gives it to those who wait.
    fn with(self, response: ControlResponse) {
        let settled = match &response {
            ControlResponse::Error(_) => false,
            ControlResponse::Cancel(cancel) => cancel.status != PUBLICATION_IN_PROGRESS,
            _ => true,
        };
        let recorded = if settled {
            let fingerprint = &self.underway.fingerprint;
            let writer = self.shared.writer();
            writer.put_answer(&self.key, fingerprint, &response)
        } else {
            Ok(())
        };
        let answer = recorded.map_or_else(ControlResponse::Error, |()| response);
        let _ = self.underway.answer.set(answer);
    }
}

// ---------------------------------------------------------------------------
// The sender's side
// ---------------------------------------------------------------------------

/// A transfer that is about to be sent.
enum Begun {
    /// There is nothing left to send.
    Published(TransferRecord),
    Sending(Attempt, TransferRecord, Source),
}

/// How an attempt to send a file went that did not fail.
struct Sent {
    status: &'static str,
    /// What the receiver had before.
    from: u64,
    bytes: u64,
}

/// What the receiver has when an attempt begins.
enum Reached {
    Position(Session, TransferRecord),
    Published(TransferRecord),
}

/// Whether the file of `record` can still be sent. `false` if it is published already.
fn can_go_on(record: &TransferRecord) -> Result<bool, TransferServiceError> {
    match record.state {
        TransferLifecycleState::Published => Ok(false),
        TransferLifecycleState::CancelledBeforePublication => Err(wrong_state(
            &record.transfer_id,
            CANCELLED,
            "cannot resume a transfer that was cancelled before publication",
        )),
        TransferLifecycleState::InProgress
        | TransferLifecycleState::Checkpointed
        | TransferLifecycleState::Failed => Ok(true),
    }
}

impl Shared {
    /// Looks at what a caller wants to send, and takes the transfer up.
    fn begin_start(
        self: &Arc<Self>,
        caller: &Caller,
        request: StartTransferRequest,
    ) -> Result<Begun, TransferServiceError> {
        caller.needs(CallerScope::TransferOwner, "transfer_owner")?;
        let transfer_id = request.transfer_id;
        check_id(&transfer_id, "transfer_id")?;
        check_label(&request.recipient, "recipient")?;
        let root = caller.credential.source_root.as_ref();
        let named = NamedPath::new(caller, root, &request.source_path)?;
        let file_name = named.path.file_name().and_then(|name| name.to_str());
        let file_name =
            file_name.ok_or_else(|| invalid("source path has no valid UTF-8 filename"))?;
        check_file_name(file_name)?;
        let owner = &caller.credential.caller_id;
        let account = self.account_at_peer(&request.recipient, owner)?;
        let source =
            Source::open(&named).map_err(|error| named.unusable("cannot read source", &error))?;

        let writer = self.writer();
        let record = if let Some(existing) = self.transfer(&transfer_id) {
            if existing.owner != *owner {
                return Err(hidden("transfer_id is owned by another caller"));
            }
            if existing.expected_sha256 != source.sha256 {
                return Err(conflict(
                    &transfer_id,
                    "transfer_id already exists with a different content SHA-256",
                ));
            }
            if existing.direction != TransferDirection::Send
                || existing.recipient != request.recipient
                || existing.file_name != file_name
            {
                return Err(conflict(
                    &transfer_id,
                    "transfer_id already bound to different payload metadata",
                ));
            }
            if !can_go_on(&existing)? {
                return Ok(Begun::Published(existing));
            }
            existing
        } else {
            writer.check_unused(&transfer_id)?;
            let now = self.state.lock().now();
            TransferRecord {
                transfer_id,
                owner: owner.clone(),
                recipient: request.recipient,
                direction: TransferDirection::Send,
                source_path: None,
                source_root: None,
                remote_data_addr: None,
                remote_caller_id: None,
                file_name: file_name.to_owned(),
                total_bytes: source.len,
                expected_sha256: source.sha256.clone(),
                chunk_size: request
                    .chunk_size
                    .unwrap_or(self.chunk_size)
                    .clamp(MIN_PIECE_BYTES, MAX_PIECE_BYTES),
                bytes_checkpointed: 0,
                chunks_checkpointed: 0,
                verified_prefix_sha256: digest(&Sha256::new()),
                staging_path: None,
                published_path: None,
                published_sha256: None,
                publication_count: 0,
                publication_requested: false,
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
                expires_at_epoch_secs: request.expires_at_epoch_secs,
                failure_detail: None,
            }
        };
        let record = TransferRecord {
            source_path: Some(named.path),
            source_root: named.root,
            remote_data_addr: Some(request.remote_data_addr),
            remote_caller_id: Some(account.caller_id),
            ..record
        };
        self.take_up(&writer, record, source)
    }

    /// Looks up a transfer that `caller` may go on with or cancel.
    fn transfer_of(
        &self,
        caller: &Caller,
        transfer_id: &str,
        missing: &str,
    ) -> Result<TransferRecord, TransferServiceError> {
        caller.needs(CallerScope::TransferOwner, "transfer_owner")?;
        check_id(transfer_id, "transfer_id")?;
        let record = self.transfer(transfer_id);
        let record = record.ok_or_else(|| not_found(transfer_id, missing))?;
        if !caller.acts_for(&record.owner) {
            return Err(hidden("transfer belongs to another caller"));
        }
        Ok(record)
    }

    fn begin_resume(
        self: &Arc<Self>,
        caller: &Caller,
        transfer_id: &str,
        remote_data_addr: Option<String>,
    ) -> Result<Begun, TransferServiceError> {
        let missing = "no durable transfer checkpoint found for this ID";
        let record = self.transfer_of(caller, transfer_id, missing)?;
        if !can_go_on(&record)? {
            return Ok(Begun::Published(record));
        }
        if record.direction != TransferDirection::Send {
            return Err(wrong_state(
                transfer_id,
                record.state.as_str(),
                "resume must be invoked against the sender transfer service holding the source file",
            ));
        }
        let named = self.source_of(&record)?;
        let source = Source::open(&named).map_err(|error| {
            let path = named.path.display();
            integrity(
                transfer_id,
                format!("source file missing on resume: {path}: {error}"),
            )
        })?;
        if source.len != record.total_bytes || source.sha256 != record.expected_sha256 {
            return Err(integrity(
                transfer_id,
                format!(
                    "source file changed since transfer start: expected {} bytes ({}), observed {} \
                     bytes ({})",
                    record.total_bytes, record.expected_sha256, source.len, source.sha256
                ),
            ));
        }

        let writer = self.writer();
        // Much can have happened while the file was read.
        let record = self.transfer_of(caller, transfer_id, missing)?;
        if !can_go_on(&record)? {
            return Ok(Begun::Published(record));
        }
        let record = TransferRecord {
            resume_count: record.resume_count.saturating_add(1),
            remote_data_addr: remote_data_addr.or(record.remote_data_addr),
            ..record
        };
        self.take_up(&writer, record, source)
    }

    /// As whom this service goes to the service of `recipient` when `owner` sends something.
    fn account_at_peer(
        &self,
        recipient: &str,
        owner: &str,
    ) -> Result<AccountAtPeer, TransferServiceError> {
        let owner = self.callers.get(owner);
        let owner = owner
            .ok_or_else(|| hidden("the owner of the transfer is no caller of this service"))?;
        if let Some(account) = self.accounts_at_peers.get(recipient) {
            return Ok(account.clone());
        }
        if owner.is_admin() {
            return Err(invalid(format!(
                "this service has no account at the service of {recipient:?}, and the secret of an \
                 administrator stays here"
            )));
        }
        Ok(AccountAtPeer {
            caller_id: owner.caller_id.clone(),
            secret: owner.secret.clone(),
        })
    }

    /// The source of a transfer, if its owner may still name it.
    fn source_of(&self, record: &TransferRecord) -> Result<NamedPath, TransferServiceError> {
        let path = record.source_path.clone();
        let path = path.ok_or_else(|| invalid("transfer record has no source_path for sending"))?;
        let owner = self.callers.get(&record.owner);
        let allowed = owner.is_some_and(|owner| match &record.source_root {
            Some(root) => owner.source_root.as_ref() == Some(root),
            None => owner.is_admin(),
        });
        if !allowed {
            return Err(hidden(
                "the owner of the transfer may no longer name its source",
            ));
        }
        Ok(NamedPath {
            root: record.source_root.clone(),
            path,
        })
    }

    fn take_up(
        self: &Arc<Self>,
        writer: &Writer<'_>,
        record: TransferRecord,
        source: Source,
    ) -> Result<Begun, TransferServiceError> {
        let attempt = Attempt::begin(self, &record.transfer_id).map_err(|_| {
            wrong_state(
                &record.transfer_id,
                "in_progress",
                "an attempt to send this transfer is under way",
            )
        })?;
        let record = writer.put_transfer(TransferRecord {
            state: TransferLifecycleState::InProgress,
            failure_detail: None,
            ..record
        })?;
        Ok(Begun::Sending(attempt, record, source))
    }

    /// Sends what is left of a file, and says how that went.
    async fn send(
        self: &Arc<Self>,
        cx: &Cx,
        transaction_id: String,
        begun: Begun,
        force: bool,
        stop_after_chunks: Option<u64>,
    ) -> Result<ControlResponse, TransferServiceError> {
        let (record, sent) = match begun {
            Begun::Published(record) => {
                let from = record.resumed_from_bytes;
                let sent = Sent {
                    status: "already_published",
                    from: from.unwrap_or(record.bytes_checkpointed),
                    bytes: 0,
                };
                (record, sent)
            }
            Begun::Sending(attempt, record, source) => {
                let talk = self.talk(cx, &attempt, record, source, force, stop_after_chunks);
                let running = &attempt.running;
                let sent = match running.unless_withdrawn(cx, WITHDRAWAL_GRACE, talk).await {
                    Some(sent) => sent,
                    None => Err(attempt.withdrawn()),
                };
                let failure = sent.as_ref().err().map(ToString::to_string);
                let receiver_knows = attempt.receiver_knows.load(Ordering::Acquire);
                let record = self.in_pool(move |shared| shared.set_down(attempt, failure));
                let record = record.await;
                if !receiver_knows && let Ok(record) = &record {
                    self.tell_later(cx, record);
                }
                let sent = sent?;
                (record?, sent)
            }
        };
        let path = record.published_path.as_ref();
        Ok(ControlResponse::TransferOperation(
            TransferOperationResponse {
                transaction_id,
                status: sent.status.to_owned(),
                outcome: record.outcome_label().to_owned(),
                resumed_from_bytes: sent.from,
                bytes_transferred_this_attempt: sent.bytes,
                bytes_checkpointed: record.bytes_checkpointed,
                total_bytes: record.total_bytes,
                chunks_checkpointed: record.chunks_checkpointed,
                expected_sha256: record.expected_sha256.clone(),
                published: record.state == TransferLifecycleState::Published,
                publication_count: record.publication_count,
                published_path: path.map(|path| path.display().to_string()),
                force,
                idempotent_replay: false,
                transfer_id: record.transfer_id,
            },
        ))
    }

    /// Ends an attempt. What it reached was in memory only.
    fn set_down(
        &self,
        attempt: Attempt,
        failure: Option<String>,
    ) -> Result<TransferRecord, TransferServiceError> {
        let writer = self.writer();
        let id = &attempt.transfer_id;
        let record = self.transfer(id);
        let mut record = record.ok_or_else(|| internal("transfer record disappeared"))?;
        if !record.state.is_terminal() {
            record.state = TransferLifecycleState::Checkpointed;
            record.failure_detail = failure;
            record = writer.put_transfer(record)?;
        }
        drop(attempt);
        Ok(record)
    }

    /// Offers a file to its receiver, sends what the receiver does not have, and asks it to publish
    /// the file.
    async fn talk(
        self: &Arc<Self>,
        cx: &Cx,
        attempt: &Attempt,
        record: TransferRecord,
        mut source: Source,
        force: bool,
        stop_after_chunks: Option<u64>,
    ) -> Result<Sent, TransferServiceError> {
        let id = attempt.transfer_id.clone();
        let (mut session, mut record) = match self.ask(cx, attempt, record, force).await? {
            Reached::Position(session, record) => (session, record),
            Reached::Published(record) => {
                return Ok(Sent {
                    status: "completed",
                    from: record.bytes_checkpointed,
                    bytes: 0,
                });
            }
        };
        let from = record.bytes_checkpointed;
        let skipped = self.in_pool(move |_| source.skip_to(from).map(|()| source));
        let skipped = session.working(cx, skipped).await;
        source = skipped
            .map_err(|error| lost(&record, "verify what the receiver has", error))?
            .map_err(|error| integrity(&id, format!("verify local prefix: {error}")))?;
        let here = digest(&source.hasher);
        if here != record.verified_prefix_sha256 {
            let there = &record.verified_prefix_sha256;
            return Err(integrity(
                &id,
                format!(
                    "checkpoint prefix SHA-256 mismatch at byte {from}: local {here}, peer {there}"
                ),
            ));
        }

        let mut chunks = 0;
        while source.read < source.len {
            if attempt.running.check().is_err() {
                return Err(self.take_back(cx, attempt, &mut session).await);
            }
            if stop_after_chunks.is_some_and(|stop| chunks >= stop) {
                return Ok(Sent {
                    status: "interrupted_checkpointed",
                    from,
                    bytes: source.read - from,
                });
            }
            let (offset, size) = (source.read, record.chunk_size);
            let read = self.in_pool(move |_| {
                let piece = source.next_piece(size);
                (source, piece)
            });
            let piece;
            (source, piece) = read.await;
            let piece = piece.map_err(|error| {
                let detail = format!("read source chunk at {offset}: {error}");
                integrity(&id, detail)
            })?;
            let sent = session.send_data(cx, &piece).await;
            sent.map_err(|error| lost(&record, "send a chunk", error))?;
            let position = match hear(cx, &mut session, &record).await? {
                ReceiverSays::Stored(position) => position,
                other => return Err(self.not_stored(attempt, &record, other).await),
            };
            chunks += 1;
            if position.bytes != source.read || position.sha256 != digest(&source.hasher) {
                return Err(integrity(
                    &id,
                    format!(
                        "after byte {} the receiver has {} bytes with SHA-256 {}",
                        source.read, position.bytes, position.sha256
                    ),
                ));
            }
            record = record.at(position);
            self.show(&record);
        }
        if digest(&source.hasher) != record.expected_sha256 {
            return Err(integrity(&id, "source file changed while it was sent"));
        }

        let asking = Arc::<str>::from(id.as_str());
        let asked = self.in_pool(move |shared| shared.writer().request_publication(&asking));
        if let Err(error) = asked.await {
            if attempt.running.check().is_err() {
                return Err(self.take_back(cx, attempt, &mut session).await);
            }
            return Err(error);
        }
        let sent = session.send(cx, &SenderSays::Finish).await;
        sent.map_err(|error| lost(&record, "send Finish", error))?;
        match hear(cx, &mut session, &record).await? {
            ReceiverSays::Published {
                path,
                sha256,
                count,
            } => {
                let published = self
                    .in_pool(move |shared| shared.writer().published(&id, path, &sha256, count));
                published.await?;
                Ok(Sent {
                    status: "completed",
                    from,
                    bytes: source.read - from,
                })
            }
            other => Err(self.not_stored(attempt, &record, other).await),
        }
    }

    /// Connects to the receiver of `record` and finds out what it has.
    async fn ask(
        self: &Arc<Self>,
        cx: &Cx,
        attempt: &Attempt,
        record: TransferRecord,
        force_restart: bool,
    ) -> Result<Reached, TransferServiceError> {
        let endpoint = record.remote_data_addr.clone();
        let endpoint =
            endpoint.ok_or_else(|| invalid("transfer record has no remote_data_addr"))?;
        let account = self.account_at_peer(&record.recipient, &record.owner)?;
        let target = ServiceTarget {
            service: DATA_SERVICE,
            endpoint,
            caller: account.caller_id,
            token: Zeroizing::new(account.secret),
            carrier: self.outbound.clone(),
        };
        let mut session = target
            .open(cx, CONNECT_TIME)
            .await
            .map_err(|error| lost(&record, "failed to connect to remote data endpoint", error))?;
        let offer = SenderSays::Offer(Offer {
            transfer_id: record.transfer_id.clone(),
            recipient: record.recipient.clone(),
            file_name: record.file_name.clone(),
            total_bytes: record.total_bytes,
            expected_sha256: record.expected_sha256.clone(),
            chunk_size: record.chunk_size,
            expires_at_epoch_secs: record.expires_at_epoch_secs,
            force_restart,
        });
        let sent = session.send(cx, &offer).await;
        sent.map_err(|error| lost(&record, "send the offer", error))?;
        let id = record.transfer_id.clone();
        match hear(cx, &mut session, &record).await? {
            ReceiverSays::Stored(position) => {
                let agreed = self.in_pool(move |shared| shared.writer().go_on_from(&id, position));
                match agreed.await {
                    Ok(record) => Ok(Reached::Position(session, record)),
                    Err(error) => {
                        // If the reason is a cancel, the receiver should know.
                        let _ = self.take_back(cx, attempt, &mut session).await;
                        Err(error)
                    }
                }
            }
            ReceiverSays::Published {
                path,
                sha256,
                count,
            } => {
                let published = self
                    .in_pool(move |shared| shared.writer().published(&id, path, &sha256, count));
                published.await.map(Reached::Published)
            }
            other => Err(self.not_stored(attempt, &record, other).await),
        }
    }

    /// Tells the receiver that the transfer was cancelled here, and gives the error for the one who
    /// wanted it sent.
    async fn take_back(
        self: &Arc<Self>,
        cx: &Cx,
        attempt: &Attempt,
        session: &mut Session,
    ) -> TransferServiceError {
        let Some(record) = self.transfer(&attempt.transfer_id) else {
            return internal("transfer record disappeared");
        };
        if record.state != TransferLifecycleState::CancelledBeforePublication {
            return attempt.withdrawn();
        }
        let reason = record.cancel_reason.clone().unwrap_or_default();
        let withdrawn = Withdrawn::Cancelled {
            reason: reason.clone(),
        };
        // It has been decided. Whether the receiver hears of it does not change that.
        if session
            .send(cx, &SenderSays::Withdraw { reason })
            .await
            .is_ok()
            && let Ok(ReceiverSays::Cancelled { .. }) = hear(cx, session, &record).await
        {
            attempt.receiver_knows.store(true, Ordering::Release);
        }
        withdrawn.error(&attempt.transfer_id)
    }

    /// Tells the receiver of `record` that the transfer was cancelled here, if it was. That happens
    /// in a task of its own: the cancel is decided, so nobody waits for this.
    fn tell_later(self: &Arc<Self>, cx: &Cx, record: &TransferRecord) {
        if record.state != TransferLifecycleState::CancelledBeforePublication
            || record.direction != TransferDirection::Send
        {
            return;
        }
        let (shared, record) = (Arc::clone(self), record.clone());
        // If no task can be started, the service is stopping.
        let _ = cx.spawn(move |cx| async move {
            for pause in TELLING_PAUSES {
                crate::time::sleep(cx.now(), pause).await;
                if cx.is_cancel_requested() {
                    return;
                }
                let Ok(attempt) = Attempt::begin(&shared, &record.transfer_id) else {
                    return;
                };
                // The receiver says what it has, and then hears that the transfer is cancelled.
                let _ = shared.ask(&cx, &attempt, record.clone(), false).await;
                if attempt.receiver_knows.load(Ordering::Acquire) {
                    return;
                }
            }
        });
    }

    /// What an answer means that is not the one hoped for.
    async fn not_stored(
        self: &Arc<Self>,
        attempt: &Attempt,
        record: &TransferRecord,
        answer: ReceiverSays,
    ) -> TransferServiceError {
        let id = record.transfer_id.clone();
        match answer {
            ReceiverSays::Refused { error } => error,
            ReceiverSays::Cancelled { reason } => {
                attempt.receiver_knows.store(true, Ordering::Release);
                let detail = format!("receiver cancelled transfer before publication: {reason}");
                let error = wrong_state(&id, CANCELLED, detail);
                let recorded = self.in_pool(move |shared| shared.writer().cancelled(&id, reason));
                recorded.await.err().unwrap_or(error)
            }
            ReceiverSays::Stored(_) | ReceiverSays::Published { .. } => lost(
                record,
                "read the receiver's answer",
                SessionError::Protocol("it does not fit the request".to_owned()),
            ),
        }
    }

    /// Lets others see how far a transfer is. The receiver has it on the disk, and tells when the
    /// next attempt begins.
    fn show(&self, record: &TransferRecord) {
        let mut state = self.state.lock();
        if let Some(shown) = state.transfers.get_mut(&record.transfer_id)
            && shown.state == TransferLifecycleState::InProgress
        {
            shown.bytes_checkpointed = record.bytes_checkpointed;
            shown.chunks_checkpointed = record.chunks_checkpointed;
            shown
                .verified_prefix_sha256
                .clone_from(&record.verified_prefix_sha256);
        }
    }
}

impl Attempt {
    /// The error for an attempt that was withdrawn.
    fn withdrawn(&self) -> TransferServiceError {
        match self.running.check() {
            Err(why) => why.error(&self.transfer_id),
            Ok(()) => internal("the transfer stopped without a reason"),
        }
    }
}

impl TransferRecord {
    fn at(self, position: Position) -> Self {
        Self {
            bytes_checkpointed: position.bytes,
            chunks_checkpointed: position.chunks,
            verified_prefix_sha256: position.sha256,
            ..self
        }
    }

    fn position(&self) -> Position {
        Position {
            bytes: self.bytes_checkpointed,
            chunks: self.chunks_checkpointed,
            sha256: self.verified_prefix_sha256.clone(),
        }
    }
}

/// What it means for a transfer that the connection to the receiver did not come about or ended.
fn lost(record: &TransferRecord, what: &str, error: SessionError) -> TransferServiceError {
    let detail = format!("{what}: {error}");
    match error {
        SessionError::Refused => TransferServiceError::Unauthenticated {
            detail: format!("the receiver: {error}"),
        },
        SessionError::Unprotected(_) => invalid(detail),
        SessionError::NotAuthentic => integrity(&record.transfer_id, detail),
        _ => TransferServiceError::Unavailable {
            endpoint: record.remote_data_addr.clone().unwrap_or_default(),
            detail,
        },
    }
}

/// The next answer of the receiver.
async fn hear(
    cx: &Cx,
    session: &mut Session,
    record: &TransferRecord,
) -> Result<ReceiverSays, TransferServiceError> {
    let heard = session.receive_message(cx, QUIET_TIME, MAX_REQUEST_BYTES);
    heard
        .await
        .map_err(|error| lost(record, "lost the connection to the receiver", error))
}

impl Writer<'_> {
    /// The record of a transfer that has not come to its end.
    fn open_transfer(&self, transfer_id: &str) -> Result<TransferRecord, TransferServiceError> {
        let record = self.shared.transfer(transfer_id);
        let record = record.ok_or_else(|| internal("transfer record disappeared"))?;
        match record.state {
            TransferLifecycleState::CancelledBeforePublication => {
                let reason = record.cancel_reason.unwrap_or_default();
                Err(Withdrawn::Cancelled { reason }.error(transfer_id))
            }
            TransferLifecycleState::Published => Err(wrong_state(
                transfer_id,
                "published",
                "the transfer is published already",
            )),
            TransferLifecycleState::InProgress
            | TransferLifecycleState::Checkpointed
            | TransferLifecycleState::Failed => Ok(record),
        }
    }

    /// Notes what the receiver has. So it has not published the file, and a cancel that could not
    /// tell can take effect.
    fn go_on_from(
        &self,
        transfer_id: &str,
        position: Position,
    ) -> Result<TransferRecord, TransferServiceError> {
        let record = self.open_transfer(transfer_id)?;
        if position.bytes > record.total_bytes {
            return Err(integrity(
                transfer_id,
                format!(
                    "the receiver claims {} of {} bytes",
                    position.bytes, record.total_bytes
                ),
            ));
        }
        if record.cancel_requested {
            let reason = record.cancel_reason.unwrap_or_default();
            self.cancelled(transfer_id, reason.clone())?;
            return Err(Withdrawn::Cancelled { reason }.error(transfer_id));
        }
        let resumed_from_bytes = Some(position.bytes)
            .filter(|bytes| *bytes > 0)
            .or(record.resumed_from_bytes);
        let record = record.at(position);
        self.put_transfer(TransferRecord {
            resumed_from_bytes,
            publication_requested: false,
            ..record
        })
    }

    /// From here on nobody can tell without the receiver whether the file is published.
    fn request_publication(&self, transfer_id: &str) -> Result<(), TransferServiceError> {
        let mut record = self.open_transfer(transfer_id)?;
        record.publication_requested = true;
        self.put_transfer(record).map(drop)
    }

    /// Notes that the receiver has published the file.
    fn published(
        &self,
        transfer_id: &str,
        path: PathBuf,
        sha256: &str,
        count: u32,
    ) -> Result<TransferRecord, TransferServiceError> {
        let record = self.shared.transfer(transfer_id);
        let record = record.ok_or_else(|| internal("transfer record disappeared"))?;
        if sha256 != record.expected_sha256 {
            let expected = &record.expected_sha256;
            return Err(integrity(
                transfer_id,
                format!("the receiver published a file with SHA-256 {sha256}, not {expected}"),
            ));
        }
        self.put_transfer(TransferRecord {
            state: TransferLifecycleState::Published,
            bytes_checkpointed: record.total_bytes,
            verified_prefix_sha256: record.expected_sha256.clone(),
            published_path: Some(path),
            published_sha256: Some(record.expected_sha256.clone()),
            publication_count: count.max(1),
            publication_requested: false,
            cancel_recorded_after_publication: record.cancel_requested,
            failure_detail: None,
            ..record
        })
    }

    /// Notes that the transfer ended without a publication.
    fn cancelled(
        &self,
        transfer_id: &str,
        reason: String,
    ) -> Result<TransferRecord, TransferServiceError> {
        let record = self.open_transfer(transfer_id)?;
        self.put_transfer(TransferRecord {
            state: TransferLifecycleState::CancelledBeforePublication,
            publication_requested: false,
            cancel_requested: true,
            cancel_reason: record.cancel_reason.or(Some(reason)),
            ..record
        })
    }
}

// ---------------------------------------------------------------------------
// The receiver's side
// ---------------------------------------------------------------------------

/// A file that is arriving.
struct Arriving {
    attempt: Attempt,
    record: TransferRecord,
    file: File,
    hasher: Sha256,
}

/// What became of an offer.
enum Offered {
    Arriving(Arriving),
    /// The transfer has come to its end before.
    Over(TransferRecord),
    /// An earlier connection is at it.
    Busy(Arc<Running>),
}

impl Offer {
    fn check(&self) -> Result<(), TransferServiceError> {
        check_id(&self.transfer_id, "transfer_id")?;
        check_label(&self.recipient, "recipient")?;
        check_file_name(&self.file_name)?;
        let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if self.expected_sha256.len() != 64 || !self.expected_sha256.bytes().all(hex) {
            return Err(invalid("expected_sha256 is no SHA-256 in lowercase hex"));
        }
        Ok(())
    }
}

impl Shared {
    fn begin_receiving(
        self: &Arc<Self>,
        caller: &Caller,
        peer: SocketAddr,
        offer: &Offer,
    ) -> Result<Offered, TransferServiceError> {
        caller.needs(CallerScope::TransferOwner, "transfer_owner")?;
        offer.check()?;
        let id = &offer.transfer_id;
        let owner = &caller.credential.caller_id;
        let writer = self.writer();
        let now = self.state.lock().now();
        let mut record = if let Some(existing) = self.transfer(id) {
            if existing.owner != *owner {
                return Err(hidden("transfer_id is owned by another caller"));
            }
            if existing.direction != TransferDirection::Receive
                || existing.recipient != offer.recipient
                || existing.file_name != offer.file_name
                || existing.total_bytes != offer.total_bytes
                || existing.expected_sha256 != offer.expected_sha256
            {
                return Err(conflict(
                    id,
                    "transfer_id already bound to different payload metadata",
                ));
            }
            writer.complete_publication(existing)?
        } else {
            writer.check_unused(id)?;
            TransferRecord {
                transfer_id: id.clone(),
                owner: owner.clone(),
                recipient: offer.recipient.clone(),
                direction: TransferDirection::Receive,
                source_path: None,
                source_root: None,
                remote_data_addr: None,
                remote_caller_id: Some(owner.clone()),
                file_name: offer.file_name.clone(),
                total_bytes: offer.total_bytes,
                expected_sha256: offer.expected_sha256.clone(),
                chunk_size: offer.chunk_size,
                bytes_checkpointed: 0,
                chunks_checkpointed: 0,
                verified_prefix_sha256: digest(&Sha256::new()),
                staging_path: Some(self.data_dir.join(STAGING).join(format!("{id}.part"))),
                published_path: None,
                published_sha256: None,
                publication_count: 0,
                publication_requested: false,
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
                expires_at_epoch_secs: offer.expires_at_epoch_secs,
                failure_detail: None,
            }
        };
        if matches!(
            record.state,
            TransferLifecycleState::Published | TransferLifecycleState::CancelledBeforePublication
        ) {
            return Ok(Offered::Over(record));
        }
        let attempt = match Attempt::begin(self, id) {
            Ok(attempt) => attempt,
            Err(running) => return Ok(Offered::Busy(running)),
        };
        if offer.force_restart {
            record = record.at(Position {
                bytes: 0,
                chunks: 0,
                sha256: digest(&Sha256::new()),
            });
        }
        if record.bytes_checkpointed > 0 {
            record.resumed_from_bytes = Some(record.bytes_checkpointed);
            record.resume_count = record.resume_count.saturating_add(1);
        }
        let record = writer.put_transfer(TransferRecord {
            state: TransferLifecycleState::InProgress,
            remote_data_addr: Some(peer.to_string()),
            failure_detail: None,
            ..record
        })?;
        // What has arrived can be long, and others want to write too.
        drop(writer);
        match open_staging(&record) {
            Ok((file, hasher)) => Ok(Offered::Arriving(Arriving {
                attempt,
                record,
                file,
                hasher,
            })),
            Err(error) => {
                let detail = error.to_string();
                self.failed(id, detail)?;
                Err(error)
            }
        }
    }

    /// Marks a transfer whose partial file is not what its record says.
    fn failed(&self, transfer_id: &str, detail: String) -> Result<(), TransferServiceError> {
        let writer = self.writer();
        let record = writer.open_transfer(transfer_id)?;
        let record = TransferRecord {
            state: TransferLifecycleState::Failed,
            failure_detail: Some(detail),
            ..record
        };
        writer.put_transfer(record).map(drop)
    }

    /// Takes the transfer over from an earlier connection, if there is one.
    async fn accept_offer(
        self: Arc<Self>,
        cx: Cx,
        caller: Caller,
        peer: SocketAddr,
        offer: Offer,
    ) -> Result<Offered, TransferServiceError> {
        let id = offer.transfer_id.clone();
        let offer = Arc::new((caller, offer));
        loop {
            let asked = Arc::clone(&offer);
            let offered =
                self.in_pool(move |shared| shared.begin_receiving(&asked.0, peer, &asked.1));
            let running = match offered.await? {
                Offered::Busy(running) => running,
                offered => return Ok(offered),
            };
            running.withdraw(Withdrawn::Replaced);
            let finished = pin!(running.finished());
            let ended = crate::time::timeout(cx.now(), TAKEOVER_TIME, finished);
            if ended.await.is_err() {
                return Err(wrong_state(
                    &id,
                    "in_progress",
                    "an earlier connection still works on this transfer",
                ));
            }
        }
    }
}

/// Opens the partial file of `record`, cuts off what was not confirmed, and checks the rest.
fn open_staging(record: &TransferRecord) -> Result<(File, Sha256), TransferServiceError> {
    let path = record.staging_path.as_ref();
    let path = path.ok_or_else(|| internal("transfer record has no staging_path"))?;
    let failed = |error: io::Error| internal(format!("open staging file: {error}"));
    let mut options = private_file();
    let mut file = options
        .read(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(failed)?;
    let confirmed = record.bytes_checkpointed;
    let mut observed = file.metadata().map_err(failed)?.len();
    let mut hasher = Sha256::new();
    if observed >= confirmed {
        observed = confirmed;
        file.set_len(confirmed).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        path.parent().map_or(Ok(()), sync_dir).map_err(failed)?;
        hasher = hash_bytes(&mut file, confirmed).map_err(failed)?;
        if digest(&hasher) == record.verified_prefix_sha256 {
            return Ok((file, hasher));
        }
    }
    Err(integrity(
        &record.transfer_id,
        format!(
            "staging prefix mismatch: expected {confirmed} bytes with SHA-256 {}, observed \
             {observed} bytes with {}",
            record.verified_prefix_sha256,
            digest(&hasher)
        ),
    ))
}

impl Arriving {
    /// Puts `piece` on the disk, and the record of it.
    fn store(&mut self, piece: &[u8]) -> Result<TransferRecord, TransferServiceError> {
        let written = self
            .file
            .write_all(piece)
            .and_then(|()| self.file.sync_data());
        written.map_err(|error| internal(format!("write staging chunk: {error}")))?;
        self.hasher.update(piece);
        let writer = self.attempt.shared.writer();
        // It may have been cancelled in the meantime.
        let record = writer.open_transfer(&self.attempt.transfer_id)?;
        let position = Position {
            bytes: record.bytes_checkpointed + piece.len() as u64,
            chunks: record.chunks_checkpointed + 1,
            sha256: digest(&self.hasher),
        };
        self.record = writer.put_transfer(record.at(position))?;
        Ok(self.record.clone())
    }

    /// Gives the file its name, once it is all there and has the right content.
    fn publish(&mut self) -> Result<TransferRecord, TransferServiceError> {
        let id = &self.attempt.transfer_id;
        let shared = &self.attempt.shared;
        let (arrived, total) = (self.record.bytes_checkpointed, self.record.total_bytes);
        if arrived != total {
            let detail = format!("Finish received with {arrived}/{total} bytes");
            return Err(integrity(id, detail));
        }
        let failed = |what: &str, error: &io::Error| internal(format!("{what}: {error}"));
        let read = self.file.rewind();
        let read = read.and_then(|()| hash_bytes(&mut self.file, total));
        let read = read.map_err(|error| failed("read staging file", &error))?;
        let (observed, expected) = (digest(&read), &self.record.expected_sha256);
        if observed != *expected {
            let detail = format!("staged file has SHA-256 {observed}, not {expected}");
            shared.failed(id, detail.clone())?;
            return Err(integrity(id, detail));
        }

        let writer = shared.writer();
        // A cancel comes before this or finds the file published.
        let record = writer.open_transfer(id)?;
        let path = shared.arrival_path(&record);
        let staging = record.staging_path.as_ref();
        let staging = staging.ok_or_else(|| internal("transfer record has no staging_path"))?;
        let moved = (|| {
            let directory = path.parent().unwrap_or(&shared.data_dir);
            create_dir_durably(directory, create_private_dir)?;
            fs::rename(staging, &path)?;
            sync_dir(directory)?;
            sync_dir(&shared.data_dir.join(STAGING))
        })();
        moved.map_err(|error| failed("publish the file", &error))?;
        self.record = writer.arrived(record, path)?;
        Ok(self.record.clone())
    }
}

impl Writer<'_> {
    /// Notes that the file of a transfer has its name.
    fn arrived(
        &self,
        record: TransferRecord,
        path: PathBuf,
    ) -> Result<TransferRecord, TransferServiceError> {
        let id = &record.transfer_id;
        let (now, listed) = {
            let state = self.shared.state.lock();
            (state.now(), state.inbox.contains_key(id))
        };
        // The entry first: with the transfer published, nobody would come back for it.
        if self.shared.staged_inbox && !listed {
            let expires = record.expires_at_epoch_secs;
            let expires =
                expires.unwrap_or_else(|| now.saturating_add(self.shared.default_inbox_ttl_secs));
            self.put_entry(InboxEntryRecord {
                transfer_id: id.clone(),
                owner: record.owner.clone(),
                recipient: record.recipient.clone(),
                source_peer: record.remote_data_addr.clone().unwrap_or_default(),
                file_name: record.file_name.clone(),
                staged_path: path.clone(),
                accepted_path: None,
                bytes_total: record.total_bytes,
                sha256_hex: record.expected_sha256.clone(),
                state: InboxEntryState::Pending,
                reject_reason: None,
                created_at_epoch_secs: now,
                updated_at_epoch_secs: now,
                expires_at_epoch_secs: expires,
                publication_count: 0,
            })?;
        }
        self.put_transfer(TransferRecord {
            state: TransferLifecycleState::Published,
            published_path: Some(path),
            published_sha256: Some(record.expected_sha256.clone()),
            publication_count: 1,
            failure_detail: None,
            ..record
        })
    }

    /// Finishes a publication that ended after the file had its name and before that was on record.
    fn complete_publication(
        &self,
        record: TransferRecord,
    ) -> Result<TransferRecord, TransferServiceError> {
        let staging = record.staging_path.as_ref();
        if record.state.is_terminal()
            || record.bytes_checkpointed != record.total_bytes
            || staging.is_none_or(|staging| staging.exists())
        {
            return Ok(record);
        }
        let path = self.shared.arrival_path(&record);
        let found = open_regular_file(&path)
            .and_then(|(mut file, len)| Ok(digest(&hash_bytes(&mut file, len)?)));
        match found {
            Ok(sha256) if sha256 == record.expected_sha256 => self.arrived(record, path),
            _ => Ok(record),
        }
    }
}

impl Shared {
    /// What the sender hears after `done`.
    fn verdict(
        &self,
        transfer_id: &str,
        done: Result<TransferRecord, TransferServiceError>,
    ) -> ReceiverSays {
        let (record, error) = match done {
            Ok(record) => (Some(record), None),
            Err(error) => (self.transfer(transfer_id), Some(error)),
        };
        match (record, error) {
            (Some(record), _)
                if record.state == TransferLifecycleState::CancelledBeforePublication =>
            {
                let reason = record.cancel_reason;
                ReceiverSays::Cancelled {
                    reason: reason.unwrap_or_else(|| CANCELLED.to_owned()),
                }
            }
            (_, Some(error)) => ReceiverSays::Refused { error },
            (Some(record), None) => {
                let position = record.position();
                match (record.state, record.published_path) {
                    (TransferLifecycleState::Published, Some(path)) => ReceiverSays::Published {
                        path,
                        sha256: record.expected_sha256,
                        count: record.publication_count,
                    },
                    _ => ReceiverSays::Stored(position),
                }
            }
            (None, None) => ReceiverSays::Refused {
                error: internal("transfer record disappeared"),
            },
        }
    }

    /// Receives the one file of a connection on the data plane.
    async fn receive_file(
        self: &Arc<Self>,
        cx: &Cx,
        session: &mut Session,
        report: &mut DataReport,
    ) -> Result<(), SessionError> {
        let first = session.receive_message(cx, IDLE_TIME, MAX_REQUEST_BYTES);
        let SenderSays::Offer(offer) = first.await? else {
            let error = invalid("a connection on the data plane begins with an offer");
            let says = report.note(ReceiverSays::Refused { error });
            return session.send(cx, &says).await;
        };
        loggable(&offer.transfer_id).clone_into(&mut report.transfer_id);
        let Some(credential) = self.callers.get(session.caller()).cloned() else {
            return Err(SessionError::Refused);
        };
        let peer = session.peer();
        let local = peer.ip().is_loopback();
        let caller = Caller { credential, local };
        let id = offer.transfer_id.clone();
        let accepted = Arc::clone(self).accept_offer(cx.clone(), caller, peer, offer);
        let accepted = session.working(cx, Box::pin(accepted)).await?;
        let (says, arriving) = match accepted {
            Ok(Offered::Arriving(arriving)) => {
                let position = arriving.record.position();
                (ReceiverSays::Stored(position), Some(arriving))
            }
            Ok(Offered::Over(record)) => (self.verdict(&id, Ok(record)), None),
            Ok(Offered::Busy(_)) => {
                let error = internal("the transfer was not taken over");
                (ReceiverSays::Refused { error }, None)
            }
            // Whether somebody else's transfer was cancelled is none of the caller's business.
            Err(error) => (ReceiverSays::Refused { error }, None),
        };
        session.send(cx, &report.note(says)).await?;
        let Some(mut arriving) = arriving else {
            return Ok(());
        };

        loop {
            let rest = arriving.record.total_bytes - arriving.record.bytes_checkpointed;
            let limits = FrameLimits {
                message: MAX_REQUEST_BYTES,
                data: usize::try_from(rest)
                    .map_or(MAX_PIECE_BYTES, |rest| rest.min(MAX_PIECE_BYTES)),
            };
            let next = session.receive(cx, QUIET_TIME, limits);
            let running = &arriving.attempt.running;
            let next = running.unless_withdrawn(cx, Duration::ZERO, next).await;
            let says = match next {
                None => Err(self.verdict(&id, Err(arriving.attempt.withdrawn()))),
                Some(Err(SessionError::TooLarge { len, .. })) => {
                    let detail = format!("{len} bytes, where {rest} are left of the file");
                    let error = integrity(&id, detail);
                    Err(ReceiverSays::Refused { error })
                }
                Some(Err(error)) => return Err(error),
                Some(Ok(Frame::Data(piece))) if piece.is_empty() => {
                    let error = invalid("an empty piece of a file");
                    Err(ReceiverSays::Refused { error })
                }
                Some(Ok(Frame::Data(piece))) => {
                    report.bytes += piece.len() as u64;
                    let work = self.in_pool(move |_| {
                        let stored = arriving.store(&piece);
                        (arriving, stored)
                    });
                    let stored;
                    (arriving, stored) = session.working(cx, work).await?;
                    match self.verdict(&id, stored) {
                        says @ ReceiverSays::Stored(_) => Ok(says),
                        says => Err(says),
                    }
                }
                Some(Ok(Frame::Message(message))) => match decode(&message)? {
                    SenderSays::Finish => {
                        let work = self.in_pool(move |_| arriving.publish());
                        let published = session.working(cx, work).await?;
                        let says = report.note(self.verdict(&id, published));
                        return session.send(cx, &says).await;
                    }
                    SenderSays::Withdraw { reason } => {
                        let id = id.clone();
                        let work = self.in_pool(move |shared| {
                            let cancelled = shared.writer().cancelled(&id, reason);
                            shared.verdict(&id, cancelled)
                        });
                        Err(work.await)
                    }
                    SenderSays::Offer(_) => {
                        let error = invalid("a second offer on one connection");
                        Err(ReceiverSays::Refused { error })
                    }
                },
            };
            match says {
                Ok(says) => session.send(cx, &report.note(says)).await?,
                Err(last) => return session.send(cx, &report.note(last)).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cancel
// ---------------------------------------------------------------------------

/// What a cancel achieved.
enum Cancelled {
    Decided(TransferRecord),
    /// Decided just now, and nobody is at work who could tell the other side.
    Untold(TransferRecord),
    /// The receiver may be publishing. With the attempt that is waiting for its answer, if there is
    /// one.
    Unknown(TransferRecord, Option<Arc<Running>>),
}

impl Shared {
    fn request_cancel(
        &self,
        caller: &Caller,
        transfer_id: &str,
        reason: &str,
    ) -> Result<Cancelled, TransferServiceError> {
        let writer = self.writer();
        let record = self.transfer_of(caller, transfer_id, "transfer not found")?;
        let record = if record.direction == TransferDirection::Receive {
            writer.complete_publication(record)?
        } else {
            record
        };
        let known = record.cancel_requested;
        let mut asked = TransferRecord {
            cancel_requested: true,
            cancel_reason: record.cancel_reason.or_else(|| Some(reason.to_owned())),
            ..record
        };
        match asked.state {
            TransferLifecycleState::CancelledBeforePublication => Ok(Cancelled::Decided(asked)),
            TransferLifecycleState::Published => {
                if !asked.cancel_recorded_after_publication {
                    asked.cancel_recorded_after_publication = true;
                    asked = writer.put_transfer(asked)?;
                }
                Ok(Cancelled::Decided(asked))
            }
            TransferLifecycleState::InProgress
            | TransferLifecycleState::Checkpointed
            | TransferLifecycleState::Failed => {
                if asked.publication_requested {
                    if !known {
                        asked = writer.put_transfer(asked)?;
                    }
                    let running = self.state.lock().running.get(transfer_id).cloned();
                    return Ok(Cancelled::Unknown(asked, running));
                }
                asked.state = TransferLifecycleState::CancelledBeforePublication;
                let asked = writer.put_transfer(asked)?;
                let running = self.state.lock().running.get(transfer_id).cloned();
                let Some(running) = running else {
                    return Ok(Cancelled::Untold(asked));
                };
                running.withdraw(Withdrawn::Cancelled {
                    reason: asked.cancel_reason.clone().unwrap_or_default(),
                });
                Ok(Cancelled::Decided(asked))
            }
        }
    }

    async fn cancel(
        self: &Arc<Self>,
        cx: &Cx,
        caller: &Arc<Caller>,
        transaction_id: String,
        transfer_id: String,
        reason: String,
        force: bool,
    ) -> Result<ControlResponse, TransferServiceError> {
        let what = Arc::new((transfer_id, reason));
        let request = || {
            let (caller, what) = (Arc::clone(caller), Arc::clone(&what));
            self.in_pool(move |shared| shared.request_cancel(&caller, &what.0, &what.1))
        };
        let mut cancelled = request().await?;
        if let Cancelled::Unknown(_, Some(running)) = cancelled {
            let finished = pin!(running.finished());
            // If it takes longer, the outcome is still unknown.
            let _ = crate::time::timeout(cx.now(), OUTCOME_TIME, finished).await;
            cancelled = request().await?;
        }
        if let Cancelled::Unknown(record, None) = cancelled {
            self.learn_outcome(cx, record).await;
            cancelled = request().await?;
        }
        if let Cancelled::Untold(record) = &cancelled {
            self.tell_later(cx, record);
        }
        let (record, status, effect) = match cancelled {
            Cancelled::Decided(record) if record.state == TransferLifecycleState::Published => (
                record,
                PUBLISHED_BEFORE_CANCEL,
                "already_published_no_rollback",
            ),
            Cancelled::Decided(record) | Cancelled::Untold(record) => {
                (record, CANCELLED, "stopped_before_publication")
            }
            Cancelled::Unknown(record, _) => {
                (record, PUBLICATION_IN_PROGRESS, "publication_not_stopped")
            }
        };
        let path = record.published_path.as_ref();
        Ok(ControlResponse::Cancel(CancelResponse {
            transaction_id,
            reason: record.cancel_reason.unwrap_or_default(),
            force,
            status: status.to_owned(),
            final_outcome: status.to_owned(),
            cancel_accepted: true,
            published: record.state == TransferLifecycleState::Published,
            publication_count: record.publication_count,
            published_path: path.map(|path| path.display().to_string()),
            published_sha256: record.published_sha256,
            rolled_back: record.rolled_back,
            rollback_proven: record.rollback_proven,
            cancel_effect: effect.to_owned(),
            idempotent_replay: false,
            transfer_id: record.transfer_id,
        }))
    }

    /// Asks the receiver whether it has published a file. It does not hear of a cancel before that:
    /// if it has not published the file, the cancel takes effect on both sides.
    async fn learn_outcome(self: &Arc<Self>, cx: &Cx, record: TransferRecord) {
        let Ok(attempt) = Attempt::begin(self, &record.transfer_id) else {
            return;
        };
        // What was learned is on record. If the receiver cannot be reached, nothing was.
        let _ = self.ask(cx, &attempt, record, false).await;
        let receiver_knows = attempt.receiver_knows.load(Ordering::Acquire);
        let learned = self.transfer(&attempt.transfer_id);
        drop(attempt);
        if !receiver_knows && let Some(record) = learned {
            self.tell_later(cx, &record);
        }
    }
}

// ---------------------------------------------------------------------------
// Status and inbox
// ---------------------------------------------------------------------------

impl Shared {
    fn status(
        &self,
        caller: &Caller,
        transfer_id: Option<&str>,
    ) -> Result<ControlResponse, TransferServiceError> {
        let credential = &caller.credential;
        let state = self.state.lock();
        let active = |view: &TransferStatusView| {
            matches!(view.stage.as_str(), "in_progress" | "checkpointed")
        };
        let (transfers, hidden_entries_present) = if let Some(id) = transfer_id {
            let record = state.transfers.get(id);
            let record = record.ok_or_else(|| not_found(id, "no durable transfer record found"))?;
            if !record.visible_to(credential) {
                return Err(hidden("caller is not authorized to inspect this transfer"));
            }
            (vec![TransferStatusView::from(record)], false)
        } else {
            let records = state.transfers.values();
            let visible: Vec<_> = records
                .filter(|record| record.visible_to(credential))
                .map(TransferStatusView::from)
                .collect();
            let some_are_hidden = visible.len() < state.transfers.len();
            (visible, some_are_hidden)
        };
        drop(state);
        let active_count = transfers.iter().filter(|view| active(view)).count();
        let visibility_state = if !transfers.is_empty() {
            VisibilityState::Populated
        } else if hidden_entries_present {
            VisibilityState::Hidden
        } else {
            VisibilityState::Empty
        };
        let daemon_status = if active_count > 0 { "active" } else { "idle" };
        Ok(ControlResponse::TransferStatus(TransferStatusResponse {
            visibility_state,
            service_reachable: true,
            caller: credential.caller_id.clone(),
            daemon_status: daemon_status.to_owned(),
            active_count,
            total_visible: transfers.len(),
            transfers,
            hidden_entries_present,
        }))
    }

    fn inbox_list(&self, caller: &Caller) -> Result<ControlResponse, TransferServiceError> {
        self.writer().expire_entries()?;
        let credential = &caller.credential;
        let state = self.state.lock();
        let entries: Vec<_> = state
            .inbox
            .values()
            .filter(|entry| entry.visible_to(credential))
            .map(InboxEntryView::from)
            .collect();
        let hidden_entries_present =
            entries.len() < state.inbox.len() || !credential.has_scope(CallerScope::InboxRead);
        drop(state);
        let visibility_state = if !entries.is_empty() {
            VisibilityState::Populated
        } else if hidden_entries_present {
            VisibilityState::Hidden
        } else {
            VisibilityState::Empty
        };
        Ok(ControlResponse::InboxList(InboxListResponse {
            visibility_state,
            service_reachable: true,
            caller: credential.caller_id.clone(),
            transfers: entries
                .iter()
                .map(|entry| entry.transfer_id.clone())
                .collect(),
            count: entries.len(),
            entries,
            hidden_entries_present,
        }))
    }

    fn inbox_accept(
        &self,
        caller: &Caller,
        transaction_id: String,
        transfer_id: &str,
        destination: Option<&Path>,
    ) -> Result<ControlResponse, TransferServiceError> {
        let root = caller.credential.destination_root.as_ref();
        let named = destination.map(|path| NamedPath::new(caller, root, path));
        let named = named.transpose()?;
        let entry = self.writer().acceptable(caller, transfer_id)?;

        let place = match &named {
            Some(named) => named
                .place(&entry.file_name)
                .map_err(|error| named.unusable("cannot store a file at", &error))?,
            None => self.own_place(INBOX_ACCEPTED, &entry.transfer_id, &entry.file_name)?,
        };
        let copied = copy_staged(&entry, place)?;
        let accept = |writer: &Writer<'_>, entry: InboxEntryRecord| {
            let entry = writer.put_entry(InboxEntryRecord {
                state: InboxEntryState::Accepted,
                accepted_path: Some(copied.path()),
                publication_count: 1,
                ..entry
            })?;
            Ok(ControlResponse::InboxAccept(InboxAcceptResponse {
                transfer_id: entry.transfer_id,
                transaction_id,
                destination: copied.path().display().to_string(),
                sha256_hex: entry.sha256_hex,
                bytes_total: entry.bytes_total,
                publication_count: entry.publication_count,
                status: "accepted".to_owned(),
                idempotent_replay: false,
            }))
        };
        {
            let writer = self.writer();
            // Much can have happened while the file was copied.
            let entry = writer.acceptable(caller, transfer_id)?;
            let published = copied.publish(false);
            if published.map_err(|error| internal(format!("publish the file: {error}")))? {
                return accept(&writer, entry);
            }
        }
        // Something has this name. After an interrupted run it is this very file.
        let found = copied
            .open_published()
            .and_then(|(mut file, len)| Ok(digest(&hash_bytes(&mut file, len)?)));
        if !found.is_ok_and(|sha256| sha256 == entry.sha256_hex) {
            let path = copied.path();
            return Err(conflict(
                transfer_id,
                format!("'{}' exists and has another content", path.display()),
            ));
        }
        let writer = self.writer();
        let entry = writer.acceptable(caller, transfer_id)?;
        accept(&writer, entry)
    }

    /// A directory of this service for the files of one id.
    fn own_place(
        &self,
        kind: &str,
        transfer_id: &str,
        file_name: &str,
    ) -> Result<(Directory, OsString), TransferServiceError> {
        let path = self.data_dir.join(kind).join(transfer_id);
        let directory =
            create_dir_durably(&path, create_private_dir).and_then(|()| Directory::open(&path));
        let directory =
            directory.map_err(|error| internal(format!("create '{}': {error}", path.display())))?;
        Ok((directory, file_name.into()))
    }

    fn inbox_reject(
        &self,
        caller: &Caller,
        transaction_id: String,
        transfer_id: &str,
        reason: Option<String>,
    ) -> Result<ControlResponse, TransferServiceError> {
        let writer = self.writer();
        let entry = writer.entry_of(caller, transfer_id, "reject")?;
        if entry.state == InboxEntryState::Accepted {
            return Err(wrong_state(
                transfer_id,
                "accepted",
                "cannot reject an inbox entry that has already been accepted",
            ));
        }
        let reason = reason.unwrap_or_else(|| "rejected_by_user".to_owned());
        writer.put_entry(InboxEntryRecord {
            state: InboxEntryState::Rejected,
            reject_reason: Some(reason.clone()),
            ..entry
        })?;
        Ok(ControlResponse::InboxReject(InboxRejectResponse {
            transfer_id: transfer_id.to_owned(),
            transaction_id,
            reason,
            status: "rejected".to_owned(),
            idempotent_replay: false,
        }))
    }

    fn inbox_clear(
        &self,
        caller: &Caller,
        transaction_id: String,
    ) -> Result<ControlResponse, TransferServiceError> {
        caller.needs(CallerScope::InboxOperate, "inbox_operate")?;
        let credential = &caller.credential;
        let writer = self.writer();
        writer.expire_entries()?;
        let clearable: Vec<String> = {
            let state = self.state.lock();
            let entries = state.inbox.values();
            let entries =
                entries.filter(|entry| entry.operable_by(credential) && entry.state.is_clearable());
            entries.map(|entry| entry.transfer_id.clone()).collect()
        };
        for id in &clearable {
            writer.remove_entry(id)?;
        }
        let state = self.state.lock();
        let remaining = state.inbox.values();
        let remaining = remaining.filter(|entry| entry.visible_to(credential));
        Ok(ControlResponse::InboxClear(InboxClearResponse {
            transaction_id,
            cleared_count: clearable.len(),
            cleared_transfer_ids: clearable,
            remaining_visible_count: remaining.count(),
            idempotent_replay: false,
        }))
    }

    fn stage(
        &self,
        caller: &Caller,
        request: StageInboxEntryRequest,
    ) -> Result<ControlResponse, TransferServiceError> {
        caller.needs(CallerScope::TransferOwner, "transfer_owner")?;
        check_id(&request.transfer_id, "transfer_id")?;
        check_label(&request.recipient, "recipient")?;
        check_file_name(&request.file_name)?;
        let root = caller.credential.source_root.as_ref();
        let named = NamedPath::new(caller, root, &request.source_path)?;
        // Before a file is put in the directory of this id.
        self.writer().stageable(caller, &request, None)?;
        let from = named
            .open()
            .map_err(|error| named.unusable("failed to read", &error))?;
        let place = self.own_place(INBOX_STAGED, &request.transfer_id, &request.file_name)?;
        let (staged, bytes_total, sha256_hex) = copy_to(from, place)
            .map_err(|error| internal(format!("copy the staged file: {error}")))?;

        let writer = self.writer();
        let known = writer.stageable(caller, &request, Some(&sha256_hex))?;
        let deduplicated = known.is_some();
        let entry = if let Some(entry) = known {
            entry
        } else {
            let published = staged.publish(true);
            published.map_err(|error| internal(format!("publish the staged file: {error}")))?;
            let now = self.state.lock().now();
            let expires = request.expires_at_epoch_secs;
            let expires =
                expires.unwrap_or_else(|| now.saturating_add(self.default_inbox_ttl_secs));
            writer.put_entry(InboxEntryRecord {
                transfer_id: request.transfer_id,
                owner: caller.credential.caller_id.clone(),
                recipient: request.recipient,
                source_peer: request.source_peer,
                file_name: request.file_name,
                staged_path: staged.path(),
                accepted_path: None,
                bytes_total,
                sha256_hex,
                state: if now >= expires {
                    InboxEntryState::Expired
                } else {
                    InboxEntryState::Pending
                },
                reject_reason: None,
                created_at_epoch_secs: now,
                updated_at_epoch_secs: now,
                expires_at_epoch_secs: expires,
                publication_count: 0,
            })?
        };
        Ok(ControlResponse::StageInboxEntry(StageInboxEntryResponse {
            transfer_id: entry.transfer_id,
            state: entry.state.as_str().to_owned(),
            deduplicated,
            sha256_hex: entry.sha256_hex,
            expires_at_epoch_secs: entry.expires_at_epoch_secs,
        }))
    }
}

/// Copies a file to `place`, under a name that nobody looks for, and gives its length and digest.
fn copy_to(
    (mut from, len): (File, u64),
    (directory, name): (Directory, OsString),
) -> io::Result<(StagedFile, u64, String)> {
    let mut to = StagedFile::create(directory, &name)?;
    let mut hasher = Sha256::new();
    read_bytes(&mut from, len, |piece| {
        hasher.update(piece);
        to.write(piece)
    })?;
    // This takes long, and later others may be waiting.
    to.sync()?;
    Ok((to, len, digest(&hasher)))
}

/// Copies the file of an inbox entry to `place`, and checks it on the way.
fn copy_staged(
    entry: &InboxEntryRecord,
    place: (Directory, OsString),
) -> Result<StagedFile, TransferServiceError> {
    let id = &entry.transfer_id;
    let from = open_regular_file(&entry.staged_path).map_err(|error| {
        let path = entry.staged_path.display();
        integrity(id, format!("failed to read staged file {path}: {error}"))
    })?;
    let (copied, _, observed) =
        copy_to(from, place).map_err(|error| internal(format!("copy the staged file: {error}")))?;
    if observed != entry.sha256_hex {
        let expected = &entry.sha256_hex;
        return Err(integrity(
            id,
            format!("staged file SHA-256 mismatch: expected {expected}, observed {observed}"),
        ));
    }
    Ok(copied)
}

impl Writer<'_> {
    /// Lets the entries expire whose time is over.
    fn expire_entries(&self) -> Result<(), TransferServiceError> {
        let over: Vec<_> = {
            let state = self.shared.state.lock();
            let now = state.now();
            let entries = state.inbox.values();
            let over = entries.filter(|entry| {
                entry.state == InboxEntryState::Pending && now >= entry.expires_at_epoch_secs
            });
            over.cloned().collect()
        };
        for entry in over {
            self.put_entry(InboxEntryRecord {
                state: InboxEntryState::Expired,
                ..entry
            })?;
        }
        Ok(())
    }

    fn remove_entry(&self, transfer_id: &str) -> Result<(), TransferServiceError> {
        let directory = self.shared.data_dir.join(INBOX);
        let path = directory.join(format!("{transfer_id}.json"));
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => sync_dir(&directory),
        }
        .map_err(|error| internal(format!("remove '{}': {error}", path.display())))?;
        self.shared.state.lock().inbox.remove(transfer_id);
        Ok(())
    }

    /// An entry that `caller` may work with and that has not expired.
    fn entry_of(
        &self,
        caller: &Caller,
        transfer_id: &str,
        may: &str,
    ) -> Result<InboxEntryRecord, TransferServiceError> {
        self.expire_entries()?;
        let state = self.shared.state.lock();
        let entry = state.inbox.get(transfer_id);
        let entry = entry.ok_or_else(|| not_found(transfer_id, "inbox entry not found"))?;
        if !entry.operable_by(&caller.credential) {
            return Err(hidden(format!(
                "caller is not authorized to {may} this inbox entry"
            )));
        }
        if entry.state == InboxEntryState::Expired {
            return Err(TransferServiceError::InboxEntryExpired {
                transfer_id: transfer_id.to_owned(),
                expired_at_epoch_secs: entry.expires_at_epoch_secs,
                observed_epoch_secs: state.now(),
            });
        }
        Ok(entry.clone())
    }

    /// An entry that `caller` may accept now.
    fn acceptable(
        &self,
        caller: &Caller,
        transfer_id: &str,
    ) -> Result<InboxEntryRecord, TransferServiceError> {
        let entry = self.entry_of(caller, transfer_id, "accept")?;
        // Otherwise a sender could decide for the recipient, who could then not take the file out.
        let credential = &caller.credential;
        if !credential.is_admin() && entry.recipient != credential.caller_id {
            return Err(hidden("only its recipient may accept this inbox entry"));
        }
        match entry.state {
            InboxEntryState::Rejected => Err(wrong_state(
                transfer_id,
                "rejected",
                "cannot accept a rejected inbox entry",
            )),
            InboxEntryState::Accepted => {
                let count = entry.publication_count;
                Err(conflict(
                    transfer_id,
                    format!(
                        "inbox entry '{transfer_id}' was already accepted \
                         (publication_count={count})"
                    ),
                ))
            }
            InboxEntryState::Pending | InboxEntryState::Expired => Ok(entry),
        }
    }

    /// The entry that `request` made before, if there is one. Fails if the id is somebody else's or
    /// means something else.
    fn stageable(
        &self,
        caller: &Caller,
        request: &StageInboxEntryRequest,
        sha256_hex: Option<&str>,
    ) -> Result<Option<InboxEntryRecord>, TransferServiceError> {
        self.expire_entries()?;
        let id = &request.transfer_id;
        let entry = self.shared.state.lock().inbox.get(id).cloned();
        let Some(entry) = entry else {
            self.check_unused(id)?;
            return Ok(None);
        };
        if !caller.acts_for(&entry.owner) {
            return Err(hidden("transfer_id already registered by another caller"));
        }
        if sha256_hex.is_some_and(|sha256| sha256 != entry.sha256_hex)
            || entry.recipient != request.recipient
            || entry.file_name != request.file_name
        {
            return Err(conflict(
                id,
                "duplicate inbox transfer_id with conflicting digest or metadata",
            ));
        }
        Ok(Some(entry))
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// Answers the requests of callers.
struct ControlPlane(Arc<Shared>);

/// Receives the files of other services.
struct DataPlane(Arc<Shared>);

/// What the trace says about a connection on the data plane.
#[derive(Default)]
struct DataReport {
    transfer_id: String,
    /// Bytes of the file that came over this connection.
    bytes: u64,
    decision: String,
}

impl DataReport {
    /// Notes the answer that goes out next.
    fn note(&mut self, says: ReceiverSays) -> ReceiverSays {
        let decision = match &says {
            ReceiverSays::Stored(_) => "stored",
            ReceiverSays::Published { .. } => "published",
            ReceiverSays::Cancelled { .. } => "cancelled",
            ReceiverSays::Refused { error } => error.cli_error_type(),
        };
        decision.clone_into(&mut self.decision);
        says
    }
}

/// `id` for the trace. A caller can send anything in its place.
fn loggable(id: &str) -> &str {
    match check_id(id, "id") {
        Ok(()) => id,
        Err(_) => "not an id",
    }
}

impl Shared {
    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        let caller = self.callers.get(caller)?;
        Some(Zeroizing::new(caller.secret.clone()))
    }

    /// Whether a test asked for the answer to this request to get lost.
    fn loses_reply(&self, transaction_id: &str) -> bool {
        self.state.lock().drop_next_reply_txs.remove(transaction_id)
    }

    /// Answers one request.
    async fn answer(
        self: &Arc<Self>,
        cx: &Cx,
        session: &mut Session,
        message: ReceivedControlMessage,
    ) -> Result<ControlResponse, SessionError> {
        let ReceivedControlMessage {
            transaction_id,
            request,
        } = message;
        if let Err(error) = check_id(&transaction_id, "transaction_id") {
            return Ok(ControlResponse::Error(error));
        }
        let Some(credential) = self.callers.get(session.caller()).cloned() else {
            return Err(SessionError::Refused);
        };
        let local = session.peer().ip().is_loopback();
        let caller = Caller { credential, local };
        if request.only_looks() {
            let looked = Box::pin(self.perform(cx, caller, &transaction_id, request));
            let looked = session.working(cx, looked).await?;
            return Ok(looked.unwrap_or_else(ControlResponse::Error));
        }
        self.carry_out(cx, session, caller, transaction_id, request)
            .await
    }
}

impl Service for ControlPlane {
    fn name(&self) -> ServiceName {
        CONTROL_SERVICE
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        self.0.token_of(caller)
    }

    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        let limits = FrameLimits {
            message: MAX_REQUEST_BYTES,
            data: 0,
        };
        while let Ok(frame) = session.receive(&cx, IDLE_TIME, limits).await {
            let message = match &frame {
                Frame::Message(message) => decode::<ReceivedControlMessage>(message),
                Frame::Data(_) => Err(SessionError::Protocol(
                    "a piece of a file where a request belongs".to_owned(),
                )),
            };
            let (mut name, mut transaction_id, mut transfer_id) =
                ("unreadable", String::new(), String::new());
            let answer = match message {
                Ok(message) => {
                    name = message.request.name();
                    transaction_id.clone_from(&message.transaction_id);
                    let transfer = message.request.transfer_id();
                    if !transfer.is_empty() {
                        loggable(transfer).clone_into(&mut transfer_id);
                    }
                    self.0.answer(&cx, &mut session, message).await
                }
                Err(error) => {
                    let error = invalid(format!("malformed control request: {error}"));
                    Ok(ControlResponse::Error(error))
                }
            };
            let decision = match &answer {
                Ok(ControlResponse::Error(refused)) => refused.cli_error_type().to_owned(),
                Ok(_) => "done".to_owned(),
                Err(error) => format!("connection lost: {error}"),
            };
            let fields = [
                ("session", session.id()),
                ("caller", session.caller()),
                ("request", name),
                ("transaction", loggable(&transaction_id)),
                ("transfer", &transfer_id),
                ("decision", &decision),
            ];
            cx.trace_with_fields("atp_transfer.request", &fields);
            if self.0.loses_reply(&transaction_id) {
                return;
            }
            let Ok(answer) = answer else {
                return;
            };
            if session.send(&cx, &answer).await.is_err() {
                return;
            }
        }
    }
}

impl Service for DataPlane {
    fn name(&self) -> ServiceName {
        DATA_SERVICE
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        self.0.token_of(caller)
    }

    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        let mut report = DataReport::default();
        let ended = self.0.receive_file(&cx, &mut session, &mut report).await;
        if let Err(error) = ended {
            report.decision = format!("connection lost: {error}");
        }
        let fields = [
            ("session", session.id()),
            ("caller", session.caller()),
            ("transfer", &report.transfer_id),
            ("bytes", &report.bytes.to_string()),
            ("decision", &report.decision),
        ];
        cx.trace_with_fields("atp_transfer.data", &fields);
    }
}

/// Handle to a live running [`AtpTransferService`] with bound control and data addresses.
///
/// It runs on a runtime of its own until it is shut down or dropped.
///
/// **Experimental**, see the [module](crate::atp::transfer_service).
pub struct AtpTransferService {
    control_addr: SocketAddr,
    data_addr: SocketAddr,
    shared: Arc<Shared>,
    runtime: OwnRuntime,
}

impl fmt::Debug for AtpTransferService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpTransferService")
            .field("control_addr", &self.control_addr)
            .field("data_addr", &self.data_addr)
            .finish_non_exhaustive()
    }
}

impl AtpTransferService {
    /// Start a live authenticated durable transfer & inbox service.
    ///
    /// Loads and verifies existing durable state under `config.data_dir` before
    /// accepting connections on `control_listen` and `data_listen`.
    ///
    /// # Errors
    ///
    /// Fails when the callers or the durable state are not usable, when an address cannot be bound,
    /// and when an address is not a loopback address and [`TransferServiceConfig::carrier`] has no
    /// TLS.
    pub fn start(config: TransferServiceConfig) -> Result<Self, TransferServiceError> {
        let shared = Arc::new(Shared::open(&config)?);
        let (control, data) = (Arc::clone(&shared), Arc::clone(&shared));
        let TransferServiceConfig {
            control_listen,
            data_listen,
            carrier,
            ..
        } = config;
        let started = OwnRuntime::start(async |cx| {
            let control = Arc::new(ControlPlane(control));
            let control =
                service_session::start(&cx, control_listen, carrier.clone(), control).await?;
            let data = Arc::new(DataPlane(data));
            let data = service_session::start(&cx, data_listen, carrier, data).await?;
            Ok::<_, SessionError>((control.0, data.0))
        });
        let (runtime, (control_addr, data_addr)) = started.map_err(|error| match error {
            SessionError::Unprotected(_) => invalid(error.to_string()),
            error => internal(format!(
                "start the transfer service on {control_listen} and {data_listen}: {error}"
            )),
        })?;
        Ok(Self {
            control_addr,
            data_addr,
            shared,
            runtime,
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
        let writer = self.shared.writer();
        self.shared.state.lock().clock_override_secs = epoch_secs;
        // What fails here is done with the next request.
        let _ = writer.expire_entries();
    }

    /// Inject a deterministic lost reply: the next control call carrying
    /// `transaction_id` will durably commit its state & transaction outcome,
    /// then drop the TCP connection *before* writing response bytes.
    pub fn inject_drop_next_reply(&self, transaction_id: impl Into<String>) {
        let mut state = self.shared.state.lock();
        state.drop_next_reply_txs.insert(transaction_id.into());
    }

    /// Read a snapshot of a durable transfer record directly for diagnostics/tests.
    #[must_use]
    pub fn inspect_transfer(&self, transfer_id: &str) -> Option<TransferRecord> {
        self.shared.transfer(transfer_id)
    }

    /// Read a snapshot of a durable inbox entry directly for diagnostics/tests.
    #[must_use]
    pub fn inspect_inbox_entry(&self, transfer_id: &str) -> Option<InboxEntryRecord> {
        self.shared.state.lock().inbox.get(transfer_id).cloned()
    }

    /// Ends the connections of the service and waits for their tasks. Transfers that were running
    /// can be resumed when the service runs again.
    pub fn shutdown(mut self) {
        self.runtime.stop();
    }
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// Authenticated client for communicating with [`AtpTransferService`].
///
/// **Experimental**, see the [module](crate::atp::transfer_service).
#[derive(Clone)]
pub struct AtpTransferClient {
    target: ServiceTarget,
    timeout: Duration,
}

impl fmt::Debug for AtpTransferClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpTransferClient")
            .field("endpoint", &self.target.endpoint)
            .field("caller_id", &self.target.caller)
            .field("auth_token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Makes the transaction ids of one process differ.
static TRANSACTION_SEQ: AtomicU64 = AtomicU64::new(0);

impl AtpTransferClient {
    /// Construct an authenticated client bound to `endpoint`, `caller_id`, and `auth_token`.
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        caller_id: impl Into<String>,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            target: ServiceTarget {
                service: CONTROL_SERVICE,
                endpoint: endpoint.into(),
                caller: caller_id.into(),
                token: Zeroizing::new(auth_token.into()),
                carrier: ServiceClientCarrier::loopback(),
            },
            timeout: Duration::from_secs(10),
        }
    }

    /// How long the service may take to accept the connection, and how long it may be silent. It
    /// says every two seconds that it is still at work, so a long transfer does not need more.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reaches the service in another way than by a plain connection to this machine.
    #[must_use]
    pub fn with_carrier(mut self, carrier: ServiceClientCarrier) -> Self {
        self.target.carrier = carrier;
        self
    }

    /// Generate a unique caller transaction ID for idempotent requests.
    #[must_use]
    pub fn generate_transaction_id(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let seq = TRANSACTION_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
    }

    /// Send an authenticated control request and decode its response.
    ///
    /// # Errors
    ///
    /// Fails with [`TransferServiceError::LostReply`] when the request was sent and no authentic
    /// answer came: it may have been carried out. Any other error says that it was not, or is the
    /// answer of the service.
    pub fn call(
        &self,
        transaction_id: &str,
        request: &ControlRequest,
    ) -> Result<ControlResponse, TransferServiceError> {
        let mut session = BlockingSession::open(&self.target, self.timeout)
            .map_err(|error| self.not_sent("", &error))?;
        let message = ControlMessage {
            transaction_id,
            request,
        };
        let answer = session.run(async |cx, session| {
            let sent = session.send(cx, &message).await;
            sent.map_err(|error| {
                self.not_sent("failed to send request to ATP transfer service: ", &error)
            })?;
            let answer = session.receive_message(cx, self.timeout, MAX_WIRE_FRAME_BYTES);
            answer
                .await
                .map_err(|error| TransferServiceError::LostReply {
                    endpoint: self.target.endpoint.clone(),
                    transaction_id: transaction_id.to_owned(),
                    detail: format!(
                        "connection closed before receiving reply ({error}); retry with the same \
                         transaction_id or query transfer-status to read back the committed outcome"
                    ),
                })
        })?;
        match answer {
            ControlResponse::Error(refused) => Err(refused),
            answer => Ok(answer),
        }
    }

    /// What it means that the request did not go out.
    fn not_sent(&self, what: &str, error: &SessionError) -> TransferServiceError {
        match error {
            SessionError::Refused => TransferServiceError::Unauthenticated {
                detail: "caller identity or token rejected".to_owned(),
            },
            SessionError::Unprotected(_) => invalid(error.to_string()),
            error => TransferServiceError::Unavailable {
                endpoint: self.target.endpoint.clone(),
                detail: format!("{what}{error}"),
            },
        }
    }
}

#[cfg(test)]
#[path = "transfer_service_tests.rs"]
mod tests;
