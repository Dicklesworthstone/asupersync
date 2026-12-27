//! Experimental: not used by the runtime, and no shipped program starts this service.
//! Its host is `asupersync-bi2462.231.1`.
//!
//! Live authenticated peer discovery, pairing, scoped sharing, object retrieval,
//! and bounded donor seeding service for `asupersync atp` (`pair`, `share`,
//! `get`, `seed`).
//!
//! Backed by a real durable [`crate::atp::identity::PeerDirectory`] JSON file
//! and live loopback/TCP RPC + chunked content streaming. Every request, answer and
//! piece of content travels in an authenticated
//! [session](crate::atp::service_session):
//!
//! - **Pairing (`pair initiate/confirm/cancel/list`)**: requires a live pairing
//!   session with a random challenge phrase that no part of the token gives
//!   away, explicit confirmation, and expiration enforcement. Three wrong
//!   attempts end the session. Only a **completed, non-revoked, non-expired**
//!   pairing is committed to `PeerDirectory` and allowed to resolve scoped
//!   objects; cancelled and expired pairings never grant access.
//! - **Scoped sharing (`share`, `share --revoke-code`)**: binds each share code
//!   to exact content SHA-256, byte length, expiration, max downloads,
//!   recipient scope (`open`, `peers-only`, `specific-peer`), and explicit
//!   revocation, which also ends the downloads that are running. Only the owner
//!   may name a file, and only from the machine that has it. A running download
//!   holds one of the allowed ones and gives it back when it fails.
//! - **Retrieval (`get`)**: requires a live service and readable `PeerDirectory`,
//!   verifies recipient authorization, streams payload bytes to a staging temp
//!   file, independently verifies full SHA-256 against the declared digest, and
//!   atomically publishes ONLY after every authorization, policy, and integrity
//!   gate succeeds (zero unintended publication on refusal). The service gives
//!   out the last piece only if the whole file is still the one that was shared.
//! - **Bounded seeding (`seed`, `seed --stop`)**: advertises bounded donor
//!   content (`max_size_bytes`, `max_bandwidth_bytes_per_sec`, `ttl`, `policy`),
//!   serves retrievals within one rate limit for all of them, and on stop
//!   immediately withdraws the seed, ends its running downloads, refuses further
//!   ones, and writes a durable terminal accounting record.
//! - **Diagnostic hygiene**: raw auth tokens, secrets, and private identity
//!   material are NEVER included in serialized diagnostics, logs, or error
//!   messages.

#![forbid(unsafe_code)]

use crate::atp::identity::{DirectorySubject, PeerDirectory, PeerRecord};
use crate::atp::remote_transfer_service::{
    create_dir_durably, create_private_dir, private_file, remove_leftovers, replace_file,
};
use crate::atp::service_session::{
    self, BlockingSession, Frame, FrameLimits, IDLE_TIME, OwnRuntime, Service, ServiceCarrier,
    ServiceClientCarrier, ServiceName, ServiceTarget, Session, SessionError, decode,
};
use crate::cx::Cx;
use crate::net::atp::protocol::PeerId;
use crate::runtime::spawn_blocking;
use crate::types::Time;
use crate::util::path_security::{Directory, StagedFile, open_regular_file};
use parking_lot::{Mutex, MutexGuard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::future::Future;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Wire protocol version for the ATP peer discovery/share/seed service.
pub const DISCOVERY_SERVICE_PROTOCOL_VERSION: u32 = 2;
/// Schema version for durable discovery/share/seed outputs and records.
pub const DISCOVERY_SCHEMA_VERSION: &str = "atp-discovery-v1";

const SERVICE: ServiceName = ServiceName {
    name: "discovery",
    version: DISCOVERY_SERVICE_PROTOCOL_VERSION,
};
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_ANSWER_BYTES: usize = 16 * 1024 * 1024;
/// The largest piece of an object in one frame.
const PIECE_BYTES: usize = 256 * 1024;
/// How long a caller may take between the header of an object and its word that it can store it.
const GO_AHEAD_TIME: Duration = Duration::from_secs(10);
/// How long a caller may take to read one more piece of an object that was withdrawn.
const WITHDRAWAL_GRACE: Duration = Duration::from_secs(1);
/// Wrong tokens or phrases that a pairing session takes.
const MAX_PAIRING_ATTEMPTS: u32 = 3;
/// Words in a confirmation phrase: one of about a million phrases, for three attempts.
const PHRASE_LEN: usize = 4;

const PHRASE_WORDS: [&str; 32] = [
    "amber", "atlas", "birch", "cedar", "coral", "delta", "ember", "flint", "grove", "haven",
    "ivory", "jasper", "kelp", "larch", "maple", "north", "ochre", "pearl", "quartz", "ridge",
    "sable", "taper", "umber", "verge", "willow", "xenon", "yarrow", "zenith", "acorn", "basalt",
    "cinder", "dune",
];

/// Registered peer principal known to a discovery service for RPC authentication.
///
/// Custom `Debug` redacts `auth_token` so secret material never appears in
/// diagnostic output.
#[derive(Clone, PartialEq, Eq)]
pub struct DiscoveryPeerAccount {
    /// Human-readable display label (e.g. `"alice"`).
    pub label: String,
    /// Canonical cryptographic `PeerId` derived from the peer's public material.
    pub peer_id: PeerId,
    /// Shared secret used to authenticate control/retrieval requests.
    /// NEVER serialized into responses or diagnostics.
    pub auth_token: String,
    /// Whether this peer may initiate/manage local shares and seeds as the node owner.
    pub is_owner: bool,
}

impl fmt::Debug for DiscoveryPeerAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryPeerAccount")
            .field("label", &self.label)
            .field("peer_tag", &short_peer_tag(&self.peer_id))
            .field("auth_token", &"<redacted>")
            .field("is_owner", &self.is_owner)
            .finish()
    }
}

impl DiscoveryPeerAccount {
    /// Construct an authenticated peer account with a deterministic `PeerId`
    /// derived from `public_material`.
    pub fn from_public_material(
        label: impl Into<String>,
        public_material: &[u8],
        auth_token: impl Into<String>,
        is_owner: bool,
    ) -> Result<Self, DiscoveryServiceError> {
        let peer_id = PeerId::from_public_key(public_material).map_err(|err| {
            DiscoveryServiceError::InvalidArgument {
                detail: format!("invalid peer identity material: {err}"),
            }
        })?;
        Ok(Self {
            label: label.into(),
            peer_id,
            auth_token: auth_token.into(),
            is_owner,
        })
    }

    /// Lowercase hex encoding of `peer_id`.
    #[must_use]
    pub fn peer_id_hex(&self) -> String {
        hex::encode(self.peer_id.as_bytes())
    }

    /// Non-sensitive short peer tag safe for diagnostics.
    #[must_use]
    pub fn peer_tag(&self) -> String {
        short_peer_tag(&self.peer_id)
    }
}

/// Configuration for starting a live [`AtpDiscoveryService`].
#[derive(Debug, Clone)]
pub struct DiscoveryServiceConfig {
    /// Service data directory for durable pairing/share/seed state.
    pub data_dir: PathBuf,
    /// Path to the real [`PeerDirectory`] JSON file. Must exist (or be created
    /// on init when `create_directory_if_missing` is true); if deleted later,
    /// directory-backed operations fail closed.
    pub directory_path: PathBuf,
    /// Listen address for authenticated TCP RPC & content streaming.
    pub listen: SocketAddr,
    /// How connections are protected. Without TLS, `listen` has to be a loopback address.
    pub carrier: ServiceCarrier,
    /// Whether to initialize an empty `PeerDirectory` file on startup if absent.
    pub create_directory_if_missing: bool,
    /// Registered authenticated peer accounts.
    pub accounts: Vec<DiscoveryPeerAccount>,
    /// Optional deterministic Unix-epoch clock override (seconds) for expiry testing.
    pub initial_clock_override_secs: Option<u64>,
}

impl DiscoveryServiceConfig {
    /// Create a loopback configuration with an owner peer account and default
    /// `directory_path = data_dir/peer-directory.json`.
    #[must_use]
    pub fn loopback_with_owner(data_dir: impl Into<PathBuf>, owner: DiscoveryPeerAccount) -> Self {
        let data_dir = data_dir.into();
        let directory_path = data_dir.join("peer-directory.json");
        Self {
            data_dir,
            directory_path,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            carrier: ServiceCarrier::loopback(),
            create_directory_if_missing: true,
            accounts: vec![owner],
            initial_clock_override_secs: None,
        }
    }

    /// Register an additional peer account.
    pub fn add_account(&mut self, account: DiscoveryPeerAccount) {
        self.accounts.push(account);
    }
}

/// Structured errors returned by [`AtpDiscoveryService`] and [`AtpDiscoveryClient`].
///
/// Never includes raw auth tokens, secrets, or key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DiscoveryServiceError {
    Unavailable { endpoint: String, detail: String },
    Unauthenticated { detail: String },
    Forbidden { detail: String },
    PeerDirectoryMissing { detail: String },
    NotFound { id: String, detail: String },
    Expired { id: String, detail: String },
    Revoked { id: String, detail: String },
    Withdrawn { id: String, detail: String },
    InvalidState { id: String, state: String, detail: String },
    ConfirmationMismatch { detail: String },
    QuotaExceeded { detail: String },
    IntegrityFailed { detail: String },
    InvalidArgument { detail: String },
    Internal { detail: String },
}

impl DiscoveryServiceError {
    /// Stable CLI error type token.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Unavailable { .. } => "atp_discovery_service_unavailable",
            Self::Unauthenticated { .. } => "atp_discovery_unauthenticated",
            Self::Forbidden { .. } => "atp_discovery_forbidden",
            Self::PeerDirectoryMissing { .. } => "atp_peer_directory_missing",
            Self::NotFound { .. } => "atp_discovery_not_found",
            Self::Expired { .. } => "atp_grant_expired",
            Self::Revoked { .. } => "atp_share_revoked",
            Self::Withdrawn { .. } => "atp_seed_withdrawn",
            Self::InvalidState { .. } => "atp_discovery_invalid_state",
            Self::ConfirmationMismatch { .. } => "atp_pair_confirmation_mismatch",
            Self::QuotaExceeded { .. } => "atp_quota_exceeded",
            Self::IntegrityFailed { .. } => "atp_integrity_failed",
            Self::InvalidArgument { .. } => "invalid_argument",
            Self::Internal { .. } => "atp_discovery_internal_error",
        }
    }
}

impl fmt::Display for DiscoveryServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { endpoint, detail } => {
                write!(f, "ATP discovery service at {endpoint} unavailable: {detail}")
            }
            Self::Unauthenticated { detail } => write!(f, "authentication failed: {detail}"),
            Self::Forbidden { detail } => write!(f, "authorization denied: {detail}"),
            Self::PeerDirectoryMissing { detail } => {
                write!(f, "peer directory unavailable: {detail}")
            }
            Self::NotFound { id, detail } => write!(f, "object '{id}' not found: {detail}"),
            Self::Expired { id, detail } => write!(f, "authorization '{id}' expired: {detail}"),
            Self::Revoked { id, detail } => write!(f, "authorization '{id}' revoked: {detail}"),
            Self::Withdrawn { id, detail } => write!(f, "seed '{id}' withdrawn: {detail}"),
            Self::InvalidState { id, state, detail } => {
                write!(f, "invalid state '{state}' for '{id}': {detail}")
            }
            Self::ConfirmationMismatch { detail } => {
                write!(f, "pairing confirmation mismatch: {detail}")
            }
            Self::QuotaExceeded { detail } => write!(f, "quota/limit exceeded: {detail}"),
            Self::IntegrityFailed { detail } => write!(f, "content integrity failed: {detail}"),
            Self::InvalidArgument { detail } => write!(f, "invalid argument: {detail}"),
            Self::Internal { detail } => write!(f, "internal error: {detail}"),
        }
    }
}

impl std::error::Error for DiscoveryServiceError {}

/// Lifecycle state of a pairing ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    Pending,
    Confirmed,
    Cancelled,
    Expired,
    /// Too many wrong tokens or phrases.
    Failed,
}

impl PairingState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }
}

/// Durable pairing record persisted on the discovery service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSessionRecord {
    pub session_id: String,
    pub pairing_token: String,
    pub confirmation_method: String,
    pub confirmation_phrase: String,
    pub initiator_label: String,
    pub peer_hint: Option<String>,
    pub target_peer_tag: Option<String>,
    pub target_peer_id_hex: Option<String>,
    pub state: PairingState,
    /// Attempts to confirm with a wrong token or phrase.
    #[serde(default)]
    pub failed_attempts: u32,
    pub created_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
    pub updated_at_epoch_secs: u64,
}

/// Public diagnostic view of a pairing session (secrets redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSessionView {
    pub session_id: String,
    pub confirmation_method: String,
    pub peer_hint: Option<String>,
    pub peer_tag: Option<String>,
    pub state: PairingState,
    pub created_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

/// Public diagnostic view of an accepted paired identity in `PeerDirectory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedPeerView {
    pub display_name: String,
    pub peer_tag: String,
    pub revoked: bool,
    pub device_count: usize,
}

/// Durable scoped share grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGrantRecord {
    pub share_id: String,
    pub share_code: String,
    pub owner_label: String,
    pub source_path: PathBuf,
    pub file_name: String,
    pub byte_len: u64,
    pub sha256: String,
    pub policy: String,
    pub capabilities: Vec<String>,
    pub recipient_peer_id_hex: Option<String>,
    pub recipient_label: Option<String>,
    pub destination_policy: String,
    pub quota_bytes: u64,
    pub max_downloads: u32,
    pub downloads_completed: u32,
    /// Downloads that began and did not come to their end.
    #[serde(default)]
    pub downloads_failed: u32,
    pub bytes_served_total: u64,
    pub single_use: bool,
    pub revocable: bool,
    pub revoked: bool,
    pub created_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

/// Lifecycle state of a bounded donor seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedState {
    Active,
    Withdrawn,
    Expired,
}

/// Terminal accounting record emitted and persisted when a seed stops/withdraws.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedTerminalAccounting {
    pub schema_version: String,
    pub seed_id: String,
    pub state: SeedState,
    pub file_name: String,
    pub sha256: String,
    pub byte_len: u64,
    pub max_size_bytes: u64,
    pub max_bandwidth_bytes_per_sec: u64,
    pub advertised_at_epoch_secs: u64,
    pub withdrawn_at_epoch_secs: u64,
    pub retrievals_succeeded: u64,
    pub retrievals_rejected: u64,
    /// Retrievals that began and did not come to their end.
    #[serde(default)]
    pub retrievals_failed: u64,
    pub bytes_served_total: u64,
    pub background_work_stopped: bool,
    pub active_workers_remaining: usize,
}

/// Durable bounded seed record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedRecord {
    pub seed_id: String,
    pub seed_uri: String,
    pub owner_label: String,
    pub source_path: PathBuf,
    pub file_name: String,
    pub byte_len: u64,
    pub sha256: String,
    pub policy: String,
    pub priority: String,
    pub relay_enabled: bool,
    pub tags: Vec<String>,
    pub max_size_bytes: u64,
    pub max_bandwidth_bytes_per_sec: u64,
    pub state: SeedState,
    pub advertised_at_epoch_secs: u64,
    pub expires_at_epoch_secs: Option<u64>,
    pub withdrawn_at_epoch_secs: Option<u64>,
    pub retrievals_succeeded: u64,
    pub retrievals_rejected: u64,
    /// Retrievals that began and did not come to their end.
    #[serde(default)]
    pub retrievals_failed: u64,
    pub bytes_served_total: u64,
    pub terminal_accounting: Option<SeedTerminalAccounting>,
}

/// Wire request enum for [`AtpDiscoveryService`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DiscoveryRequest {
    PairInitiate {
        peer_hint: Option<String>,
        confirmation_method: String,
        timeout_seconds: u64,
    },
    PairConfirm {
        pairing_token: String,
        confirmation_phrase: String,
        display_name: Option<String>,
    },
    PairCancel {
        session_id: String,
    },
    PairList {
        detailed: bool,
    },
    ShareCreate {
        source_path: PathBuf,
        expires_seconds: u64,
        max_downloads: u32,
        policy: String,
        capabilities: Vec<String>,
        quota_bytes: u64,
        recipient_peer: Option<String>,
        destination_policy: String,
        single_use: bool,
        revocable: bool,
    },
    ShareRevoke {
        share_code: String,
    },
    SeedStart {
        source_path: PathBuf,
        policy: String,
        ttl_seconds: u64,
        max_size_bytes: u64,
        max_bandwidth_bytes_per_sec: u64,
        priority: String,
        relay_enabled: bool,
        tags: Vec<String>,
    },
    SeedStop {
        seed_id: String,
    },
    SeedInspect {
        seed_id: String,
    },
    ResolveAndFetch {
        uri: String,
    },
}

/// Wire response enum for [`AtpDiscoveryService`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "response_type", rename_all = "snake_case")]
pub enum DiscoveryResponse {
    PairInitiated {
        session_id: String,
        pairing_token: String,
        confirmation_phrase: String,
        confirmation_method: String,
        expires_seconds: u64,
        expires_at_epoch_secs: u64,
        status: String,
    },
    PairConfirmed {
        session_id: String,
        display_name: String,
        peer_tag: String,
        status: String,
        directory_committed: bool,
    },
    PairCancelled {
        session_id: String,
        status: String,
    },
    PairListed {
        sessions: Vec<PairingSessionView>,
        accepted_peers: Vec<AcceptedPeerView>,
    },
    ShareCreated {
        share_id: String,
        share_code: String,
        file_name: String,
        byte_len: u64,
        sha256: String,
        policy: String,
        capabilities: Vec<String>,
        recipient_label: Option<String>,
        recipient_peer_tag: Option<String>,
        expires_seconds: u64,
        max_downloads: u32,
        quota_bytes: u64,
        single_use: bool,
        revocable: bool,
        revocation_id: Option<String>,
    },
    ShareRevoked {
        share_id: String,
        share_code: String,
        revoked: bool,
    },
    SeedStarted {
        seed_id: String,
        seed_uri: String,
        file_name: String,
        byte_len: u64,
        sha256: String,
        policy: String,
        priority: String,
        max_size_bytes: u64,
        max_bandwidth_bytes_per_sec: u64,
        ttl_seconds: u64,
        active_workers: usize,
        status: String,
    },
    SeedStopped {
        accounting: SeedTerminalAccounting,
    },
    SeedStatus {
        seed_id: String,
        seed_uri: String,
        state: SeedState,
        active_workers: usize,
        bytes_served_total: u64,
        retrievals_succeeded: u64,
        retrievals_rejected: u64,
        retrievals_failed: u64,
        terminal_accounting: Option<SeedTerminalAccounting>,
    },
    FetchHeader {
        object_id: String,
        object_kind: String,
        file_name: String,
        byte_len: u64,
        sha256: String,
        source_peer_tag: String,
        policy: String,
    },
    /// Every piece of the object has been sent and the download is on record.
    FetchDone {
        byte_len: u64,
    },
    Error(DiscoveryServiceError),
}

/// Result of a real verified `atp get` retrieval from a live discovery/donor service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedObjectReceipt {
    pub schema_version: String,
    pub object_id: String,
    pub object_kind: String,
    pub source_peer_tag: String,
    pub file_name: String,
    pub destination_path: PathBuf,
    pub bytes_received: u64,
    pub expected_sha256: String,
    pub verified_sha256: String,
    pub digest_verified: bool,
    pub published: bool,
    pub policy: String,
}

impl DiscoveryRequest {
    /// What the logs call this request.
    const fn name(&self) -> &'static str {
        match self {
            Self::PairInitiate { .. } => "pair_initiate",
            Self::PairConfirm { .. } => "pair_confirm",
            Self::PairCancel { .. } => "pair_cancel",
            Self::PairList { .. } => "pair_list",
            Self::ShareCreate { .. } => "share_create",
            Self::ShareRevoke { .. } => "share_revoke",
            Self::SeedStart { .. } => "seed_start",
            Self::SeedStop { .. } => "seed_stop",
            Self::SeedInspect { .. } => "seed_inspect",
            Self::ResolveAndFetch { .. } => "resolve_and_fetch",
        }
    }
}

type Answer = Result<DiscoveryResponse, DiscoveryServiceError>;

fn internal(detail: impl Into<String>) -> DiscoveryServiceError {
    DiscoveryServiceError::Internal {
        detail: detail.into(),
    }
}

fn invalid(detail: impl Into<String>) -> DiscoveryServiceError {
    DiscoveryServiceError::InvalidArgument {
        detail: detail.into(),
    }
}

fn forbidden(detail: impl Into<String>) -> DiscoveryServiceError {
    DiscoveryServiceError::Forbidden {
        detail: detail.into(),
    }
}

fn not_found(id: impl Into<String>, detail: &str) -> DiscoveryServiceError {
    DiscoveryServiceError::NotFound {
        id: id.into(),
        detail: detail.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Callers
// ---------------------------------------------------------------------------

/// Who may call. Fixed while the service runs.
struct Accounts {
    by_label: BTreeMap<String, DiscoveryPeerAccount>,
    labels_by_peer_hex: BTreeMap<String, String>,
    owner: DiscoveryPeerAccount,
}

impl Accounts {
    fn new(accounts: &[DiscoveryPeerAccount]) -> Result<Self, DiscoveryServiceError> {
        let mut by_label = BTreeMap::new();
        let mut labels_by_peer_hex = BTreeMap::new();
        for account in accounts {
            let label = &account.label;
            let refused = if label.is_empty() || label.len() > 255 {
                Some("a label has 1 to 255 bytes")
            } else if account.auth_token.is_empty() {
                Some("its token is empty")
            } else if by_label.insert(label.clone(), account.clone()).is_some() {
                Some("the label is used twice")
            } else {
                None
            };
            if let Some(why) = refused {
                return Err(invalid(format!("account '{label}': {why}")));
            }
            labels_by_peer_hex.insert(account.peer_id_hex(), label.clone());
        }
        let owner = accounts.iter().find(|account| account.is_owner).cloned();
        let owner = owner
            .ok_or_else(|| invalid("discovery service requires at least one owner account"))?;
        Ok(Self {
            by_label,
            labels_by_peer_hex,
            owner,
        })
    }

    /// The account with this label or this peer id in hex.
    fn resolve(&self, selector: &str) -> Option<&DiscoveryPeerAccount> {
        self.by_label.get(selector).or_else(|| {
            let label = self.labels_by_peer_hex.get(selector)?;
            self.by_label.get(label)
        })
    }
}

/// The account that a request comes from.
struct Caller {
    account: DiscoveryPeerAccount,
    /// Whether the caller is on this machine.
    local: bool,
}

impl Caller {
    fn owner(&self, may: &str) -> Result<(), DiscoveryServiceError> {
        if self.account.is_owner {
            Ok(())
        } else {
            Err(forbidden(format!("only the local node owner may {may}")))
        }
    }

    /// For requests that name a path of this machine.
    fn local_owner(&self, may: &str) -> Result<(), DiscoveryServiceError> {
        self.owner(may)?;
        if self.local {
            Ok(())
        } else {
            Err(forbidden(format!(
                "the owner may {may} only from the machine that has the file"
            )))
        }
    }

    fn is_paired(&self, directory: &PeerDirectory) -> bool {
        self.account.is_owner
            || directory
                .peers
                .get(&self.account.peer_id)
                .is_some_and(|record| !record.revoked)
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Which files are behind what is in memory.
#[derive(Default)]
struct Unsaved {
    pairings: bool,
    shares: bool,
    seeds: bool,
}

/// A download whose connection has not ended yet.
struct RunningDownload {
    /// The id of its share or seed.
    object_id: String,
    running: Arc<Running>,
    /// It is among the completed downloads already, because its last piece may be out.
    counted: bool,
}

#[derive(Default)]
struct DiscoveryState {
    clock_override_secs: Option<u64>,
    pairings: BTreeMap<String, PairingSessionRecord>,
    shares: BTreeMap<String, ShareGrantRecord>,
    seeds: BTreeMap<String, SeedRecord>,
    downloads: BTreeMap<u64, RunningDownload>,
    next_download: u64,
    /// When the next piece of a seed with a bandwidth limit may go out.
    paces: BTreeMap<String, Time>,
    unsaved: Unsaved,
}

/// What a caller may download.
struct Granted {
    object_id: String,
    object_kind: &'static str,
    source_path: PathBuf,
    file_name: String,
    byte_len: u64,
    sha256: String,
    policy: String,
    /// Bytes per second. Zero is no limit.
    bandwidth: u64,
}

impl DiscoveryState {
    fn now_secs(&self) -> u64 {
        self.clock_override_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }

    fn active_seeds(&self) -> usize {
        self.seeds
            .values()
            .filter(|seed| seed.state == SeedState::Active)
            .count()
    }

    fn running(&self, object_id: &str) -> impl Iterator<Item = &Arc<Running>> {
        self.downloads
            .values()
            .filter(move |download| download.object_id == object_id)
            .map(|download| &download.running)
    }

    /// Ends the pairing sessions and seeds whose time is over. A download that runs already may
    /// come to its end.
    fn refresh(&mut self) {
        let now = self.now_secs();
        for session in self.pairings.values_mut() {
            if session.state == PairingState::Pending && now >= session.expires_at_epoch_secs {
                session.state = PairingState::Expired;
                session.updated_at_epoch_secs = now;
                self.unsaved.pairings = true;
            }
        }
        let mut expired = Vec::new();
        for (seed_id, seed) in &mut self.seeds {
            let over = seed.expires_at_epoch_secs.is_some_and(|at| now >= at);
            if seed.state == SeedState::Active && over {
                seed.state = SeedState::Expired;
                seed.withdrawn_at_epoch_secs = Some(now);
                self.unsaved.seeds = true;
                expired.push(seed_id.clone());
            }
        }
        for seed_id in &expired {
            self.settle_seed(seed_id);
        }
    }

    /// Writes the last account of a seed that is offered no more, once nobody downloads it.
    fn settle_seed(&mut self, seed_id: &str) {
        let active_seeds = self.active_seeds();
        let running = self.running(seed_id).next().is_some();
        let now = self.now_secs();
        let Some(seed) = self.seeds.get_mut(seed_id) else {
            return;
        };
        if running || seed.state == SeedState::Active || seed.terminal_accounting.is_some() {
            return;
        }
        seed.terminal_accounting = Some(SeedTerminalAccounting {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            seed_id: seed.seed_id.clone(),
            state: seed.state,
            file_name: seed.file_name.clone(),
            sha256: seed.sha256.clone(),
            byte_len: seed.byte_len,
            max_size_bytes: seed.max_size_bytes,
            max_bandwidth_bytes_per_sec: seed.max_bandwidth_bytes_per_sec,
            advertised_at_epoch_secs: seed.advertised_at_epoch_secs,
            withdrawn_at_epoch_secs: seed.withdrawn_at_epoch_secs.unwrap_or(now),
            retrievals_succeeded: seed.retrievals_succeeded,
            retrievals_rejected: seed.retrievals_rejected,
            retrievals_failed: seed.retrievals_failed,
            bytes_served_total: seed.bytes_served_total,
            background_work_stopped: true,
            active_workers_remaining: active_seeds,
        });
        self.paces.remove(seed_id);
        self.unsaved.seeds = true;
    }

    /// Checks one attempt to confirm a pairing session. A wrong one counts, and the last wrong one
    /// ends the session: the phrase is short, so that people can read it to each other.
    fn try_confirmation(
        &mut self,
        session_id: &str,
        token: &str,
        phrase: &str,
    ) -> Result<PairingSessionRecord, DiscoveryServiceError> {
        self.refresh();
        let now = self.now_secs();
        let Some(session) = self.pairings.get_mut(session_id) else {
            return Err(not_found(session_id, "pairing session not found"));
        };
        match session.state {
            PairingState::Pending => {}
            PairingState::Expired => {
                return Err(DiscoveryServiceError::Expired {
                    id: session_id.to_owned(),
                    detail: "pairing session has expired and cannot be confirmed".to_string(),
                });
            }
            state => {
                let state = state.as_str();
                return Err(DiscoveryServiceError::InvalidState {
                    id: session_id.to_owned(),
                    state: state.to_owned(),
                    detail: format!("pairing session is '{state}' and cannot be confirmed"),
                });
            }
        }
        let token_fits = ct_eq_bytes(session.pairing_token.as_bytes(), token.as_bytes());
        let expected_phrase = session.confirmation_phrase.as_bytes();
        let phrase_fits = ct_eq_bytes(expected_phrase, phrase.trim().as_bytes());
        if token_fits && phrase_fits {
            return Ok(session.clone());
        }
        session.failed_attempts += 1;
        session.updated_at_epoch_secs = now;
        let next = match MAX_PAIRING_ATTEMPTS.saturating_sub(session.failed_attempts) {
            0 => {
                session.state = PairingState::Failed;
                "that was the last attempt, start a new pairing".to_owned()
            }
            1 => "one attempt is left".to_owned(),
            left => format!("{left} attempts are left"),
        };
        self.unsaved.pairings = true;
        Err(DiscoveryServiceError::ConfirmationMismatch {
            detail: format!("pairing token or confirmation phrase did not match; {next}"),
        })
    }

    fn grant(
        &mut self,
        directory: &PeerDirectory,
        caller: &Caller,
        uri: &str,
    ) -> Result<Granted, DiscoveryServiceError> {
        self.refresh();
        if uri.starts_with("atp://seed/") || uri.starts_with("seed_") {
            self.grant_seed(directory, caller, uri)
        } else {
            self.grant_share(directory, caller, uri)
        }
    }

    fn grant_seed(
        &mut self,
        directory: &PeerDirectory,
        caller: &Caller,
        uri: &str,
    ) -> Result<Granted, DiscoveryServiceError> {
        let seed_id = strip_seed_prefix(uri);
        let Some(seed) = self.seeds.get_mut(seed_id) else {
            return Err(not_found(uri, "seed advertisement not found"));
        };
        if seed.state == SeedState::Expired {
            return Err(DiscoveryServiceError::Expired {
                id: seed_id.to_owned(),
                detail: "seed advertisement has expired".to_string(),
            });
        }
        let refused = if seed.state == SeedState::Withdrawn {
            Some(seed_withdrawn(seed_id))
        } else if seed.policy != "public" && !caller.is_paired(directory) {
            Some(forbidden(
                "caller is not an authorized paired peer in the peer directory",
            ))
        } else {
            None
        };
        if let Some(refused) = refused {
            seed.retrievals_rejected = seed.retrievals_rejected.saturating_add(1);
            self.unsaved.seeds = true;
            return Err(refused);
        }
        Ok(Granted {
            object_id: seed.seed_id.clone(),
            object_kind: "seed",
            source_path: seed.source_path.clone(),
            file_name: seed.file_name.clone(),
            byte_len: seed.byte_len,
            sha256: seed.sha256.clone(),
            policy: seed.policy.clone(),
            bandwidth: seed.max_bandwidth_bytes_per_sec,
        })
    }

    fn grant_share(
        &self,
        directory: &PeerDirectory,
        caller: &Caller,
        uri: &str,
    ) -> Result<Granted, DiscoveryServiceError> {
        let Some(share) = self.shares.get(strip_share_prefix(uri)) else {
            return Err(not_found(uri, "share grant not found"));
        };
        if share.revoked {
            return Err(share_revoked(&share.share_code));
        }
        if self.now_secs() >= share.expires_at_epoch_secs {
            return Err(DiscoveryServiceError::Expired {
                id: share.share_code.clone(),
                detail: "share grant has expired".to_string(),
            });
        }
        // A download that runs has its place. It gives it back if it fails.
        let running = self
            .downloads
            .values()
            .filter(|download| download.object_id == share.share_id && !download.counted)
            .count();
        let running = u32::try_from(running).unwrap_or(u32::MAX);
        if share.downloads_completed.saturating_add(running) >= share.max_downloads {
            let state = if running == 0 {
                "exhausted".to_owned()
            } else {
                format!("taken, {running} of them by downloads that are running")
            };
            return Err(DiscoveryServiceError::QuotaExceeded {
                detail: format!(
                    "share max_downloads ({}) already {state}",
                    share.max_downloads
                ),
            });
        }
        let promised = share.byte_len.saturating_mul(u64::from(running) + 1);
        if share.quota_bytes > 0
            && share.bytes_served_total.saturating_add(promised) > share.quota_bytes
        {
            return Err(DiscoveryServiceError::QuotaExceeded {
                detail: "share byte quota exhausted".to_string(),
            });
        }

        // Recipient scope enforcement against the real PeerDirectory!
        match share.policy.as_str() {
            "open" => {}
            "peers-only" => {
                if !caller.is_paired(directory) {
                    return Err(forbidden(
                        "caller lacks a completed, non-revoked peer directory authorization",
                    ));
                }
            }
            "specific-peer" => {
                if !caller.is_paired(directory) {
                    return Err(forbidden(
                        "caller is not an active paired peer in the directory",
                    ));
                }
                let recipient = share.recipient_peer_id_hex.as_deref();
                if !caller.account.is_owner && recipient != Some(&*caller.account.peer_id_hex()) {
                    return Err(forbidden(
                        "share is restricted to a different recipient peer",
                    ));
                }
            }
            _ => return Err(forbidden("unknown share policy rejected fail-closed")),
        }
        Ok(Granted {
            object_id: share.share_id.clone(),
            object_kind: "share",
            source_path: share.source_path.clone(),
            file_name: share.file_name.clone(),
            byte_len: share.byte_len,
            sha256: share.sha256.clone(),
            policy: share.policy.clone(),
            bandwidth: 0,
        })
    }

    /// Counts a download of an object. `bytes` is `None` for one that failed.
    fn count_download(&mut self, object_id: &str, bytes: Option<u64>) {
        if let Some(share) = self.shares.get_mut(object_id) {
            match bytes {
                Some(bytes) => {
                    share.downloads_completed = share.downloads_completed.saturating_add(1);
                    share.bytes_served_total = share.bytes_served_total.saturating_add(bytes);
                }
                None => share.downloads_failed = share.downloads_failed.saturating_add(1),
            }
            self.unsaved.shares = true;
        }
        if let Some(seed) = self.seeds.get_mut(object_id) {
            match bytes {
                Some(bytes) => {
                    seed.retrievals_succeeded = seed.retrievals_succeeded.saturating_add(1);
                    seed.bytes_served_total = seed.bytes_served_total.saturating_add(bytes);
                }
                None => seed.retrievals_failed = seed.retrievals_failed.saturating_add(1),
            }
            self.unsaved.seeds = true;
        }
    }
}

fn seed_withdrawn(seed_id: &str) -> DiscoveryServiceError {
    DiscoveryServiceError::Withdrawn {
        id: seed_id.to_owned(),
        detail: "seed has been stopped and withdrawn".to_string(),
    }
}

fn share_revoked(share_code: &str) -> DiscoveryServiceError {
    DiscoveryServiceError::Revoked {
        id: share_code.to_owned(),
        detail: "share grant has been revoked".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

/// A download that ends early when its object is withdrawn.
type Running = service_session::Running<DiscoveryServiceError>;

/// One of the downloads that a share or seed allows. Given back when it is dropped, unless
/// [`Place::use_up`] was called.
struct Place {
    shared: Arc<Shared>,
    number: u64,
    object_id: String,
    byte_len: u64,
    running: Arc<Running>,
    used_up: bool,
}

impl Place {
    fn take(shared: &Arc<Shared>, state: &mut DiscoveryState, granted: &Granted) -> Self {
        let number = state.next_download;
        state.next_download += 1;
        let running = Arc::<Running>::default();
        let object_id = granted.object_id.clone();
        let download = RunningDownload {
            object_id: object_id.clone(),
            running: Arc::clone(&running),
            counted: false,
        };
        state.downloads.insert(number, download);
        Self {
            shared: Arc::clone(shared),
            number,
            object_id,
            byte_len: granted.byte_len,
            running,
            used_up: false,
        }
    }

    /// Counts the download for good. This comes before its last piece goes out, because from then
    /// on the caller can have all of it, whatever it says.
    fn use_up(&mut self) -> Result<(), DiscoveryServiceError> {
        let files = self.shared.files.lock();
        let mut state = self.shared.state.lock();
        self.running.check()?;
        state.count_download(&self.object_id, Some(self.byte_len));
        if let Some(download) = state.downloads.get_mut(&self.number) {
            download.counted = true;
        }
        self.used_up = true;
        drop(state);
        self.shared.save(&files)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.downloads.remove(&self.number);
        if !self.used_up {
            state.count_download(&self.object_id, None);
        }
        state.settle_seed(&self.object_id);
        drop(state);
        self.running.finish();
    }
}

/// A download that is running, with the file it reads.
struct Download {
    place: Place,
    file: File,
    hasher: Sha256,
    read: u64,
    sha256: String,
    /// Bytes per second. Zero is no limit.
    bandwidth: u64,
}

impl Download {
    const fn is_done(&self) -> bool {
        self.read == self.place.byte_len
    }

    fn next_len(&self) -> usize {
        let most = match self.bandwidth {
            0 => PIECE_BYTES as u64,
            // Small enough to keep the flow of a slow seed even.
            limit => (limit / 4).clamp(1024, PIECE_BYTES as u64),
        };
        usize::try_from(most.min(self.place.byte_len - self.read)).unwrap_or(PIECE_BYTES)
    }

    /// Reads the next piece. The last one is given out only if the whole file is still the one that
    /// was shared, and only after the download has been counted.
    fn next_piece(&mut self) -> Result<Vec<u8>, DiscoveryServiceError> {
        self.place.running.check()?;
        let mut piece = vec![0; self.next_len()];
        self.file
            .read_exact(&mut piece)
            .map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => source_changed(),
                _ => DiscoveryServiceError::IntegrityFailed {
                    detail: format!("read donor file: {error}"),
                },
            })?;
        self.hasher.update(&piece);
        self.read += piece.len() as u64;
        if self.is_done() {
            let hasher = std::mem::take(&mut self.hasher);
            if hex::encode(hasher.finalize()) != self.sha256 {
                return Err(source_changed());
            }
            self.place.use_up()?;
        }
        Ok(piece)
    }
}

fn source_changed() -> DiscoveryServiceError {
    DiscoveryServiceError::IntegrityFailed {
        detail: "donor file changed since grant registration".to_string(),
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// What the connections of a service share. The methods that touch files block, so they run in the
/// blocking pool.
struct Shared {
    accounts: Accounts,
    data_dir: PathBuf,
    directory_path: PathBuf,
    /// Held while a state file or the peer directory is read or written, and taken before `state`.
    files: Mutex<()>,
    /// Never held while a file is read or written.
    state: Mutex<DiscoveryState>,
}

const PAIRINGS_FILE: &str = "pairings.json";
const SHARES_FILE: &str = "shares.json";
const SEEDS_FILE: &str = "seeds.json";

impl Shared {
    fn open(config: &DiscoveryServiceConfig) -> Result<Self, DiscoveryServiceError> {
        let accounts = Accounts::new(&config.accounts)?;
        let state_dir = config.data_dir.join("state");
        let failed = |what: &str, error: &dyn fmt::Display| internal(format!("{what}: {error}"));
        // The phrases of pairing sessions are in there.
        create_private_dir(&state_dir).map_err(|error| failed("create state dir", &error))?;
        for name in [PAIRINGS_FILE, SHARES_FILE, SEEDS_FILE] {
            remove_leftovers(&state_dir, name)
                .map_err(|error| failed("clean the state dir", &error))?;
        }
        if config.create_directory_if_missing && !config.directory_path.exists() {
            if let Some(parent) = config.directory_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| failed("create directory parent", &error))?;
            }
            PeerDirectory::new()
                .save_json(&config.directory_path)
                .map_err(|error| failed("initialize peer directory", &error))?;
        }

        let mut state = DiscoveryState {
            clock_override_secs: config.initial_clock_override_secs,
            pairings: load_optional_json(&state_dir.join(PAIRINGS_FILE))?,
            shares: load_optional_json(&state_dir.join(SHARES_FILE))?,
            seeds: load_optional_json(&state_dir.join(SEEDS_FILE))?,
            ..DiscoveryState::default()
        };
        state.refresh();
        // Some may have been withdrawn just when the service was killed.
        let ids: Vec<String> = state.seeds.keys().cloned().collect();
        for seed_id in &ids {
            state.settle_seed(seed_id);
        }
        Ok(Self {
            accounts,
            data_dir: config.data_dir.clone(),
            directory_path: config.directory_path.clone(),
            files: Mutex::new(()),
            state: Mutex::new(state),
        })
    }

    /// Writes the files that are behind.
    fn save(&self, _files: &MutexGuard<'_, ()>) -> Result<(), DiscoveryServiceError> {
        fn json<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
            serde_json::to_vec_pretty(value).map_err(io::Error::from)
        }
        let behind = {
            let mut state = self.state.lock();
            let unsaved = std::mem::take(&mut state.unsaved);
            [
                (unsaved.pairings).then(|| (PAIRINGS_FILE, json(&state.pairings))),
                (unsaved.shares).then(|| (SHARES_FILE, json(&state.shares))),
                (unsaved.seeds).then(|| (SEEDS_FILE, json(&state.seeds))),
            ]
        };
        for (name, json) in behind.into_iter().flatten() {
            let path = self.data_dir.join("state").join(name);
            json.and_then(|json| replace_file(&path, &json, private_file()))
                .map_err(|error| {
                    self.state.lock().unsaved = Unsaved {
                        pairings: true,
                        shares: true,
                        seeds: true,
                    };
                    internal(format!("write {}: {error}", path.display()))
                })?;
        }
        Ok(())
    }

    fn load_peer_directory(
        &self,
        _files: &MutexGuard<'_, ()>,
    ) -> Result<PeerDirectory, DiscoveryServiceError> {
        if !self.directory_path.is_file() {
            return Err(DiscoveryServiceError::PeerDirectoryMissing {
                detail: "required peer directory file is missing; refusing authorization"
                    .to_string(),
            });
        }
        PeerDirectory::load_json(&self.directory_path).map_err(|error| {
            DiscoveryServiceError::PeerDirectoryMissing {
                detail: format!("could not load peer directory: {error}"),
            }
        })
    }

    /// Replaces the peer directory in one step. It keeps its mode, and a link to it stays one.
    fn save_peer_directory(
        &self,
        _files: &MutexGuard<'_, ()>,
        directory: &PeerDirectory,
    ) -> Result<(), DiscoveryServiceError> {
        let write = || {
            let path = fs::canonicalize(&self.directory_path)?;
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut options = private_file();
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
                options.mode(fs::metadata(&path)?.permissions().mode() & 0o777);
            }
            replace_file(&path, &serde_json::to_vec_pretty(directory)?, options)
        };
        write().map_err(|error: io::Error| internal(format!("save peer directory: {error}")))
    }

    fn pair_initiate(
        &self,
        caller: &Caller,
        peer_hint: Option<String>,
        confirmation_method: String,
        timeout_seconds: u64,
    ) -> Answer {
        caller.owner("initiate pairing sessions")?;
        if !["visual", "audio", "manual"].contains(&confirmation_method.as_str()) {
            return Err(invalid(format!(
                "unsupported confirmation method '{confirmation_method}'"
            )));
        }
        if timeout_seconds == 0 || timeout_seconds > 86_400 {
            return Err(invalid("pairing timeout must be within 1..=86400 seconds"));
        }
        let session_id = new_id("pair")?;
        // Nothing that the token says helps to find the phrase.
        let confirmation_phrase = random_bytes::<PHRASE_LEN>()?
            .map(|byte| PHRASE_WORDS[usize::from(byte) % PHRASE_WORDS.len()])
            .join(" ");
        let pairing_token = format!(
            "atp://pair/{session_id}/method:{confirmation_method}/timeout:{timeout_seconds}"
        );

        let files = self.files.lock();
        let mut state = self.state.lock();
        let now = state.now_secs();
        let expires_at = now.saturating_add(timeout_seconds);
        let record = PairingSessionRecord {
            session_id: session_id.clone(),
            pairing_token: pairing_token.clone(),
            confirmation_method: confirmation_method.clone(),
            confirmation_phrase: confirmation_phrase.clone(),
            initiator_label: caller.account.label.clone(),
            peer_hint,
            target_peer_tag: None,
            target_peer_id_hex: None,
            state: PairingState::Pending,
            failed_attempts: 0,
            created_at_epoch_secs: now,
            expires_at_epoch_secs: expires_at,
            updated_at_epoch_secs: now,
        };
        state.pairings.insert(session_id.clone(), record);
        state.unsaved.pairings = true;
        drop(state);
        self.save(&files)?;
        Ok(DiscoveryResponse::PairInitiated {
            session_id,
            pairing_token,
            confirmation_phrase,
            confirmation_method,
            expires_seconds: timeout_seconds,
            expires_at_epoch_secs: expires_at,
            status: "pending_confirmation".to_string(),
        })
    }

    fn pair_confirm(
        &self,
        caller: &Caller,
        pairing_token: &str,
        confirmation_phrase: &str,
        display_name: Option<String>,
    ) -> Answer {
        let session_id = extract_session_id_from_token(pairing_token)
            .ok_or_else(|| invalid("pairing token must start with 'atp://pair/pair_...'"))?;
        // Kept to the end, so that nothing happens to the session in between.
        let files = self.files.lock();
        let attempt =
            self.state
                .lock()
                .try_confirmation(&session_id, pairing_token, confirmation_phrase);
        // A wrong attempt counts for good before the caller hears of it.
        self.save(&files)?;
        let session = attempt?;

        let account = &caller.account;
        let mut directory = self.load_peer_directory(&files)?;
        let label = display_name
            .or(session.peer_hint)
            .unwrap_or_else(|| account.label.clone());
        let record = PeerRecord::new(account.peer_id, label.clone())
            .map_err(|error| invalid(format!("invalid peer display name: {error}")))?;
        directory.upsert_peer(record, Some(self.accounts.owner.peer_id));
        self.save_peer_directory(&files, &directory)?;

        let mut state = self.state.lock();
        let now = state.now_secs();
        if let Some(session) = state.pairings.get_mut(&session_id) {
            session.state = PairingState::Confirmed;
            session.target_peer_tag = Some(account.peer_tag());
            session.target_peer_id_hex = Some(account.peer_id_hex());
            session.updated_at_epoch_secs = now;
        }
        state.unsaved.pairings = true;
        drop(state);
        self.save(&files)?;
        Ok(DiscoveryResponse::PairConfirmed {
            session_id,
            display_name: label,
            peer_tag: account.peer_tag(),
            status: "confirmed".to_string(),
            directory_committed: true,
        })
    }

    fn pair_cancel(&self, session_id: String) -> Answer {
        if !session_id.starts_with("pair_") {
            return Err(invalid("session_id must start with 'pair_'"));
        }
        let files = self.files.lock();
        let mut state = self.state.lock();
        state.refresh();
        let now = state.now_secs();
        let Some(session) = state.pairings.get_mut(&session_id) else {
            return Err(not_found(session_id, "pairing session not found"));
        };
        if session.state == PairingState::Confirmed {
            return Err(DiscoveryServiceError::InvalidState {
                id: session_id,
                state: "confirmed".to_string(),
                detail: "cannot cancel an already-confirmed pairing; revoke the peer in the \
                         directory instead"
                    .to_string(),
            });
        }
        session.state = PairingState::Cancelled;
        session.updated_at_epoch_secs = now;
        state.unsaved.pairings = true;
        drop(state);
        self.save(&files)?;
        Ok(DiscoveryResponse::PairCancelled {
            session_id,
            status: "cancelled".to_string(),
        })
    }

    fn pair_list(&self, caller: &Caller) -> Answer {
        let files = self.files.lock();
        let directory = self.load_peer_directory(&files)?;
        let mut state = self.state.lock();
        state.refresh();
        // Who knows the id of a session can cancel it and use up its attempts.
        let peer_id_hex = caller.account.peer_id_hex();
        let sessions = state
            .pairings
            .values()
            .filter(|session| {
                caller.account.is_owner
                    || session.target_peer_id_hex.as_deref() == Some(&*peer_id_hex)
            })
            .map(|session| PairingSessionView {
                session_id: session.session_id.clone(),
                confirmation_method: session.confirmation_method.clone(),
                peer_hint: session.peer_hint.clone(),
                peer_tag: session.target_peer_tag.clone(),
                state: session.state,
                created_at_epoch_secs: session.created_at_epoch_secs,
                expires_at_epoch_secs: session.expires_at_epoch_secs,
            })
            .collect();
        drop(state);
        self.save(&files)?;
        let accepted_peers = directory
            .peers
            .values()
            .filter(|peer| !peer.revoked)
            .map(|peer| AcceptedPeerView {
                display_name: peer.display_name.clone(),
                peer_tag: short_peer_tag(&peer.peer_id),
                revoked: peer.revoked,
                device_count: peer.devices.len(),
            })
            .collect();
        Ok(DiscoveryResponse::PairListed {
            sessions,
            accepted_peers,
        })
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn share_create(
        &self,
        caller: &Caller,
        source_path: PathBuf,
        expires_seconds: u64,
        max_downloads: u32,
        policy: String,
        capabilities: Vec<String>,
        quota_bytes: u64,
        recipient_peer: Option<&str>,
        destination_policy: String,
        single_use: bool,
        revocable: bool,
    ) -> Answer {
        caller.local_owner("mint scoped shares")?;
        if !["open", "peers-only", "specific-peer"].contains(&policy.as_str()) {
            return Err(invalid(format!("unsupported share policy '{policy}'")));
        }
        if expires_seconds == 0 {
            return Err(invalid("share expiration must be >= 1 second"));
        }
        // Before the locks: this can take minutes.
        let source = Source::read(&source_path, "share", quota_bytes)?;
        let share_id = new_id("shr")?;
        let share_code = format!("atp://share/{share_id}");
        let max_downloads = if single_use { 1 } else { max_downloads.max(1) };

        let files = self.files.lock();
        let directory = self.load_peer_directory(&files)?;
        let recipient = if policy == "specific-peer" {
            let selector = recipient_peer
                .ok_or_else(|| invalid("--peer-id is required for --policy specific-peer"))?;
            Some((
                resolve_peer_in_directory(&directory, &self.accounts, selector)?,
                selector,
            ))
        } else {
            None
        };
        let recipient_label = recipient.map(|(peer_id, selector)| {
            let record = directory.peers.get(&peer_id);
            record.map_or_else(|| selector.to_string(), |peer| peer.display_name.clone())
        });

        let mut state = self.state.lock();
        let now = state.now_secs();
        let record = ShareGrantRecord {
            share_id: share_id.clone(),
            share_code: share_code.clone(),
            owner_label: caller.account.label.clone(),
            source_path,
            file_name: source.file_name.clone(),
            byte_len: source.byte_len,
            sha256: source.sha256.clone(),
            policy: policy.clone(),
            capabilities: capabilities.clone(),
            recipient_peer_id_hex: recipient.map(|(peer_id, _)| hex::encode(peer_id.as_bytes())),
            recipient_label: recipient_label.clone(),
            destination_policy,
            quota_bytes,
            max_downloads,
            downloads_completed: 0,
            downloads_failed: 0,
            bytes_served_total: 0,
            single_use,
            revocable,
            revoked: false,
            created_at_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(expires_seconds),
        };
        state.shares.insert(share_id.clone(), record);
        state.unsaved.shares = true;
        drop(state);
        self.save(&files)?;
        Ok(DiscoveryResponse::ShareCreated {
            share_id: share_id.clone(),
            share_code,
            file_name: source.file_name,
            byte_len: source.byte_len,
            sha256: source.sha256,
            policy,
            capabilities,
            recipient_label,
            recipient_peer_tag: recipient.map(|(peer_id, _)| short_peer_tag(&peer_id)),
            expires_seconds,
            max_downloads,
            quota_bytes,
            single_use,
            revocable,
            revocation_id: revocable.then_some(share_id),
        })
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn seed_start(
        &self,
        caller: &Caller,
        source_path: PathBuf,
        policy: String,
        ttl_seconds: u64,
        max_size_bytes: u64,
        max_bandwidth_bytes_per_sec: u64,
        priority: String,
        relay_enabled: bool,
        tags: Vec<String>,
    ) -> Answer {
        caller.local_owner("advertise seeds")?;
        // Before the locks: this can take minutes.
        let source = Source::read(&source_path, "seed", max_size_bytes)?;
        let seed_id = new_id("seed")?;
        let seed_uri = format!("atp://seed/{seed_id}");

        let files = self.files.lock();
        let mut state = self.state.lock();
        state.refresh();
        let now = state.now_secs();
        let record = SeedRecord {
            seed_id: seed_id.clone(),
            seed_uri: seed_uri.clone(),
            owner_label: caller.account.label.clone(),
            source_path,
            file_name: source.file_name.clone(),
            byte_len: source.byte_len,
            sha256: source.sha256.clone(),
            policy: policy.clone(),
            priority: priority.clone(),
            relay_enabled,
            tags,
            max_size_bytes,
            max_bandwidth_bytes_per_sec,
            state: SeedState::Active,
            advertised_at_epoch_secs: now,
            expires_at_epoch_secs: (ttl_seconds > 0).then(|| now.saturating_add(ttl_seconds)),
            withdrawn_at_epoch_secs: None,
            retrievals_succeeded: 0,
            retrievals_rejected: 0,
            retrievals_failed: 0,
            bytes_served_total: 0,
            terminal_accounting: None,
        };
        state.seeds.insert(seed_id.clone(), record);
        state.unsaved.seeds = true;
        let active_workers = state.active_seeds();
        drop(state);
        self.save(&files)?;
        Ok(DiscoveryResponse::SeedStarted {
            seed_id,
            seed_uri,
            file_name: source.file_name,
            byte_len: source.byte_len,
            sha256: source.sha256,
            policy,
            priority,
            max_size_bytes,
            max_bandwidth_bytes_per_sec,
            ttl_seconds,
            active_workers,
            status: "seeding".to_string(),
        })
    }

    fn seed_inspect(&self, seed_id: String) -> Answer {
        let mut state = self.state.lock();
        state.refresh();
        let Some(seed) = state.seeds.get(strip_seed_prefix(&seed_id)) else {
            return Err(not_found(seed_id, "seed not found"));
        };
        Ok(DiscoveryResponse::SeedStatus {
            seed_id: seed.seed_id.clone(),
            seed_uri: seed.seed_uri.clone(),
            state: seed.state,
            active_workers: usize::from(seed.state == SeedState::Active),
            bytes_served_total: seed.bytes_served_total,
            retrievals_succeeded: seed.retrievals_succeeded,
            retrievals_rejected: seed.retrievals_rejected,
            retrievals_failed: seed.retrievals_failed,
            terminal_accounting: seed.terminal_accounting.clone(),
        })
    }

    /// Withdraws a seed and gives the downloads that have to end.
    fn withdraw_seed(
        &self,
        caller: &Caller,
        seed_id: &str,
    ) -> Result<Vec<Arc<Running>>, DiscoveryServiceError> {
        caller.owner("stop seeds")?;
        let files = self.files.lock();
        let mut state = self.state.lock();
        state.refresh();
        let now = state.now_secs();
        let key = strip_seed_prefix(seed_id);
        let Some(seed) = state.seeds.get_mut(key) else {
            return Err(not_found(seed_id, "seed advertisement not found"));
        };
        if seed.state == SeedState::Active {
            seed.state = SeedState::Withdrawn;
            seed.withdrawn_at_epoch_secs = Some(now);
            state.unsaved.seeds = true;
        }
        let running: Vec<_> = state.running(key).cloned().collect();
        for download in &running {
            download.withdraw(seed_withdrawn(key));
        }
        state.settle_seed(key);
        drop(state);
        self.save(&files)?;
        Ok(running)
    }

    /// The last account of a seed whose downloads have ended.
    fn seed_account(&self, seed_id: &str) -> Answer {
        let files = self.files.lock();
        let account = {
            let state = self.state.lock();
            let seed = state.seeds.get(strip_seed_prefix(seed_id));
            seed.and_then(|seed| seed.terminal_accounting.clone())
        };
        self.save(&files)?;
        let accounting = account.ok_or_else(|| internal("a withdrawn seed is still in use"))?;
        Ok(DiscoveryResponse::SeedStopped { accounting })
    }

    async fn stop_seed(self: Arc<Self>, caller: Caller, seed_id: String) -> Answer {
        let seed_id = Arc::<str>::from(seed_id);
        let id = Arc::clone(&seed_id);
        let running = Arc::clone(&self).in_pool(move |shared| shared.withdraw_seed(&caller, &id));
        for download in running.await? {
            download.finished().await;
        }
        self.in_pool(move |shared| shared.seed_account(&seed_id))
            .await
    }

    /// Revokes a share and gives the downloads that have to end.
    fn withdraw_share(
        &self,
        caller: &Caller,
        share_code: &str,
    ) -> Result<(DiscoveryResponse, Vec<Arc<Running>>), DiscoveryServiceError> {
        caller.owner("revoke shares")?;
        let files = self.files.lock();
        let mut state = self.state.lock();
        let Some(share) = state.shares.get_mut(strip_share_prefix(share_code)) else {
            return Err(not_found(share_code, "share grant not found"));
        };
        share.revoked = true;
        let share_id = share.share_id.clone();
        let share_code = share.share_code.clone();
        state.unsaved.shares = true;
        let running: Vec<_> = state.running(&share_id).cloned().collect();
        for download in &running {
            download.withdraw(share_revoked(&share_code));
        }
        drop(state);
        self.save(&files)?;
        let answer = DiscoveryResponse::ShareRevoked {
            share_id,
            share_code,
            revoked: true,
        };
        Ok((answer, running))
    }

    async fn revoke_share(self: Arc<Self>, caller: Caller, share_code: String) -> Answer {
        let revoked = self.in_pool(move |shared| shared.withdraw_share(&caller, &share_code));
        let (answer, running) = revoked.await?;
        for download in running {
            download.finished().await;
        }
        Ok(answer)
    }

    /// Looks `uri` up for `caller` and takes a place among its downloads.
    fn begin_download(
        self: &Arc<Self>,
        caller: &Caller,
        uri: &str,
    ) -> Result<(DiscoveryResponse, Download), DiscoveryServiceError> {
        let files = self.files.lock();
        // Every object resolution requires the PeerDirectory to be intact & readable.
        let directory = self.load_peer_directory(&files)?;
        let mut state = self.state.lock();
        let granted = state.grant(&directory, caller, uri);
        let granted = granted.map(|granted| (Place::take(self, &mut state, &granted), granted));
        drop(state);
        let saved = self.save(&files);
        drop(files);
        let (place, granted) = granted?;
        saved?;

        let file = open_regular_file(&granted.source_path).map_err(|error| {
            DiscoveryServiceError::IntegrityFailed {
                detail: format!("read donor file: {error}"),
            }
        });
        let (file, byte_len) = file?;
        if byte_len != granted.byte_len {
            return Err(source_changed());
        }
        let header = DiscoveryResponse::FetchHeader {
            object_id: granted.object_id,
            object_kind: granted.object_kind.to_string(),
            file_name: granted.file_name,
            byte_len,
            sha256: granted.sha256.clone(),
            source_peer_tag: self.accounts.owner.peer_tag(),
            policy: granted.policy,
        };
        let download = Download {
            place,
            file,
            hasher: Sha256::new(),
            read: 0,
            sha256: granted.sha256,
            bandwidth: granted.bandwidth,
        };
        Ok((header, download))
    }

    /// How long the next piece of `download` has to wait. All downloads of a seed share its limit.
    fn pace(&self, now: Time, download: &Download) -> Duration {
        let limit = u128::from(download.bandwidth);
        if limit == 0 {
            return Duration::ZERO;
        }
        let nanos = download.next_len() as u128 * 1_000_000_000 / limit;
        let cost = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        let mut state = self.state.lock();
        let object_id = download.place.object_id.clone();
        let free = state.paces.entry(object_id).or_insert(now);
        *free = (*free).max(now) + cost;
        Duration::from_nanos(free.duration_since(now))
    }

    /// Sends the object of `download`. The caller says first that it has room for it, so that a
    /// download that it cannot keep does not count.
    async fn deliver(
        self: &Arc<Self>,
        cx: &Cx,
        session: &mut Session,
        header: DiscoveryResponse,
        mut download: Download,
    ) -> Result<Answer, SessionError> {
        let running = Arc::clone(&download.place.running);
        let byte_len = download.place.byte_len;
        session.send(cx, &header).await?;
        let go_ahead = session.receive_message::<bool>(cx, GO_AHEAD_TIME, 8);
        let go_ahead = running.unless_withdrawn(cx, Duration::ZERO, go_ahead).await;
        if go_ahead.transpose()? == Some(false) {
            return Ok(Err(invalid("the caller does not want the object")));
        }
        loop {
            let wait = self.pace(cx.now(), &download);
            if !wait.is_zero() {
                let wait = crate::time::sleep(cx.now(), wait);
                let wait = running.unless_withdrawn(cx, Duration::ZERO, wait);
                session.working(cx, wait).await?;
            }
            let read = spawn_blocking(move || {
                let piece = download.next_piece();
                (download, piece)
            });
            let piece;
            (download, piece) = session.working(cx, read).await?;
            let piece = match piece {
                Ok(piece) => piece,
                Err(error) => return Ok(Err(error)),
            };
            if !piece.is_empty() {
                let sent = session.send_data(cx, &piece);
                // A caller that has stopped reading holds nobody up.
                match running.unless_withdrawn(cx, WITHDRAWAL_GRACE, sent).await {
                    Some(sent) => sent?,
                    None => return Err(SessionError::Closed),
                }
            }
            if download.is_done() {
                break;
            }
        }
        Ok(Ok(DiscoveryResponse::FetchDone { byte_len }))
    }

    /// Runs `work`, which blocks, in the blocking pool.
    async fn in_pool<T: Send + 'static>(
        self: Arc<Self>,
        work: impl FnOnce(&Arc<Self>) -> T + Send + 'static,
    ) -> T {
        spawn_blocking(move || work(&self)).await
    }

    async fn answer(
        self: &Arc<Self>,
        cx: &Cx,
        session: &mut Session,
        request: DiscoveryRequest,
    ) -> Result<Answer, SessionError> {
        let Some(account) = self.accounts.by_label.get(session.caller()).cloned() else {
            return Ok(Err(DiscoveryServiceError::Unauthenticated {
                detail: "caller identity rejected".to_string(),
            }));
        };
        let local = session.peer().ip().is_loopback();
        let caller = Caller { account, local };
        let shared = Arc::clone(self);
        let work: Pin<Box<dyn Future<Output = Answer> + Send>> = match request {
            DiscoveryRequest::PairInitiate {
                peer_hint,
                confirmation_method,
                timeout_seconds,
            } => Box::pin(shared.in_pool(move |shared| {
                shared.pair_initiate(&caller, peer_hint, confirmation_method, timeout_seconds)
            })),
            DiscoveryRequest::PairConfirm {
                pairing_token,
                confirmation_phrase,
                display_name,
            } => Box::pin(shared.in_pool(move |shared| {
                shared.pair_confirm(&caller, &pairing_token, &confirmation_phrase, display_name)
            })),
            DiscoveryRequest::PairCancel { session_id } => {
                Box::pin(shared.in_pool(move |shared| shared.pair_cancel(session_id)))
            }
            DiscoveryRequest::PairList { detailed: _ } => {
                Box::pin(shared.in_pool(move |shared| shared.pair_list(&caller)))
            }
            DiscoveryRequest::ShareCreate {
                source_path,
                expires_seconds,
                max_downloads,
                policy,
                capabilities,
                quota_bytes,
                recipient_peer,
                destination_policy,
                single_use,
                revocable,
            } => Box::pin(shared.in_pool(move |shared| {
                shared.share_create(
                    &caller,
                    source_path,
                    expires_seconds,
                    max_downloads,
                    policy,
                    capabilities,
                    quota_bytes,
                    recipient_peer.as_deref(),
                    destination_policy,
                    single_use,
                    revocable,
                )
            })),
            DiscoveryRequest::ShareRevoke { share_code } => {
                Box::pin(shared.revoke_share(caller, share_code))
            }
            DiscoveryRequest::SeedStart {
                source_path,
                policy,
                ttl_seconds,
                max_size_bytes,
                max_bandwidth_bytes_per_sec,
                priority,
                relay_enabled,
                tags,
            } => Box::pin(shared.in_pool(move |shared| {
                shared.seed_start(
                    &caller,
                    source_path,
                    policy,
                    ttl_seconds,
                    max_size_bytes,
                    max_bandwidth_bytes_per_sec,
                    priority,
                    relay_enabled,
                    tags,
                )
            })),
            DiscoveryRequest::SeedStop { seed_id } => Box::pin(shared.stop_seed(caller, seed_id)),
            DiscoveryRequest::SeedInspect { seed_id } => {
                Box::pin(shared.in_pool(move |shared| shared.seed_inspect(seed_id)))
            }
            DiscoveryRequest::ResolveAndFetch { uri } => {
                let begun = shared.in_pool(move |shared| shared.begin_download(&caller, &uri));
                return match session.working(cx, begun).await? {
                    Ok((header, download)) => self.deliver(cx, session, header, download).await,
                    Err(error) => Ok(Err(error)),
                };
            }
        };
        session.working(cx, work).await
    }
}

impl Service for Shared {
    fn name(&self) -> ServiceName {
        SERVICE
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        let account = self.accounts.by_label.get(caller)?;
        Some(Zeroizing::new(account.auth_token.clone()))
    }

    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        let limits = FrameLimits {
            message: MAX_REQUEST_BYTES,
            data: 0,
        };
        while let Ok(frame) = session.receive(&cx, IDLE_TIME, limits).await {
            let request = match &frame {
                Frame::Message(body) => decode::<DiscoveryRequest>(body),
                Frame::Data(_) => Err(SessionError::Protocol(
                    "a piece of a file where a request belongs".to_owned(),
                )),
            };
            let (name, answered) = match request {
                Ok(request) => {
                    let name = request.name();
                    (name, self.answer(&cx, &mut session, request).await)
                }
                Err(error) => {
                    let error = invalid(format!("malformed discovery request: {error}"));
                    ("unreadable", Ok(Err(error)))
                }
            };
            let decision = match &answered {
                Ok(Ok(_)) => "done".to_owned(),
                Ok(Err(refused)) => refused.error_code().to_owned(),
                Err(error) => format!("connection lost: {error}"),
            };
            let bytes = match &answered {
                Ok(Ok(DiscoveryResponse::FetchDone { byte_len })) => *byte_len,
                _ => 0,
            };
            let fields = [
                ("session", session.id()),
                ("caller", session.caller()),
                ("request", name),
                ("decision", &decision),
                ("bytes", &bytes.to_string()),
            ];
            cx.trace_with_fields("atp_discovery.request", &fields);
            let Ok(answer) = answered else {
                return;
            };
            let answer = answer.unwrap_or_else(DiscoveryResponse::Error);
            if session.send(&cx, &answer).await.is_err() {
                return;
            }
        }
    }
}

/// Live authenticated ATP peer-discovery, pairing, sharing, and bounded seeding service.
///
/// It runs on a runtime of its own until it is shut down or dropped.
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::discovery_service).
pub struct AtpDiscoveryService {
    listen_addr: SocketAddr,
    shared: Arc<Shared>,
    runtime: OwnRuntime,
}

impl fmt::Debug for AtpDiscoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpDiscoveryService")
            .field("listen_addr", &self.listen_addr)
            .finish_non_exhaustive()
    }
}

impl AtpDiscoveryService {
    /// Bind and start a live [`AtpDiscoveryService`].
    ///
    /// # Errors
    ///
    /// Fails when the accounts or the state files are not usable, when the address cannot be bound,
    /// and when the address is not a loopback address and [`DiscoveryServiceConfig::carrier`] has no
    /// TLS.
    pub fn start(config: DiscoveryServiceConfig) -> Result<Self, DiscoveryServiceError> {
        let shared = Arc::new(Shared::open(&config)?);
        let service = Arc::clone(&shared);
        let DiscoveryServiceConfig {
            listen, carrier, ..
        } = config;
        let started = OwnRuntime::start(async |cx| {
            service_session::start(&cx, listen, carrier, service).await
        });
        let (runtime, (listen_addr, _)) = started.map_err(|error| match error {
            SessionError::Unprotected(_) => invalid(error.to_string()),
            error => internal(format!("start the discovery service on {listen}: {error}")),
        })?;
        Ok(Self {
            listen_addr,
            shared,
            runtime,
        })
    }

    /// Bound service TCP address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Set a deterministic service clock override (Unix epoch seconds).
    pub fn set_clock_override(&self, epoch_secs: Option<u64>) {
        let files = self.shared.files.lock();
        let mut state = self.shared.state.lock();
        state.clock_override_secs = epoch_secs;
        state.refresh();
        drop(state);
        // What fails here is written with the next change.
        let _ = self.shared.save(&files);
    }

    /// Count of currently active seed donor registrations.
    #[must_use]
    pub fn active_seed_worker_count(&self) -> usize {
        self.shared.state.lock().active_seeds()
    }

    /// Count of downloads that are running.
    #[must_use]
    pub fn in_flight_transfer_count(&self) -> usize {
        self.shared.state.lock().downloads.len()
    }

    /// Inspect a durable seed record directly.
    #[must_use]
    pub fn inspect_seed(&self, seed_id: &str) -> Option<SeedRecord> {
        let mut state = self.shared.state.lock();
        state.refresh();
        state.seeds.get(seed_id).cloned()
    }

    /// Ends the connections of the service, waits for their tasks and saves the state.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.runtime.stop();
        // Downloads that were cut off have given their places back in memory only.
        let files = self.shared.files.lock();
        let _ = self.shared.save(&files);
    }
}

impl Drop for AtpDiscoveryService {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// Authenticated client for [`AtpDiscoveryService`].
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::discovery_service).
///
/// Custom `Debug` redacts `auth_token`.
#[derive(Clone)]
pub struct AtpDiscoveryClient {
    target: ServiceTarget,
    timeout: Duration,
}

impl fmt::Debug for AtpDiscoveryClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpDiscoveryClient")
            .field("endpoint", &self.target.endpoint)
            .field("caller_label", &self.target.caller)
            .field("auth_token", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AtpDiscoveryClient {
    /// Construct a client targeting `endpoint` (`host:port`).
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        caller_label: impl Into<String>,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            target: ServiceTarget {
                service: SERVICE,
                endpoint: endpoint.into(),
                caller: caller_label.into(),
                token: Zeroizing::new(auth_token.into()),
                carrier: ServiceClientCarrier::loopback(),
            },
            timeout: Duration::from_secs(10),
        }
    }

    /// How long the service may take to accept the connection, and how long it may be silent. It
    /// says every two seconds that it is still at work, so a long download does not need more.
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

    /// Execute a single authenticated control RPC.
    ///
    /// # Errors
    ///
    /// Fails when the service cannot be reached or does not have the token of this caller, when the
    /// answer was altered, and when the service refuses the request.
    pub fn call(
        &self,
        request: &DiscoveryRequest,
    ) -> Result<DiscoveryResponse, DiscoveryServiceError> {
        self.open()?
            .run(async |cx, session| self.exchange(cx, session, request).await)
    }

    /// Resolve and fetch an object (`atp://share/...` or `atp://seed/...`),
    /// independently verify its SHA-256 digest before publication, and atomically
    /// write into `destination_dir` ONLY if verification passes.
    ///
    /// # Errors
    ///
    /// As [`Self::call`], and when the content does not have the announced length and digest, when it
    /// cannot be stored, and when a file of this name exists and `allow_overwrite` is not set.
    pub fn fetch_object_verified(
        &self,
        uri: &str,
        destination_dir: &Path,
        allow_overwrite: bool,
    ) -> Result<FetchedObjectReceipt, DiscoveryServiceError> {
        self.open()?.run(async |cx, session| {
            self.fetch(cx, session, uri, destination_dir, allow_overwrite)
                .await
        })
    }

    fn open(&self) -> Result<BlockingSession, DiscoveryServiceError> {
        BlockingSession::open(&self.target, self.timeout)
            .map_err(|error| self.lost("connect discovery service", error))
    }

    /// What `error` means to the user of this client.
    fn lost(&self, what: &str, error: SessionError) -> DiscoveryServiceError {
        match error {
            SessionError::Refused => DiscoveryServiceError::Unauthenticated {
                detail: "caller identity or token rejected".to_string(),
            },
            SessionError::Unprotected(_) => invalid(error.to_string()),
            SessionError::NotAuthentic => DiscoveryServiceError::IntegrityFailed {
                detail: format!("{what}: {error}"),
            },
            error => DiscoveryServiceError::Unavailable {
                endpoint: self.target.endpoint.clone(),
                detail: format!("{what}: {error}"),
            },
        }
    }

    async fn exchange(&self, cx: &Cx, session: &mut Session, request: &DiscoveryRequest) -> Answer {
        let sent = session.send(cx, request).await;
        sent.map_err(|error| self.lost("send discovery request", error))?;
        let answer = session.receive_message(cx, self.timeout, MAX_ANSWER_BYTES);
        match answer.await {
            Ok(DiscoveryResponse::Error(refused)) => Err(refused),
            Ok(answer) => Ok(answer),
            Err(error) => Err(self.lost("read discovery response", error)),
        }
    }

    async fn fetch(
        &self,
        cx: &Cx,
        session: &mut Session,
        uri: &str,
        destination_dir: &Path,
        allow_overwrite: bool,
    ) -> Result<FetchedObjectReceipt, DiscoveryServiceError> {
        let request = DiscoveryRequest::ResolveAndFetch {
            uri: uri.to_string(),
        };
        let header = self.exchange(cx, session, &request).await?;
        let DiscoveryResponse::FetchHeader {
            object_id,
            object_kind,
            file_name,
            byte_len,
            sha256: expected_sha256,
            source_peer_tag,
            policy,
        } = header
        else {
            return Err(unexpected(&header));
        };

        if !is_safe_single_filename(&file_name) {
            return Err(DiscoveryServiceError::IntegrityFailed {
                detail: format!("unsafe remote filename '{file_name}' rejected"),
            });
        }
        let destination_path = destination_dir.join(&file_name);
        let staged = stage(destination_dir, &file_name, allow_overwrite)?;
        let mut staged = staged.ok_or_else(|| destination_exists(&destination_path))?;

        // Everything that could fail on this side has been tried: now it may count.
        let lost = |error| self.lost("receive the object", error);
        session.send(cx, &true).await.map_err(lost)?;
        let limits = FrameLimits {
            message: MAX_ANSWER_BYTES,
            data: PIECE_BYTES,
        };
        let mut hasher = Sha256::new();
        let mut received = 0;
        while received < byte_len {
            let piece = match session.receive(cx, self.timeout, limits).await {
                Ok(Frame::Data(piece)) => piece,
                Ok(Frame::Message(answer)) => {
                    return Err(match decode(&answer).map_err(lost)? {
                        DiscoveryResponse::Error(refused) => refused,
                        answer => unexpected(&answer),
                    });
                }
                Err(error) => return Err(lost(error)),
            };
            if piece.is_empty() || piece.len() as u64 > byte_len - received {
                return Err(DiscoveryServiceError::IntegrityFailed {
                    detail: format!(
                        "a piece of {} bytes after {received} of {byte_len} bytes",
                        piece.len()
                    ),
                });
            }
            hasher.update(&piece);
            staged.write(&piece).map_err(|error| {
                let path = destination_path.display();
                internal(format!("write what becomes '{path}': {error}"))
            })?;
            received += piece.len() as u64;
        }
        let verified_sha256 = hex::encode(hasher.finalize());
        if verified_sha256 != expected_sha256 {
            return Err(DiscoveryServiceError::IntegrityFailed {
                detail: format!(
                    "independent SHA-256 verification failed: expected {expected_sha256}, observed {verified_sha256}"
                ),
            });
        }
        let published = staged.publish(allow_overwrite).map_err(|error| {
            let path = destination_path.display();
            internal(format!("publish verified file '{path}': {error}"))
        })?;
        if !published {
            return Err(destination_exists(&destination_path));
        }
        // The service has ended its part when this comes. The file is complete without it.
        let done = session.receive_message::<DiscoveryResponse>(cx, self.timeout, MAX_ANSWER_BYTES);
        let _ = done.await;

        Ok(FetchedObjectReceipt {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            object_id,
            object_kind,
            source_peer_tag,
            file_name,
            destination_path,
            bytes_received: received,
            expected_sha256,
            verified_sha256,
            digest_verified: true,
            published: true,
            policy,
        })
    }
}

fn unexpected(answer: &DiscoveryResponse) -> DiscoveryServiceError {
    internal(format!("unexpected discovery response: {answer:?}"))
}

fn destination_exists(path: &Path) -> DiscoveryServiceError {
    forbidden(format!(
        "destination '{}' already exists and --allow-overwrite was not set",
        path.display()
    ))
}

/// Starts the file that arrives in `dir`, which is made if it is missing. `None` if there is a file
/// with this name already and it may not be replaced.
fn stage(
    dir: &Path,
    name: &str,
    overwrite: bool,
) -> Result<Option<StagedFile>, DiscoveryServiceError> {
    let failed =
        |error: io::Error| internal(format!("create a file in '{}': {error}", dir.display()));
    let dir = std::path::absolute(dir).map_err(failed)?;
    create_dir_durably(&dir, |dir| fs::create_dir_all(dir)).map_err(failed)?;
    if !overwrite && fs::symlink_metadata(dir.join(name)).is_ok() {
        return Ok(None);
    }
    let dir = Directory::open(&dir).map_err(failed)?;
    let staged = StagedFile::create(dir, name.as_ref()).map_err(failed)?;
    Ok(Some(staged))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> Result<[u8; N], DiscoveryServiceError> {
    let mut random = [0; N];
    getrandom::fill(&mut random).map_err(|error| internal(format!("random bytes: {error}")))?;
    Ok(random)
}

/// An id that nobody can guess: knowing it is what an open share asks of a caller.
fn new_id(kind: &str) -> Result<String, DiscoveryServiceError> {
    Ok(format!("{kind}_{}", hex::encode(random_bytes::<8>()?)))
}

fn resolve_peer_in_directory(
    directory: &PeerDirectory,
    accounts: &Accounts,
    selector: &str,
) -> Result<PeerId, DiscoveryServiceError> {
    if let Ok(subject) = directory.resolve_name(selector)
        && let DirectorySubject::Peer(pid) | DirectorySubject::Device { peer_id: pid, .. } = subject
        && directory.peers.get(&pid).is_some_and(|p| !p.revoked)
    {
        return Ok(pid);
    }
    if let Some(acc) = accounts.resolve(selector)
        && directory
            .peers
            .get(&acc.peer_id)
            .is_some_and(|p| !p.revoked)
    {
        return Ok(acc.peer_id);
    }
    Err(forbidden(format!(
        "recipient '{selector}' is not an active paired peer in the peer directory"
    )))
}

fn short_peer_tag(peer_id: &PeerId) -> String {
    let hex_id = hex::encode(peer_id.as_bytes());
    format!("peer:{}", &hex_id[..12])
}

fn extract_session_id_from_token(token: &str) -> Option<String> {
    let rest = token.strip_prefix("atp://pair/")?;
    let id = rest.split('/').next()?;
    if id.starts_with("pair_") && id.len() > 5 {
        Some(id.to_string())
    } else {
        None
    }
}

fn strip_share_prefix(uri: &str) -> &str {
    uri.strip_prefix("atp://share/").unwrap_or(uri)
}

fn strip_seed_prefix(uri: &str) -> &str {
    uri.strip_prefix("atp://seed/").unwrap_or(uri)
}

/// Whether `name` is the name of a file, and no way to one.
pub(super) fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name.contains('\0') || name == "." || name == ".." {
        return false;
    }
    // `a/` and `a/.` have the one component `a` too.
    let mut components = Path::new(name).components();
    components.next() == Some(Component::Normal(name.as_ref())) && components.next().is_none()
}

/// What a share or a seed says about its file.
struct Source {
    file_name: String,
    byte_len: u64,
    sha256: String,
}

impl Source {
    /// Reads the file `path`. A `limit` of zero is none.
    fn read(path: &Path, what: &str, limit: u64) -> Result<Self, DiscoveryServiceError> {
        let file_name = match path.file_name().and_then(|name| name.to_str()) {
            Some(name) if is_safe_single_filename(name) => name.to_string(),
            _ => return Err(invalid(format!("{what} source has an invalid filename"))),
        };
        let (mut file, byte_len) = open_regular_file(path).map_err(|error| {
            let path = path.display();
            invalid(format!(
                "{what} source must be an existing regular file: {path}: {error}"
            ))
        })?;
        if limit > 0 && byte_len > limit {
            return Err(DiscoveryServiceError::QuotaExceeded {
                detail: format!("{what} source ({byte_len} bytes) exceeds {limit} bytes"),
            });
        }
        let failed = |error: io::Error| internal(format!("hash {what} source: {error}"));
        let mut hasher = Sha256::new();
        let mut piece = vec![0; PIECE_BYTES];
        let mut hashed = 0;
        loop {
            let len = file.read(&mut piece).map_err(failed)?;
            if len == 0 {
                break;
            }
            hasher.update(&piece[..len]);
            hashed += len as u64;
        }
        if hashed != byte_len {
            return Err(failed(io::Error::other("it changed while it was read")));
        }
        Ok(Self {
            file_name,
            byte_len,
            sha256: hex::encode(hasher.finalize()),
        })
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_optional_json<T: Default + for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<T, DiscoveryServiceError> {
    if !path.is_file() {
        return Ok(T::default());
    }
    let bytes =
        fs::read(path).map_err(|error| internal(format!("read {}: {error}", path.display())))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| internal(format!("parse {}: {error}", path.display())))
}

#[cfg(test)]
#[path = "discovery_service_tests.rs"]
mod tests;
