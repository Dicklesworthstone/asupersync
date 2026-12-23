//! Experimental: not used by the runtime, and no shipped program starts this service.
//! Open defects: `asupersync-bi2462.231`.
//!
//! Live authenticated peer discovery, pairing, scoped sharing, object retrieval,
//! and bounded donor seeding service for `asupersync atp` (`pair`, `share`,
//! `get`, `seed`).
//!
//! Backed by a real durable [`crate::atp::identity::PeerDirectory`] JSON file
//! and live loopback/TCP RPC + chunked content streaming:
//!
//! - **Pairing (`pair initiate/confirm/cancel/list`)**: requires a live pairing
//!   session with cryptographic challenge phrase, explicit confirmation, and
//!   expiration enforcement. Only a **completed, non-revoked, non-expired**
//!   pairing is committed to `PeerDirectory` and allowed to resolve scoped
//!   objects; cancelled and expired pairings never grant access.
//! - **Scoped sharing (`share`, `share --revoke-code`)**: binds each share code
//!   to exact content SHA-256, byte length, expiration, max downloads,
//!   recipient scope (`open`, `peers-only`, `specific-peer`), and explicit
//!   revocation.
//! - **Retrieval (`get`)**: requires a live service and readable `PeerDirectory`,
//!   verifies recipient authorization, streams payload bytes to a staging temp
//!   file, independently verifies full SHA-256 against the declared digest, and
//!   atomically publishes ONLY after every authorization, policy, and integrity
//!   gate succeeds (zero unintended publication on refusal).
//! - **Bounded seeding (`seed`, `seed --stop`)**: advertises bounded donor
//!   content (`max_size_bytes`, `max_bandwidth_bytes_per_sec`, `ttl`, `policy`),
//!   tracks active background donor workers, serves retrievals with rate
//!   accounting, and on stop immediately withdraws the seed, halts background
//!   donor work (`active_workers == 0`), refuses further downloads, and writes a
//!   durable terminal accounting record.
//! - **Diagnostic hygiene**: raw auth tokens, secrets, and private identity
//!   material are NEVER included in serialized diagnostics, logs, or error
//!   messages.

#![forbid(unsafe_code)]

use crate::atp::identity::{DirectorySubject, PeerDirectory, PeerRecord};
use crate::net::atp::protocol::PeerId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Wire protocol version for the ATP peer discovery/share/seed service.
pub const DISCOVERY_SERVICE_PROTOCOL_VERSION: u32 = 1;
/// Schema version for durable discovery/share/seed outputs and records.
pub const DISCOVERY_SCHEMA_VERSION: &str = "atp-discovery-v1";

const DISCOVERY_AUTH_DOMAIN: &[u8] = b"asupersync:atp:discovery-service:v1\0";
const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 32 * 1024;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
}

impl PairingState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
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
    Error(DiscoveryServiceError),
}

/// Authenticated RPC envelope (secret token never travels on the wire).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthenticatedDiscoveryEnvelope {
    protocol_version: u32,
    caller_label: String,
    payload_json: String,
    auth_mac_hex: String,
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

struct DiscoveryState {
    data_dir: PathBuf,
    directory_path: PathBuf,
    accounts: BTreeMap<String, DiscoveryPeerAccount>,
    accounts_by_peer_hex: BTreeMap<String, String>,
    owner_label: String,
    clock_override_secs: Option<u64>,
    pairings: BTreeMap<String, PairingSessionRecord>,
    shares: BTreeMap<String, ShareGrantRecord>,
    seeds: BTreeMap<String, SeedRecord>,
    active_seed_workers: BTreeSet<String>,
}

impl DiscoveryState {
    fn load_or_init(cfg: &DiscoveryServiceConfig) -> Result<Self, DiscoveryServiceError> {
        fs::create_dir_all(cfg.data_dir.join("state")).map_err(|err| {
            DiscoveryServiceError::Internal {
                detail: format!("create state dir: {err}"),
            }
        })?;
        if cfg.create_directory_if_missing && !cfg.directory_path.exists() {
            if let Some(parent) = cfg.directory_path.parent() {
                fs::create_dir_all(parent).map_err(|err| DiscoveryServiceError::Internal {
                    detail: format!("create directory parent: {err}"),
                })?;
            }
            PeerDirectory::new().save_json(&cfg.directory_path).map_err(|err| {
                DiscoveryServiceError::Internal {
                    detail: format!("initialize peer directory: {err}"),
                }
            })?;
        }

        let mut accounts = BTreeMap::new();
        let mut accounts_by_peer_hex = BTreeMap::new();
        let mut owner_label = None;
        for acc in &cfg.accounts {
            if acc.is_owner && owner_label.is_none() {
                owner_label = Some(acc.label.clone());
            }
            accounts_by_peer_hex.insert(acc.peer_id_hex(), acc.label.clone());
            accounts.insert(acc.label.clone(), acc.clone());
        }
        let owner_label = owner_label.ok_or_else(|| DiscoveryServiceError::InvalidArgument {
            detail: "discovery service requires at least one owner account".to_string(),
        })?;

        let pairings = load_optional_json(&cfg.data_dir.join("state/pairings.json"))?;
        let shares = load_optional_json(&cfg.data_dir.join("state/shares.json"))?;
        let seeds: BTreeMap<String, SeedRecord> =
            load_optional_json(&cfg.data_dir.join("state/seeds.json"))?;
        let active_seed_workers = seeds
            .iter()
            .filter(|(_, s)| s.state == SeedState::Active)
            .map(|(id, _)| id.clone())
            .collect();

        Ok(Self {
            data_dir: cfg.data_dir.clone(),
            directory_path: cfg.directory_path.clone(),
            accounts,
            accounts_by_peer_hex,
            owner_label,
            clock_override_secs: cfg.initial_clock_override_secs,
            pairings,
            shares,
            seeds,
            active_seed_workers,
        })
    }

    fn now_secs(&self) -> u64 {
        self.clock_override_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }

    fn persist_pairings(&self) -> Result<(), DiscoveryServiceError> {
        atomic_write_json(&self.data_dir.join("state/pairings.json"), &self.pairings)
    }

    fn persist_shares(&self) -> Result<(), DiscoveryServiceError> {
        atomic_write_json(&self.data_dir.join("state/shares.json"), &self.shares)
    }

    fn persist_seeds(&self) -> Result<(), DiscoveryServiceError> {
        atomic_write_json(&self.data_dir.join("state/seeds.json"), &self.seeds)
    }

    fn load_peer_directory_strict(&self) -> Result<PeerDirectory, DiscoveryServiceError> {
        if !self.directory_path.is_file() {
            return Err(DiscoveryServiceError::PeerDirectoryMissing {
                detail: "required peer directory file is missing; refusing authorization".to_string(),
            });
        }
        PeerDirectory::load_json(&self.directory_path).map_err(|err| {
            DiscoveryServiceError::PeerDirectoryMissing {
                detail: format!("could not load peer directory: {err}"),
            }
        })
    }

    fn save_peer_directory(&self, dir: &PeerDirectory) -> Result<(), DiscoveryServiceError> {
        dir.save_json(&self.directory_path)
            .map_err(|err| DiscoveryServiceError::Internal {
                detail: format!("save peer directory: {err}"),
            })
    }

    fn refresh_expirations(&mut self) {
        let now = self.now_secs();
        let mut pairings_changed = false;
        for session in self.pairings.values_mut() {
            if session.state == PairingState::Pending && now >= session.expires_at_epoch_secs {
                session.state = PairingState::Expired;
                session.updated_at_epoch_secs = now;
                pairings_changed = true;
            }
        }
        if pairings_changed {
            let _ = self.persist_pairings();
        }

        let mut seeds_changed = false;
        let active_count_before = self.active_seed_workers.len();
        let mut expired_ids = Vec::new();
        for (id, seed) in &mut self.seeds {
            if seed.state == SeedState::Active
                && seed.expires_at_epoch_secs.is_some_and(|exp| now >= exp)
            {
                seed.state = SeedState::Expired;
                seed.withdrawn_at_epoch_secs = Some(now);
                expired_ids.push(id.clone());
                seeds_changed = true;
            }
        }
        for id in &expired_ids {
            self.active_seed_workers.remove(id);
        }
        let remaining = self.active_seed_workers.len();
        for id in &expired_ids {
            if let Some(seed) = self.seeds.get_mut(id) {
                seed.terminal_accounting = Some(SeedTerminalAccounting {
                    schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
                    seed_id: seed.seed_id.clone(),
                    state: SeedState::Expired,
                    file_name: seed.file_name.clone(),
                    sha256: seed.sha256.clone(),
                    byte_len: seed.byte_len,
                    max_size_bytes: seed.max_size_bytes,
                    max_bandwidth_bytes_per_sec: seed.max_bandwidth_bytes_per_sec,
                    advertised_at_epoch_secs: seed.advertised_at_epoch_secs,
                    withdrawn_at_epoch_secs: now,
                    retrievals_succeeded: seed.retrievals_succeeded,
                    retrievals_rejected: seed.retrievals_rejected,
                    bytes_served_total: seed.bytes_served_total,
                    background_work_stopped: true,
                    active_workers_remaining: remaining,
                });
            }
        }
        if seeds_changed || active_count_before != remaining {
            let _ = self.persist_seeds();
        }
    }

    fn authenticate(
        &self,
        env: &AuthenticatedDiscoveryEnvelope,
    ) -> Result<DiscoveryPeerAccount, DiscoveryServiceError> {
        if env.protocol_version != DISCOVERY_SERVICE_PROTOCOL_VERSION {
            return Err(DiscoveryServiceError::InvalidArgument {
                detail: format!("unsupported protocol version {}", env.protocol_version),
            });
        }
        let Some(account) = self.accounts.get(&env.caller_label) else {
            return Err(DiscoveryServiceError::Unauthenticated {
                detail: "caller identity rejected".to_string(),
            });
        };
        let expected = compute_auth_mac(&account.auth_token, &account.label, &env.payload_json);
        if !ct_eq_bytes(env.auth_mac_hex.as_bytes(), expected.as_bytes()) {
            return Err(DiscoveryServiceError::Unauthenticated {
                detail: "invalid authentication MAC".to_string(),
            });
        }
        Ok(account.clone())
    }

    fn is_peer_authorized_in_directory(
        &self,
        dir: &PeerDirectory,
        caller: &DiscoveryPeerAccount,
    ) -> bool {
        if caller.is_owner {
            return true;
        }
        dir.peers
            .get(&caller.peer_id)
            .is_some_and(|record| !record.revoked)
    }

    fn resolve_peer_account(&self, selector: &str) -> Option<&DiscoveryPeerAccount> {
        if let Some(acc) = self.accounts.get(selector) {
            return Some(acc);
        }
        if let Some(label) = self.accounts_by_peer_hex.get(selector) {
            return self.accounts.get(label);
        }
        None
    }
}

/// Live authenticated ATP peer-discovery, pairing, sharing, and bounded seeding service.
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::discovery_service).
pub struct AtpDiscoveryService {
    listen_addr: SocketAddr,
    state: Arc<Mutex<DiscoveryState>>,
    active_transfers: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl AtpDiscoveryService {
    /// Bind and start a live [`AtpDiscoveryService`].
    pub fn start(config: DiscoveryServiceConfig) -> Result<Self, DiscoveryServiceError> {
        let state = Arc::new(Mutex::new(DiscoveryState::load_or_init(&config)?));
        let listener = TcpListener::bind(config.listen).map_err(|err| {
            DiscoveryServiceError::Internal {
                detail: format!("bind discovery listener {}: {err}", config.listen),
            }
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|err| DiscoveryServiceError::Internal {
                detail: format!("set discovery listener nonblocking: {err}"),
            })?;
        let listen_addr = listener.local_addr().map_err(|err| {
            DiscoveryServiceError::Internal {
                detail: format!("discovery listener local_addr: {err}"),
            }
        })?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let active_transfers = Arc::new(AtomicUsize::new(0));

        let thread_state = Arc::clone(&state);
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_active = Arc::clone(&active_transfers);
        let accept_thread = thread::Builder::new()
            .name("asupersync-atp-discovery".to_string())
            .spawn(move || {
                run_accept_loop(listener, thread_state, thread_active, thread_shutdown);
            })
            .map_err(|err| DiscoveryServiceError::Internal {
                detail: format!("spawn discovery accept loop: {err}"),
            })?;

        Ok(Self {
            listen_addr,
            state,
            active_transfers,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// Bound service TCP address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Set a deterministic service clock override (Unix epoch seconds).
    pub fn set_clock_override(&self, epoch_secs: Option<u64>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clock_override_secs = epoch_secs;
        guard.refresh_expirations();
    }

    /// Count of currently active seed donor registrations.
    #[must_use]
    pub fn active_seed_worker_count(&self) -> usize {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_seed_workers.len()
    }

    /// Count of currently in-flight streaming connections.
    #[must_use]
    pub fn in_flight_transfer_count(&self) -> usize {
        self.active_transfers.load(Ordering::SeqCst)
    }

    /// Inspect a durable seed record directly.
    #[must_use]
    pub fn inspect_seed(&self, seed_id: &str) -> Option<SeedRecord> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.refresh_expirations();
        guard.seeds.get(seed_id).cloned()
    }

    /// Gracefully shut down the discovery service and join its listener thread.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AtpDiscoveryService {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_accept_loop(
    listener: TcpListener,
    state: Arc<Mutex<DiscoveryState>>,
    active_transfers: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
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
                handle_connection(stream, &state, &active_transfers);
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

enum StreamPlan {
    None,
    SendFile {
        source_path: PathBuf,
        expected_sha256: String,
        byte_len: u64,
        max_bandwidth_bps: u64,
        accounting_target: AccountingTarget,
    },
}

enum AccountingTarget {
    Share(String),
    Seed(String),
}

fn handle_connection(
    mut stream: TcpStream,
    state: &Arc<Mutex<DiscoveryState>>,
    active_transfers: &Arc<AtomicUsize>,
) {
    let env: AuthenticatedDiscoveryEnvelope = match read_framed_json(&mut stream) {
        Ok(env) => env,
        Err(err) => {
            let _ = write_framed_json(
                &mut stream,
                &DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                    detail: format!("malformed discovery request: {err}"),
                }),
            );
            return;
        }
    };

    let (caller, request) = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.refresh_expirations();
        let caller = match guard.authenticate(&env) {
            Ok(acc) => acc,
            Err(err) => {
                let _ = write_framed_json(&mut stream, &DiscoveryResponse::Error(err));
                return;
            }
        };
        let request: DiscoveryRequest = match serde_json::from_str(&env.payload_json) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_framed_json(
                    &mut stream,
                    &DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: format!("invalid request JSON: {err}"),
                    }),
                );
                return;
            }
        };
        (caller, request)
    };

    let (response, stream_plan) = dispatch_request(state, &caller, request);
    if write_framed_json(&mut stream, &response).is_err() {
        return;
    }

    if let StreamPlan::SendFile {
        source_path,
        expected_sha256,
        byte_len,
        max_bandwidth_bps,
        accounting_target,
    } = stream_plan
    {
        active_transfers.fetch_add(1, Ordering::SeqCst);
        let bytes_sent = stream_file_bounded(
            &mut stream,
            &source_path,
            &expected_sha256,
            byte_len,
            max_bandwidth_bps,
        );
        active_transfers.fetch_sub(1, Ordering::SeqCst);

        if let Ok(sent) = bytes_sent {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match accounting_target {
                AccountingTarget::Share(share_id) => {
                    if let Some(share) = guard.shares.get_mut(&share_id) {
                        share.downloads_completed = share.downloads_completed.saturating_add(1);
                        share.bytes_served_total = share.bytes_served_total.saturating_add(sent);
                        let _ = guard.persist_shares();
                    }
                }
                AccountingTarget::Seed(seed_id) => {
                    if let Some(seed) = guard.seeds.get_mut(&seed_id) {
                        seed.retrievals_succeeded = seed.retrievals_succeeded.saturating_add(1);
                        seed.bytes_served_total = seed.bytes_served_total.saturating_add(sent);
                        let _ = guard.persist_seeds();
                    }
                }
            }
        }
    }
}

fn dispatch_request(
    state: &Arc<Mutex<DiscoveryState>>,
    caller: &DiscoveryPeerAccount,
    request: DiscoveryRequest,
) -> (DiscoveryResponse, StreamPlan) {
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.refresh_expirations();

    match request {
        DiscoveryRequest::PairInitiate {
            peer_hint,
            confirmation_method,
            timeout_seconds,
        } => {
            if !caller.is_owner {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "only the local node owner may initiate pairing sessions"
                            .to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            if !["visual", "audio", "manual"].contains(&confirmation_method.as_str()) {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: format!("unsupported confirmation method '{confirmation_method}'"),
                    }),
                    StreamPlan::None,
                );
            }
            if timeout_seconds == 0 || timeout_seconds > 86_400 {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: "pairing timeout must be within 1..=86400 seconds".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            let now = guard.now_secs();
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let seed_material = format!(
                "pair:{}:{now}:{seq}:{}",
                caller.peer_tag(),
                peer_hint.as_deref().unwrap_or("")
            );
            let digest = Sha256::digest(seed_material.as_bytes());
            let session_id = format!("pair_{}", hex::encode(&digest[..8]));
            let confirmation_phrase = format!(
                "{} {} {}",
                PHRASE_WORDS[(digest[8] as usize) % PHRASE_WORDS.len()],
                PHRASE_WORDS[(digest[9] as usize) % PHRASE_WORDS.len()],
                PHRASE_WORDS[(digest[10] as usize) % PHRASE_WORDS.len()],
            );
            let pairing_token = format!(
                "atp://pair/{session_id}/method:{confirmation_method}/timeout:{timeout_seconds}"
            );
            let expires_at = now.saturating_add(timeout_seconds);

            let record = PairingSessionRecord {
                session_id: session_id.clone(),
                pairing_token: pairing_token.clone(),
                confirmation_method: confirmation_method.clone(),
                confirmation_phrase: confirmation_phrase.clone(),
                initiator_label: caller.label.clone(),
                peer_hint,
                target_peer_tag: None,
                target_peer_id_hex: None,
                state: PairingState::Pending,
                created_at_epoch_secs: now,
                expires_at_epoch_secs: expires_at,
                updated_at_epoch_secs: now,
            };
            guard.pairings.insert(session_id.clone(), record);
            if let Err(err) = guard.persist_pairings() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (
                DiscoveryResponse::PairInitiated {
                    session_id,
                    pairing_token,
                    confirmation_phrase,
                    confirmation_method,
                    expires_seconds: timeout_seconds,
                    expires_at_epoch_secs: expires_at,
                    status: "pending_confirmation".to_string(),
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::PairConfirm {
            pairing_token,
            confirmation_phrase,
            display_name,
        } => {
            let Some(session_id) = extract_session_id_from_token(&pairing_token) else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: "pairing token must start with 'atp://pair/pair_...'".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            let now = guard.now_secs();
            let Some(existing) = guard.pairings.get(&session_id).cloned() else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                        id: session_id,
                        detail: "pairing session not found".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            if existing.state == PairingState::Expired || now >= existing.expires_at_epoch_secs {
                if let Some(s) = guard.pairings.get_mut(&session_id) {
                    s.state = PairingState::Expired;
                    s.updated_at_epoch_secs = now;
                    let _ = guard.persist_pairings();
                }
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Expired {
                        id: session_id,
                        detail: "pairing session has expired and cannot be confirmed".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            if existing.state != PairingState::Pending {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidState {
                        id: session_id,
                        state: existing.state.as_str().to_string(),
                        detail: format!(
                            "pairing session is '{}' and cannot be confirmed",
                            existing.state.as_str()
                        ),
                    }),
                    StreamPlan::None,
                );
            }
            if !ct_eq_bytes(
                existing.pairing_token.as_bytes(),
                pairing_token.as_bytes(),
            ) || !ct_eq_bytes(
                existing.confirmation_phrase.as_bytes(),
                confirmation_phrase.trim().as_bytes(),
            ) {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::ConfirmationMismatch {
                        detail: "pairing token or confirmation phrase did not match".to_string(),
                    }),
                    StreamPlan::None,
                );
            }

            let mut directory = match guard.load_peer_directory_strict() {
                Ok(d) => d,
                Err(err) => return (DiscoveryResponse::Error(err), StreamPlan::None),
            };
            let label = display_name
                .or_else(|| existing.peer_hint.clone())
                .unwrap_or_else(|| caller.label.clone());
            let record = match PeerRecord::new(caller.peer_id, label.clone()) {
                Ok(r) => r,
                Err(err) => {
                    return (
                        DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                            detail: format!("invalid peer display name: {err}"),
                        }),
                        StreamPlan::None,
                    );
                }
            };
            let owner_peer_id = guard.accounts.get(&guard.owner_label).map(|a| a.peer_id);
            directory.upsert_peer(record, owner_peer_id);
            if let Err(err) = guard.save_peer_directory(&directory) {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }

            if let Some(session) = guard.pairings.get_mut(&session_id) {
                session.state = PairingState::Confirmed;
                session.target_peer_tag = Some(caller.peer_tag());
                session.target_peer_id_hex = Some(caller.peer_id_hex());
                session.updated_at_epoch_secs = now;
            }
            if let Err(err) = guard.persist_pairings() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }

            (
                DiscoveryResponse::PairConfirmed {
                    session_id,
                    display_name: label,
                    peer_tag: caller.peer_tag(),
                    status: "confirmed".to_string(),
                    directory_committed: true,
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::PairCancel { session_id } => {
            if !session_id.starts_with("pair_") {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: "session_id must start with 'pair_'".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            let now = guard.now_secs();
            let Some(session) = guard.pairings.get_mut(&session_id) else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                        id: session_id,
                        detail: "pairing session not found".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            if session.state == PairingState::Confirmed {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidState {
                        id: session_id,
                        state: "confirmed".to_string(),
                        detail: "cannot cancel an already-confirmed pairing; revoke the peer in the directory instead".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            session.state = PairingState::Cancelled;
            session.updated_at_epoch_secs = now;
            if let Err(err) = guard.persist_pairings() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (
                DiscoveryResponse::PairCancelled {
                    session_id,
                    status: "cancelled".to_string(),
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::PairList { detailed: _ } => {
            let directory = match guard.load_peer_directory_strict() {
                Ok(d) => d,
                Err(err) => return (DiscoveryResponse::Error(err), StreamPlan::None),
            };
            let sessions: Vec<PairingSessionView> = guard
                .pairings
                .values()
                .map(|s| PairingSessionView {
                    session_id: s.session_id.clone(),
                    confirmation_method: s.confirmation_method.clone(),
                    peer_hint: s.peer_hint.clone(),
                    peer_tag: s.target_peer_tag.clone(),
                    state: s.state,
                    created_at_epoch_secs: s.created_at_epoch_secs,
                    expires_at_epoch_secs: s.expires_at_epoch_secs,
                })
                .collect();
            let accepted_peers: Vec<AcceptedPeerView> = directory
                .peers
                .values()
                .filter(|p| !p.revoked)
                .map(|p| AcceptedPeerView {
                    display_name: p.display_name.clone(),
                    peer_tag: short_peer_tag(&p.peer_id),
                    revoked: p.revoked,
                    device_count: p.devices.len(),
                })
                .collect();
            (
                DiscoveryResponse::PairListed {
                    sessions,
                    accepted_peers,
                },
                StreamPlan::None,
            )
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
        } => {
            if !caller.is_owner {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "only the local node owner may mint scoped shares".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            if !["open", "peers-only", "specific-peer"].contains(&policy.as_str()) {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: format!("unsupported share policy '{policy}'"),
                    }),
                    StreamPlan::None,
                );
            }
            if expires_seconds == 0 {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: "share expiration must be >= 1 second".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            if !source_path.is_file() {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: format!(
                            "share source must be an existing regular file: {}",
                            source_path.display()
                        ),
                    }),
                    StreamPlan::None,
                );
            }
            let file_name = match source_path.file_name().and_then(|n| n.to_str()) {
                Some(n) if is_safe_single_filename(n) => n.to_string(),
                _ => {
                    return (
                        DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                            detail: "source file has an invalid filename".to_string(),
                        }),
                        StreamPlan::None,
                    );
                }
            };
            let (byte_len, sha256) = match hash_file_hex(&source_path) {
                Ok(pair) => pair,
                Err(err) => {
                    return (
                        DiscoveryResponse::Error(DiscoveryServiceError::Internal {
                            detail: format!("hash source file: {err}"),
                        }),
                        StreamPlan::None,
                    );
                }
            };
            if quota_bytes > 0 && byte_len > quota_bytes {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::QuotaExceeded {
                        detail: format!(
                            "source file ({byte_len} bytes) exceeds quota ({quota_bytes} bytes)"
                        ),
                    }),
                    StreamPlan::None,
                );
            }

            let directory = match guard.load_peer_directory_strict() {
                Ok(d) => d,
                Err(err) => return (DiscoveryResponse::Error(err), StreamPlan::None),
            };
            let (recipient_peer_id_hex, recipient_label, recipient_peer_tag) =
                if policy == "specific-peer" {
                    let Some(selector) = recipient_peer.as_deref() else {
                        return (
                            DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                                detail: "--peer-id is required for --policy specific-peer"
                                    .to_string(),
                            }),
                            StreamPlan::None,
                        );
                    };
                    let peer_id = match resolve_peer_in_directory(&directory, &guard, selector) {
                        Ok(pid) => pid,
                        Err(err) => return (DiscoveryResponse::Error(err), StreamPlan::None),
                    };
                    let display = directory
                        .peers
                        .get(&peer_id)
                        .map_or_else(|| selector.to_string(), |r| r.display_name.clone());
                    (
                        Some(hex::encode(peer_id.as_bytes())),
                        Some(display),
                        Some(short_peer_tag(&peer_id)),
                    )
                } else {
                    (None, None, None)
                };

            let now = guard.now_secs();
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let id_hash = Sha256::digest(format!("share:{sha256}:{now}:{seq}").as_bytes());
            let share_id = format!("shr_{}", hex::encode(&id_hash[..8]));
            let share_code = format!("atp://share/{share_id}");
            let effective_max_downloads = if single_use { 1 } else { max_downloads.max(1) };

            let record = ShareGrantRecord {
                share_id: share_id.clone(),
                share_code: share_code.clone(),
                owner_label: caller.label.clone(),
                source_path,
                file_name: file_name.clone(),
                byte_len,
                sha256: sha256.clone(),
                policy: policy.clone(),
                capabilities: capabilities.clone(),
                recipient_peer_id_hex,
                recipient_label: recipient_label.clone(),
                destination_policy,
                quota_bytes,
                max_downloads: effective_max_downloads,
                downloads_completed: 0,
                bytes_served_total: 0,
                single_use,
                revocable,
                revoked: false,
                created_at_epoch_secs: now,
                expires_at_epoch_secs: now.saturating_add(expires_seconds),
            };
            guard.shares.insert(share_id.clone(), record);
            if let Err(err) = guard.persist_shares() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (
                DiscoveryResponse::ShareCreated {
                    share_id: share_id.clone(),
                    share_code,
                    file_name,
                    byte_len,
                    sha256,
                    policy,
                    capabilities,
                    recipient_label,
                    recipient_peer_tag,
                    expires_seconds,
                    max_downloads: effective_max_downloads,
                    quota_bytes,
                    single_use,
                    revocable,
                    revocation_id: revocable.then_some(share_id),
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::ShareRevoke { share_code } => {
            if !caller.is_owner {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "only the local node owner may revoke shares".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            let share_id = strip_share_prefix(&share_code);
            let Some(share) = guard.shares.get_mut(share_id) else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                        id: share_code,
                        detail: "share grant not found".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            share.revoked = true;
            let code_out = share.share_code.clone();
            let id_out = share.share_id.clone();
            if let Err(err) = guard.persist_shares() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (
                DiscoveryResponse::ShareRevoked {
                    share_id: id_out,
                    share_code: code_out,
                    revoked: true,
                },
                StreamPlan::None,
            )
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
        } => {
            if !caller.is_owner {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "only the local node owner may advertise seeds".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            if !source_path.is_file() {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                        detail: format!(
                            "seed source must be an existing regular file: {}",
                            source_path.display()
                        ),
                    }),
                    StreamPlan::None,
                );
            }
            let file_name = match source_path.file_name().and_then(|n| n.to_str()) {
                Some(n) if is_safe_single_filename(n) => n.to_string(),
                _ => {
                    return (
                        DiscoveryResponse::Error(DiscoveryServiceError::InvalidArgument {
                            detail: "seed source has an invalid filename".to_string(),
                        }),
                        StreamPlan::None,
                    );
                }
            };
            let (byte_len, sha256) = match hash_file_hex(&source_path) {
                Ok(pair) => pair,
                Err(err) => {
                    return (
                        DiscoveryResponse::Error(DiscoveryServiceError::Internal {
                            detail: format!("hash seed source: {err}"),
                        }),
                        StreamPlan::None,
                    );
                }
            };
            if max_size_bytes > 0 && byte_len > max_size_bytes {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::QuotaExceeded {
                        detail: format!(
                            "seed file ({byte_len} bytes) exceeds max_size_bytes ({max_size_bytes})"
                        ),
                    }),
                    StreamPlan::None,
                );
            }
            let now = guard.now_secs();
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let digest = Sha256::digest(format!("seed:{sha256}:{now}:{seq}").as_bytes());
            let seed_id = format!("seed_{}", hex::encode(&digest[..8]));
            let seed_uri = format!("atp://seed/{seed_id}");
            let expires_at = (ttl_seconds > 0).then(|| now.saturating_add(ttl_seconds));

            let record = SeedRecord {
                seed_id: seed_id.clone(),
                seed_uri: seed_uri.clone(),
                owner_label: caller.label.clone(),
                source_path,
                file_name: file_name.clone(),
                byte_len,
                sha256: sha256.clone(),
                policy: policy.clone(),
                priority: priority.clone(),
                relay_enabled,
                tags,
                max_size_bytes,
                max_bandwidth_bytes_per_sec,
                state: SeedState::Active,
                advertised_at_epoch_secs: now,
                expires_at_epoch_secs: expires_at,
                withdrawn_at_epoch_secs: None,
                retrievals_succeeded: 0,
                retrievals_rejected: 0,
                bytes_served_total: 0,
                terminal_accounting: None,
            };
            guard.seeds.insert(seed_id.clone(), record);
            guard.active_seed_workers.insert(seed_id.clone());
            let active_workers = guard.active_seed_workers.len();
            if let Err(err) = guard.persist_seeds() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (
                DiscoveryResponse::SeedStarted {
                    seed_id,
                    seed_uri,
                    file_name,
                    byte_len,
                    sha256,
                    policy,
                    priority,
                    max_size_bytes,
                    max_bandwidth_bytes_per_sec,
                    ttl_seconds,
                    active_workers,
                    status: "seeding".to_string(),
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::SeedStop { seed_id } => {
            if !caller.is_owner {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "only the local node owner may stop seeds".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            let key = strip_seed_prefix(&seed_id).to_string();
            let now = guard.now_secs();
            guard.active_seed_workers.remove(&key);
            let remaining = guard.active_seed_workers.len();

            let Some(seed) = guard.seeds.get_mut(&key) else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                        id: seed_id,
                        detail: "seed advertisement not found".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            if let Some(existing) = seed.terminal_accounting.clone() {
                return (
                    DiscoveryResponse::SeedStopped {
                        accounting: existing,
                    },
                    StreamPlan::None,
                );
            }
            seed.state = SeedState::Withdrawn;
            seed.withdrawn_at_epoch_secs = Some(now);
            let accounting = SeedTerminalAccounting {
                schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
                seed_id: seed.seed_id.clone(),
                state: SeedState::Withdrawn,
                file_name: seed.file_name.clone(),
                sha256: seed.sha256.clone(),
                byte_len: seed.byte_len,
                max_size_bytes: seed.max_size_bytes,
                max_bandwidth_bytes_per_sec: seed.max_bandwidth_bytes_per_sec,
                advertised_at_epoch_secs: seed.advertised_at_epoch_secs,
                withdrawn_at_epoch_secs: now,
                retrievals_succeeded: seed.retrievals_succeeded,
                retrievals_rejected: seed.retrievals_rejected,
                bytes_served_total: seed.bytes_served_total,
                background_work_stopped: true,
                active_workers_remaining: remaining,
            };
            seed.terminal_accounting = Some(accounting.clone());
            if let Err(err) = guard.persist_seeds() {
                return (DiscoveryResponse::Error(err), StreamPlan::None);
            }
            (DiscoveryResponse::SeedStopped { accounting }, StreamPlan::None)
        }
        DiscoveryRequest::SeedInspect { seed_id } => {
            let key = strip_seed_prefix(&seed_id);
            let Some(seed) = guard.seeds.get(key) else {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                        id: seed_id,
                        detail: "seed not found".to_string(),
                    }),
                    StreamPlan::None,
                );
            };
            (
                DiscoveryResponse::SeedStatus {
                    seed_id: seed.seed_id.clone(),
                    seed_uri: seed.seed_uri.clone(),
                    state: seed.state,
                    active_workers: usize::from(guard.active_seed_workers.contains(key)),
                    bytes_served_total: seed.bytes_served_total,
                    retrievals_succeeded: seed.retrievals_succeeded,
                    retrievals_rejected: seed.retrievals_rejected,
                    terminal_accounting: seed.terminal_accounting.clone(),
                },
                StreamPlan::None,
            )
        }
        DiscoveryRequest::ResolveAndFetch { uri } => handle_resolve_and_fetch(&mut guard, caller, &uri),
    }
}

fn handle_resolve_and_fetch(
    guard: &mut DiscoveryState,
    caller: &DiscoveryPeerAccount,
    uri: &str,
) -> (DiscoveryResponse, StreamPlan) {
    let now = guard.now_secs();
    let owner_tag = guard
        .accounts
        .get(&guard.owner_label)
        .map_or_else(|| "owner".to_string(), DiscoveryPeerAccount::peer_tag);

    // Every object resolution requires the PeerDirectory to be intact & readable.
    let directory = match guard.load_peer_directory_strict() {
        Ok(d) => d,
        Err(err) => return (DiscoveryResponse::Error(err), StreamPlan::None),
    };

    if uri.starts_with("atp://seed/") || uri.starts_with("seed_") {
        let seed_id = strip_seed_prefix(uri).to_string();
        let Some(seed) = guard.seeds.get(&seed_id).cloned() else {
            return (
                DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                    id: uri.to_string(),
                    detail: "seed advertisement not found".to_string(),
                }),
                StreamPlan::None,
            );
        };
        if seed.state == SeedState::Withdrawn {
            if let Some(s) = guard.seeds.get_mut(&seed_id) {
                s.retrievals_rejected = s.retrievals_rejected.saturating_add(1);
                let _ = guard.persist_seeds();
            }
            return (
                DiscoveryResponse::Error(DiscoveryServiceError::Withdrawn {
                    id: seed_id,
                    detail: "seed has been stopped and withdrawn".to_string(),
                }),
                StreamPlan::None,
            );
        }
        if seed.state == SeedState::Expired
            || seed.expires_at_epoch_secs.is_some_and(|exp| now >= exp)
        {
            return (
                DiscoveryResponse::Error(DiscoveryServiceError::Expired {
                    id: seed_id,
                    detail: "seed advertisement has expired".to_string(),
                }),
                StreamPlan::None,
            );
        }
        if seed.policy != "public" && !guard.is_peer_authorized_in_directory(&directory, caller) {
            if let Some(s) = guard.seeds.get_mut(&seed_id) {
                s.retrievals_rejected = s.retrievals_rejected.saturating_add(1);
                let _ = guard.persist_seeds();
            }
            return (
                DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                    detail: "caller is not an authorized paired peer in the peer directory"
                        .to_string(),
                }),
                StreamPlan::None,
            );
        }
        let header = DiscoveryResponse::FetchHeader {
            object_id: seed.seed_id.clone(),
            object_kind: "seed".to_string(),
            file_name: seed.file_name,
            byte_len: seed.byte_len,
            sha256: seed.sha256.clone(),
            source_peer_tag: owner_tag,
            policy: seed.policy,
        };
        return (
            header,
            StreamPlan::SendFile {
                source_path: seed.source_path,
                expected_sha256: seed.sha256,
                byte_len: seed.byte_len,
                max_bandwidth_bps: seed.max_bandwidth_bytes_per_sec,
                accounting_target: AccountingTarget::Seed(seed_id),
            },
        );
    }

    let share_id = strip_share_prefix(uri).to_string();
    let Some(share) = guard.shares.get(&share_id).cloned() else {
        return (
            DiscoveryResponse::Error(DiscoveryServiceError::NotFound {
                id: uri.to_string(),
                detail: "share grant not found".to_string(),
            }),
            StreamPlan::None,
        );
    };
    if share.revoked {
        return (
            DiscoveryResponse::Error(DiscoveryServiceError::Revoked {
                id: share.share_code,
                detail: "share grant has been revoked".to_string(),
            }),
            StreamPlan::None,
        );
    }
    if now >= share.expires_at_epoch_secs {
        return (
            DiscoveryResponse::Error(DiscoveryServiceError::Expired {
                id: share.share_code,
                detail: "share grant has expired".to_string(),
            }),
            StreamPlan::None,
        );
    }
    if share.downloads_completed >= share.max_downloads {
        return (
            DiscoveryResponse::Error(DiscoveryServiceError::QuotaExceeded {
                detail: format!(
                    "share max_downloads ({}) already exhausted",
                    share.max_downloads
                ),
            }),
            StreamPlan::None,
        );
    }
    if share.quota_bytes > 0
        && share.bytes_served_total.saturating_add(share.byte_len) > share.quota_bytes
    {
        return (
            DiscoveryResponse::Error(DiscoveryServiceError::QuotaExceeded {
                detail: "share byte quota exhausted".to_string(),
            }),
            StreamPlan::None,
        );
    }

    // Recipient scope enforcement against the real PeerDirectory!
    match share.policy.as_str() {
        "open" => {}
        "peers-only" => {
            if !guard.is_peer_authorized_in_directory(&directory, caller) {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "caller lacks a completed, non-revoked peer directory authorization"
                            .to_string(),
                    }),
                    StreamPlan::None,
                );
            }
        }
        "specific-peer" => {
            if !guard.is_peer_authorized_in_directory(&directory, caller) {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "caller is not an active paired peer in the directory".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
            let caller_hex = caller.peer_id_hex();
            if !caller.is_owner
                && share.recipient_peer_id_hex.as_deref() != Some(caller_hex.as_str())
            {
                return (
                    DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                        detail: "share is restricted to a different recipient peer".to_string(),
                    }),
                    StreamPlan::None,
                );
            }
        }
        _ => {
            return (
                DiscoveryResponse::Error(DiscoveryServiceError::Forbidden {
                    detail: "unknown share policy rejected fail-closed".to_string(),
                }),
                StreamPlan::None,
            );
        }
    }

    let header = DiscoveryResponse::FetchHeader {
        object_id: share.share_id.clone(),
        object_kind: "share".to_string(),
        file_name: share.file_name,
        byte_len: share.byte_len,
        sha256: share.sha256.clone(),
        source_peer_tag: owner_tag,
        policy: share.policy,
    };
    (
        header,
        StreamPlan::SendFile {
            source_path: share.source_path,
            expected_sha256: share.sha256,
            byte_len: share.byte_len,
            max_bandwidth_bps: 0,
            accounting_target: AccountingTarget::Share(share_id),
        },
    )
}

fn stream_file_bounded(
    stream: &mut TcpStream,
    source_path: &Path,
    expected_sha256: &str,
    expected_len: u64,
    max_bandwidth_bps: u64,
) -> Result<u64, DiscoveryServiceError> {
    // Re-verify source file before transmitting so modified/corrupted donor files fail closed.
    let (actual_len, actual_sha) = hash_file_hex(source_path).map_err(|err| {
        DiscoveryServiceError::IntegrityFailed {
            detail: format!("read donor file: {err}"),
        }
    })?;
    if actual_len != expected_len || actual_sha != expected_sha256 {
        return Err(DiscoveryServiceError::IntegrityFailed {
            detail: "donor file changed since grant registration".to_string(),
        });
    }

    let mut file = File::open(source_path).map_err(|err| DiscoveryServiceError::Internal {
        detail: format!("open donor file: {err}"),
    })?;
    let started = Instant::now();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sent_total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|err| DiscoveryServiceError::Internal {
            detail: format!("read donor chunk: {err}"),
        })?;
        if n == 0 {
            break;
        }
        stream
            .write_all(&buf[..n])
            .map_err(|err| DiscoveryServiceError::Unavailable {
                endpoint: "peer-stream".to_string(),
                detail: format!("write payload chunk: {err}"),
            })?;
        sent_total = sent_total.saturating_add(n as u64);

        // Real bounded bandwidth pacing for seeds when max_bandwidth_bps > 0.
        if max_bandwidth_bps > 0 {
            let target_secs = sent_total as f64 / max_bandwidth_bps as f64;
            let elapsed = started.elapsed().as_secs_f64();
            if target_secs > elapsed {
                let sleep_secs = (target_secs - elapsed).min(0.25);
                thread::sleep(Duration::from_secs_f64(sleep_secs));
            }
        }
    }
    let _ = stream.flush();
    Ok(sent_total)
}

/// Authenticated client for [`AtpDiscoveryService`].
///
/// **Experimental:** no shipped program starts this service. See the [module](crate::atp::discovery_service).
///
/// Custom `Debug` redacts `auth_token`.
#[derive(Clone)]
pub struct AtpDiscoveryClient {
    endpoint: String,
    caller_label: String,
    auth_token: String,
    timeout: Duration,
}

impl fmt::Debug for AtpDiscoveryClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtpDiscoveryClient")
            .field("endpoint", &self.endpoint)
            .field("caller_label", &self.caller_label)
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
            endpoint: endpoint.into(),
            caller_label: caller_label.into(),
            auth_token: auth_token.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Override RPC timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Execute a single authenticated control RPC.
    pub fn call(
        &self,
        request: &DiscoveryRequest,
    ) -> Result<DiscoveryResponse, DiscoveryServiceError> {
        let mut stream = self.connect_and_send(request)?;
        let resp: DiscoveryResponse = read_framed_json(&mut stream).map_err(|err| {
            DiscoveryServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("read discovery response: {err}"),
            }
        })?;
        match resp {
            DiscoveryResponse::Error(err) => Err(err),
            ok => Ok(ok),
        }
    }

    /// Resolve and fetch an object (`atp://share/...` or `atp://seed/...`),
    /// independently verify its SHA-256 digest before publication, and atomically
    /// write into `destination_dir` ONLY if verification passes.
    pub fn fetch_object_verified(
        &self,
        uri: &str,
        destination_dir: &Path,
        allow_overwrite: bool,
    ) -> Result<FetchedObjectReceipt, DiscoveryServiceError> {
        let mut stream = self.connect_and_send(&DiscoveryRequest::ResolveAndFetch {
            uri: uri.to_string(),
        })?;
        let resp: DiscoveryResponse = read_framed_json(&mut stream).map_err(|err| {
            DiscoveryServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("read fetch header: {err}"),
            }
        })?;
        let (object_id, object_kind, file_name, byte_len, expected_sha256, source_peer_tag, policy) =
            match resp {
                DiscoveryResponse::Error(err) => return Err(err),
                DiscoveryResponse::FetchHeader {
                    object_id,
                    object_kind,
                    file_name,
                    byte_len,
                    sha256,
                    source_peer_tag,
                    policy,
                } => (
                    object_id,
                    object_kind,
                    file_name,
                    byte_len,
                    sha256,
                    source_peer_tag,
                    policy,
                ),
                other => {
                    return Err(DiscoveryServiceError::Internal {
                        detail: format!("unexpected fetch response: {other:?}"),
                    });
                }
            };

        if !is_safe_single_filename(&file_name) {
            return Err(DiscoveryServiceError::IntegrityFailed {
                detail: format!("unsafe remote filename '{file_name}' rejected"),
            });
        }

        fs::create_dir_all(destination_dir).map_err(|err| DiscoveryServiceError::Internal {
            detail: format!(
                "create destination dir '{}': {err}",
                destination_dir.display()
            ),
        })?;
        let final_path = destination_dir.join(&file_name);
        if final_path.exists() && !allow_overwrite {
            return Err(DiscoveryServiceError::Forbidden {
                detail: format!(
                    "destination '{}' already exists and --allow-overwrite was not set",
                    final_path.display()
                ),
            });
        }

        // Stage into a private temp file and independently SHA-256 verify BEFORE publishing.
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging_path = destination_dir.join(format!(
            ".atp-fetch-stage-{}-{seq}.part",
            std::process::id()
        ));

        let mut received = 0u64;
        let mut hasher = Sha256::new();
        let write_result = (|| -> io::Result<()> {
            let mut out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&staging_path)?;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            while received < byte_len {
                let want = usize::try_from((byte_len - received).min(buf.len() as u64))
                    .unwrap_or(buf.len());
                let n = stream.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("stream truncated after {received}/{byte_len} bytes"),
                    ));
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                received = received.saturating_add(n as u64);
            }
            out.sync_all()
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&staging_path);
            return Err(DiscoveryServiceError::IntegrityFailed {
                detail: format!("receive payload failed (staging discarded): {err}"),
            });
        }

        let verified_sha256 = hex::encode(hasher.finalize());
        if !ct_eq_bytes(verified_sha256.as_bytes(), expected_sha256.as_bytes()) {
            let _ = fs::remove_file(&staging_path);
            return Err(DiscoveryServiceError::IntegrityFailed {
                detail: format!(
                    "independent SHA-256 verification failed: expected {expected_sha256}, observed {verified_sha256}"
                ),
            });
        }

        fs::rename(&staging_path, &final_path).map_err(|err| {
            let _ = fs::remove_file(&staging_path);
            DiscoveryServiceError::Internal {
                detail: format!("publish verified file '{}': {err}", final_path.display()),
            }
        })?;

        Ok(FetchedObjectReceipt {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            object_id,
            object_kind,
            source_peer_tag,
            file_name,
            destination_path: final_path,
            bytes_received: received,
            expected_sha256,
            verified_sha256,
            digest_verified: true,
            published: true,
            policy,
        })
    }

    fn connect_and_send(
        &self,
        request: &DiscoveryRequest,
    ) -> Result<TcpStream, DiscoveryServiceError> {
        let addr = self
            .endpoint
            .to_socket_addrs()
            .map_err(|err| DiscoveryServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("resolve discovery service: {err}"),
            })?
            .next()
            .ok_or_else(|| DiscoveryServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: "discovery service address resolved to zero endpoints".to_string(),
            })?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|err| {
            DiscoveryServiceError::Unavailable {
                endpoint: self.endpoint.clone(),
                detail: format!("connect discovery service: {err}"),
            }
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let payload_json = serde_json::to_string(request).map_err(|err| {
            DiscoveryServiceError::Internal {
                detail: format!("serialize discovery request: {err}"),
            }
        })?;
        let auth_mac_hex = compute_auth_mac(&self.auth_token, &self.caller_label, &payload_json);
        let env = AuthenticatedDiscoveryEnvelope {
            protocol_version: DISCOVERY_SERVICE_PROTOCOL_VERSION,
            caller_label: self.caller_label.clone(),
            payload_json,
            auth_mac_hex,
        };
        write_framed_json(&mut stream, &env).map_err(|err| DiscoveryServiceError::Unavailable {
            endpoint: self.endpoint.clone(),
            detail: format!("send discovery request: {err}"),
        })?;
        Ok(stream)
    }
}

fn resolve_peer_in_directory(
    directory: &PeerDirectory,
    guard: &DiscoveryState,
    selector: &str,
) -> Result<PeerId, DiscoveryServiceError> {
    if let Ok(subject) = directory.resolve_name(selector)
        && let DirectorySubject::Peer(pid) | DirectorySubject::Device { peer_id: pid, .. } = subject
        && directory.peers.get(&pid).is_some_and(|p| !p.revoked)
    {
        return Ok(pid);
    }
    if let Some(acc) = guard.resolve_peer_account(selector)
        && directory
            .peers
            .get(&acc.peer_id)
            .is_some_and(|p| !p.revoked)
    {
        return Ok(acc.peer_id);
    }
    Err(DiscoveryServiceError::Forbidden {
        detail: format!(
            "recipient '{selector}' is not an active paired peer in the peer directory"
        ),
    })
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

fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name.contains('\0') || name == "." || name == ".." {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

fn hash_file_hex(path: &Path) -> io::Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn compute_auth_mac(secret: &str, caller_label: &str, payload_json: &str) -> String {
    let mut msg = Vec::with_capacity(
        DISCOVERY_AUTH_DOMAIN.len() + caller_label.len() + payload_json.len() + 2,
    );
    msg.extend_from_slice(DISCOVERY_AUTH_DOMAIN);
    msg.extend_from_slice(caller_label.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload_json.as_bytes());
    hmac_sha256_hex(secret.as_bytes(), &msg)
}

fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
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
            format!("invalid frame length {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn load_optional_json<T: Default + for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<T, DiscoveryServiceError> {
    if !path.is_file() {
        return Ok(T::default());
    }
    let bytes = fs::read(path).map_err(|err| DiscoveryServiceError::Internal {
        detail: format!("read {}: {err}", path.display()),
    })?;
    serde_json::from_slice(&bytes).map_err(|err| DiscoveryServiceError::Internal {
        detail: format!("parse {}: {err}", path.display()),
    })
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), DiscoveryServiceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| DiscoveryServiceError::Internal {
            detail: format!("create parent {}: {err}", parent.display()),
        })?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| DiscoveryServiceError::Internal {
        detail: format!("serialize {}: {err}", path.display()),
    })?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|err| DiscoveryServiceError::Internal {
                detail: format!("create {}: {err}", tmp.display()),
            })?;
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|err| DiscoveryServiceError::Internal {
                detail: format!("write {}: {err}", tmp.display()),
            })?;
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        DiscoveryServiceError::Internal {
            detail: format!("rename to {}: {err}", path.display()),
        }
    })
}
