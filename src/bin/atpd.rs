//! ATP Daemon (atpd) - Asupersync Transfer Protocol Daemon
//!
//! The ATP daemon provides always-on ATP transfer capabilities including:
//! - Identity and grant management
//! - Inbox and mailbox handling
//! - Peer directory and discovery
//! - Cache management and seeding
//! - Background transfer processing
//! - Service lifecycle management
//! - Diagnostics and monitoring

#![allow(unsafe_code)]
// A binary is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use asupersync::atp::atpd::AtpdAppSpec;
use asupersync::atp::identity::DurablePeerIdentity;
use asupersync::atp::supervision::{AtpdChildRole, AtpdRegionId};
use asupersync::net::atp::protocol::PeerId;
use asupersync::runtime::RuntimeBuilder;
use asupersync::security::{IdentityKeyStore, KeyStoreError};
use asupersync::sync::atomic::{AtomicBool, Ordering};
use asupersync::types::Time;
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn cli_error(message: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(message.into()))
}

#[cfg(windows)]
fn default_atpd_root_dir() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("asupersync")
        .join("atpd")
}

#[cfg(not(windows))]
fn default_atpd_config_path() -> PathBuf {
    PathBuf::from("/etc/atpd/config.toml")
}

#[cfg(windows)]
fn default_atpd_config_path() -> PathBuf {
    default_atpd_root_dir().join("config.toml")
}

#[cfg(not(windows))]
fn default_atpd_pid_file() -> PathBuf {
    PathBuf::from("/var/run/atpd.pid")
}

#[cfg(windows)]
fn default_atpd_pid_file() -> PathBuf {
    default_atpd_root_dir().join("run").join("atpd.pid")
}

#[cfg(not(windows))]
fn default_atpd_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/atpd")
}

#[cfg(windows)]
fn default_atpd_data_dir() -> PathBuf {
    default_atpd_root_dir().join("data")
}

#[cfg(not(windows))]
fn default_atpd_log_file() -> PathBuf {
    PathBuf::from("/var/log/atpd.log")
}

#[cfg(windows)]
fn default_atpd_log_file() -> PathBuf {
    default_atpd_root_dir().join("logs").join("atpd.log")
}

/// ATP Daemon - Always-on ATP transfer service
#[derive(Parser)]
#[command(name = "atpd")]
#[command(about = "ATP daemon for always-on transfer capabilities")]
#[command(version = env!("CARGO_PKG_VERSION"))]
struct AtpdCli {
    #[command(subcommand)]
    command: AtpdCommand,

    /// Configuration file path
    #[arg(long, short = 'c', default_value_os_t = default_atpd_config_path())]
    config: PathBuf,

    /// Log level
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Run as foreground process (don't daemonize)
    #[arg(long)]
    foreground: bool,

    /// PID file location
    #[arg(long, default_value_os_t = default_atpd_pid_file())]
    pid_file: PathBuf,
}

#[derive(Clone, Subcommand)]
enum AtpdCommand {
    /// Start the ATP daemon
    Start(StartArgs),
    /// Stop the ATP daemon
    Stop,
    /// Check daemon status
    Status,
    /// Reload daemon configuration
    Reload,
    /// Initialize daemon configuration
    Init(InitArgs),
    /// Show daemon diagnostics
    Diagnostics,
    /// Manage daemon identity
    Identity(IdentityArgs),
}

#[derive(Args, Clone)]
struct StartArgs {
    /// Bind address for ATP service
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Data directory for ATP daemon
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Maximum concurrent transfers, over TCP and QUIC together; from four on,
    /// one source address gets at most three quarters of them, rounded up
    #[arg(long)]
    max_transfers: Option<u32>,

    /// Enable relay mode
    #[arg(long)]
    enable_relay: bool,

    /// Enable mailbox mode
    #[arg(long)]
    enable_mailbox: bool,

    /// Enable the ATP-over-QUIC transfer listener.
    #[arg(long)]
    enable_quic: bool,

    /// PEM certificate chain presented by the QUIC listener.
    #[arg(long, value_name = "PATH")]
    quic_server_cert: Option<PathBuf>,

    /// PEM private key for the QUIC listener certificate.
    #[arg(long, value_name = "PATH")]
    quic_server_key: Option<PathBuf>,

    /// Legacy RQ per-symbol auth key. Direct QUIC/TLS transfer symbols are
    /// authenticated by QUIC 1-RTT AEAD and ignore this value.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,

    /// Legacy lab opt-out for RQ symbol auth. Direct QUIC/TLS transfers are
    /// transport-authenticated.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,

    /// Diagnostics HTTP bind address. Use 127.0.0.1:0 for an ephemeral local port.
    #[arg(long, value_name = "ADDR")]
    diagnostics_bind: Option<SocketAddr>,
}

#[derive(Args, Clone)]
struct InitArgs {
    /// Data directory to initialize
    #[arg(long, default_value_os_t = default_atpd_data_dir())]
    data_dir: PathBuf,

    /// Generate new identity
    #[arg(long)]
    new_identity: bool,

    /// Copy identity from path
    #[arg(long)]
    copy_identity: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct IdentityArgs {
    #[command(subcommand)]
    action: IdentityAction,
}

#[derive(Clone, Subcommand)]
enum IdentityAction {
    /// Show current daemon identity
    Show,
    /// Generate new daemon identity
    Generate,
    /// Import identity from file
    Import { path: PathBuf },
    /// Export identity to file
    Export { path: PathBuf },
}

/// ATP Daemon configuration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtpdConfig {
    /// Daemon identity configuration
    pub identity: IdentityConfig,
    /// Network configuration
    pub network: NetworkConfig,
    /// Storage configuration
    pub storage: StorageConfig,
    /// Transfer configuration
    pub transfers: TransferConfig,
    /// Service configuration
    pub service: ServiceConfig,
    /// Diagnostics configuration
    pub diagnostics: DiagnosticsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityConfig {
    /// Peer ID (derived from private key)
    pub peer_id: String,
    /// Private key file path
    pub private_key_path: PathBuf,
    /// Device name/nickname
    pub device_name: String,
    /// Team/group memberships
    pub team_memberships: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Bind address for ATP service
    pub bind_addr: SocketAddr,
    /// Enable QUIC transport
    pub enable_quic: bool,
    /// QUIC listener TLS/auth configuration.
    #[serde(default)]
    pub quic: QuicDaemonConfig,
    /// Enable relay functionality
    pub enable_relay: bool,
    /// Enable mailbox functionality
    pub enable_mailbox: bool,
    /// Discovery configuration
    pub discovery: DiscoveryConfig,
}

const ATPD_REDACTED_RQ_AUTH_KEY: &str = "[REDACTED]";

// Serde's `serialize_with` callback receives the field by reference, including
// the `Option` wrapper, so this signature cannot use `Option<&String>`.
#[allow(clippy::ref_option)]
fn serialize_redacted_rq_auth_key<S>(
    value: &Option<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(_) => serializer.serialize_some(ATPD_REDACTED_RQ_AUTH_KEY),
        None => serializer.serialize_none(),
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct QuicDaemonConfig {
    /// PEM certificate chain presented by the QUIC listener.
    pub server_cert_path: Option<PathBuf>,
    /// PEM private key for the QUIC listener certificate.
    pub server_key_path: Option<PathBuf>,
    /// Legacy RQ per-symbol auth key. Direct QUIC/TLS transfer symbols are
    /// authenticated by QUIC 1-RTT AEAD and ignore this value.
    #[serde(serialize_with = "serialize_redacted_rq_auth_key")]
    pub rq_auth_key_hex: Option<String>,
    /// Legacy loopback/lab-only RQ unauthenticated symbol mode.
    pub allow_unauthenticated_lab: bool,
}

impl std::fmt::Debug for QuicDaemonConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QuicDaemonConfig")
            .field("server_cert_path", &self.server_cert_path)
            .field("server_key_path", &self.server_key_path)
            .field(
                "rq_auth_key_hex",
                &self
                    .rq_auth_key_hex
                    .as_ref()
                    .map(|_| ATPD_REDACTED_RQ_AUTH_KEY),
            )
            .field("allow_unauthenticated_lab", &self.allow_unauthenticated_lab)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Enable local network discovery
    pub enable_local: bool,
    /// Enable internet relay discovery
    pub enable_relay_discovery: bool,
    /// Known relay servers
    pub relay_servers: Vec<String>,
    /// Bootstrap peers
    pub bootstrap_peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Data directory
    pub data_dir: PathBuf,
    /// Cache directory
    pub cache_dir: PathBuf,
    /// Maximum cache size in bytes
    pub max_cache_size: u64,
    /// Cache retention policy in seconds
    pub cache_retention_secs: u64,
    /// Journal configuration
    pub journal: JournalConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalConfig {
    /// Enable persistent journal
    pub enable: bool,
    /// Journal file path
    pub journal_path: PathBuf,
    /// Maximum journal size in bytes
    pub max_journal_size: u64,
    /// Journal rotation policy
    pub rotation_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConfig {
    /// Maximum concurrent transfers, over TCP and QUIC together. Zero counts as
    /// one. From four on, one source address gets at most three quarters of them,
    /// rounded up. A client above that is refused.
    pub max_concurrent: u32,
    /// Default transfer timeout in seconds
    pub default_timeout_secs: u64,
    /// Maximum transfer size in bytes
    pub max_transfer_size: u64,
    /// Enable bandwidth limiting
    pub enable_bandwidth_limit: bool,
    /// Bandwidth limit in bytes per second
    pub bandwidth_limit_bps: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// Enable auto-start on system boot
    pub auto_start: bool,
    /// Restart policy
    pub restart_policy: RestartPolicy,
    /// Health check configuration
    pub health_check: HealthCheckConfig,
    /// Most seconds that a stop takes; running transfers may go on for [`transfer_grace`] of them
    pub shutdown_timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestartPolicy {
    Never,
    Always,
    OnFailure,
    UnlessStopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    /// Enable health checks
    pub enable: bool,
    /// Health check interval in seconds
    pub interval_secs: u64,
    /// Health check timeout in seconds
    pub timeout_secs: u64,
    /// Failure threshold before restart
    pub failure_threshold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsConfig {
    /// Enable metrics collection
    pub enable_metrics: bool,
    /// Metrics bind address
    pub metrics_bind: Option<SocketAddr>,
    /// Enable debug endpoints
    pub enable_debug: bool,
    /// Log configuration
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level
    pub level: String,
    /// Log format (json or human)
    pub format: String,
    /// Log file path
    pub file_path: Option<PathBuf>,
    /// Log rotation configuration
    pub rotation: Option<LogRotationConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRotationConfig {
    /// Maximum log file size in bytes
    pub max_size: u64,
    /// Number of rotated files to keep
    pub keep_files: u32,
    /// Rotation frequency
    pub frequency: String,
}

/// ATP Daemon state
pub struct AtpdState {
    config: AtpdConfig,
    runtime_handle: asupersync::runtime::RuntimeHandle,
    start_time: Time,
    peer_directory: HashMap<PeerId, PeerInfo>,
    active_transfers: HashMap<String, TransferInfo>,
    inbox_messages: Vec<InboxMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: PeerId,
    pub device_name: String,
    pub last_seen: Time,
    pub addresses: Vec<SocketAddr>,
    pub capabilities: Vec<String>,
    pub trust_level: TrustLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrustLevel {
    Unknown,
    Known,
    Trusted,
    TeamMember,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferInfo {
    pub transfer_id: String,
    pub peer_id: PeerId,
    pub direction: TransferDirection,
    pub status: TransferStatus,
    pub start_time: Time,
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransferDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    Active,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxMessage {
    pub message_id: String,
    pub from_peer: PeerId,
    pub received_at: Time,
    pub content_type: String,
    pub content_size: u64,
    pub is_read: bool,
}

impl Default for AtpdConfig {
    fn default() -> Self {
        let data_dir = default_atpd_data_dir();
        Self {
            identity: IdentityConfig {
                peer_id: "peer-uninitialized".to_string(),
                private_key_path: init_identity_store_path(&data_dir),
                device_name: "atpd-node".to_string(),
                team_memberships: vec![],
            },
            network: NetworkConfig {
                bind_addr: "0.0.0.0:8472".parse().unwrap(),
                enable_quic: false,
                quic: QuicDaemonConfig::default(),
                enable_relay: false,
                enable_mailbox: false,
                discovery: DiscoveryConfig {
                    enable_local: true,
                    enable_relay_discovery: false,
                    relay_servers: vec![],
                    bootstrap_peers: vec![],
                },
            },
            storage: StorageConfig {
                data_dir: data_dir.clone(),
                cache_dir: data_dir.join("cache"),
                max_cache_size: 10 * 1024 * 1024 * 1024, // 10GB
                cache_retention_secs: 30 * 24 * 3600,    // 30 days
                journal: JournalConfig {
                    enable: true,
                    journal_path: data_dir.join("journal"),
                    max_journal_size: 1024 * 1024 * 1024, // 1GB
                    rotation_policy: "daily".to_string(),
                },
            },
            transfers: TransferConfig {
                max_concurrent: 16,
                default_timeout_secs: 3600,                  // 1 hour
                max_transfer_size: 100 * 1024 * 1024 * 1024, // 100GB
                enable_bandwidth_limit: false,
                bandwidth_limit_bps: None,
            },
            service: ServiceConfig {
                auto_start: false,
                restart_policy: RestartPolicy::OnFailure,
                health_check: HealthCheckConfig {
                    enable: true,
                    interval_secs: 30,
                    timeout_secs: 5,
                    failure_threshold: 3,
                },
                shutdown_timeout_secs: 30,
            },
            diagnostics: DiagnosticsConfig {
                enable_metrics: true,
                metrics_bind: Some("127.0.0.1:8473".parse().unwrap()),
                enable_debug: false,
                logging: LoggingConfig {
                    level: "info".to_string(),
                    format: "json".to_string(),
                    file_path: Some(default_atpd_log_file()),
                    rotation: Some(LogRotationConfig {
                        max_size: 100 * 1024 * 1024, // 100MB
                        keep_files: 5,
                        frequency: "daily".to_string(),
                    }),
                },
            },
        }
    }
}

impl AtpdConfig {
    /// Parse the daemon's single typed config model from versioned JSON.
    ///
    /// Every path is an exact lexical UTF-8 string. Parsing does not resolve,
    /// normalize, or access paths. Raw `rq_auth_key_hex` input is accepted,
    /// while the redaction sentinel emitted by canonical output is rejected so
    /// a diagnostic projection cannot be mistaken for a usable credential.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or ill-typed JSON, an unsupported schema
    /// version, a non-UTF-8 path, or a redacted credential sentinel.
    pub fn from_json(json: &str) -> Result<Self> {
        let document = asupersync::config::VersionedConfigDocument::<Self>::from_json(json)
            .map_err(|error| cli_error(format!("failed to parse JSON config: {error}")))?;
        let config = document.into_config();
        config.validate_canonical_paths()?;
        config.validate_loadable_secrets()?;
        Ok(config)
    }

    /// Render the daemon config as compact, versioned, redacted canonical JSON.
    ///
    /// Object keys are recursively lexicographic and paths remain exact UTF-8
    /// strings. `rq_auth_key_hex` is replaced at the Serde boundary, so direct
    /// serialization of the typed config cannot expose that credential.
    ///
    /// # Errors
    ///
    /// Returns an error if a path is not valid UTF-8 or serialization fails.
    pub fn to_redacted_canonical_json(&self) -> Result<String> {
        self.validate_canonical_paths()?;
        asupersync::config::VersionedConfigDocument::new(self)
            .to_canonical_json()
            .map_err(|error| cli_error(format!("failed to encode JSON config: {error}")))
    }

    fn validate_loadable_secrets(&self) -> Result<()> {
        if self.network.quic.rq_auth_key_hex.as_deref() == Some(ATPD_REDACTED_RQ_AUTH_KEY) {
            Err(cli_error(
                "network.quic.rq_auth_key_hex is redacted and cannot be loaded as a credential",
            ))
        } else {
            Ok(())
        }
    }

    fn validate_canonical_paths(&self) -> Result<()> {
        for (field, path) in [
            (
                "identity.private_key_path",
                Some(self.identity.private_key_path.as_path()),
            ),
            (
                "network.quic.server_cert_path",
                self.network.quic.server_cert_path.as_deref(),
            ),
            (
                "network.quic.server_key_path",
                self.network.quic.server_key_path.as_deref(),
            ),
            ("storage.data_dir", Some(self.storage.data_dir.as_path())),
            ("storage.cache_dir", Some(self.storage.cache_dir.as_path())),
            (
                "storage.journal.journal_path",
                Some(self.storage.journal.journal_path.as_path()),
            ),
            (
                "diagnostics.logging.file_path",
                self.diagnostics.logging.file_path.as_deref(),
            ),
        ] {
            if let Some(path) = path {
                require_utf8_atpd_config_path(field, path)?;
            }
        }
        Ok(())
    }
}

fn require_utf8_atpd_config_path(field: &str, path: &Path) -> Result<()> {
    if path.to_str().is_some() {
        Ok(())
    } else {
        Err(cli_error(format!(
            "{field} must be valid UTF-8 for canonical JSON"
        )))
    }
}

/// Load daemon configuration, allowing only the default path to be absent.
fn load_daemon_config(config_path: &PathBuf) -> Result<AtpdConfig> {
    let content = match std::fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && *config_path == default_atpd_config_path() =>
        {
            warn!("Default config file not found, using default configuration");
            return Ok(AtpdConfig::default());
        }
        Err(error) => {
            return Err(cli_error(format!(
                "Failed to read config file {}: {error}",
                config_path.display()
            )));
        }
    };

    if config_path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        return AtpdConfig::from_json(&content);
    }

    let config: AtpdConfig = toml::from_str(&content)
        .map_err(|e| cli_error(format!("Failed to parse config file: {e}")))?;

    Ok(config)
}

#[cfg(feature = "tls")]
fn pem_error_message(error: rustls::pki_types::pem::Error) -> String {
    use rustls::pki_types::pem::Error;

    match error {
        Error::MissingSectionEnd { end_marker } => format!(
            "section end {:?} missing",
            String::from_utf8_lossy(&end_marker)
        ),
        Error::IllegalSectionStart { line } => {
            format!(
                "illegal section start: {:?}",
                String::from_utf8_lossy(&line)
            )
        }
        Error::Base64Decode(message) => message,
        Error::Io(error) => error.to_string(),
        other => format!("{other:?}"),
    }
}

#[cfg(feature = "tls")]
fn load_atpd_cert_chain(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pem = std::fs::read(path)
        .map_err(|err| cli_error(format!("read cert {}: {err}", path.display())))?;
    let mut reader = std::io::BufReader::new(pem.as_slice());
    let certs = CertificateDer::pem_reader_iter(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| {
            cli_error(format!(
                "parse certs in {}: {}",
                path.display(),
                pem_error_message(err)
            ))
        })?;
    if certs.is_empty() {
        return Err(cli_error(format!(
            "no certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

#[cfg(feature = "tls")]
fn load_atpd_private_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};

    let pem = std::fs::read(path)
        .map_err(|err| cli_error(format!("read key {}: {err}", path.display())))?;
    let mut reader = std::io::BufReader::new(pem.as_slice());
    PrivateKeyDer::pem_reader_iter(&mut reader)
        .next()
        .transpose()
        .map_err(|err| {
            cli_error(format!(
                "parse key in {}: {}",
                path.display(),
                pem_error_message(err)
            ))
        })?
        .ok_or_else(|| cli_error(format!("no private key found in {}", path.display())))
}

#[cfg(feature = "tls")]
fn atpd_quic_config(
    config: &AtpdConfig,
) -> Result<asupersync::net::atp::transport_quic::QuicConfig> {
    use asupersync::net::atp::transport_quic::{
        QUIC_DEFAULT_SYMBOL_SIZE, QuicConfig, native_link::QuicServerTls,
    };
    use asupersync::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, server_config};

    let quic = &config.network.quic;
    let cert_path = quic.server_cert_path.as_deref().ok_or_else(|| {
        cli_error(
            "network.enable_quic requires network.quic.server_cert_path (PEM certificate chain)",
        )
    })?;
    let key_path = quic.server_key_path.as_deref().ok_or_else(|| {
        cli_error("network.enable_quic requires network.quic.server_key_path (PEM private key)")
    })?;
    let cert_chain = load_atpd_cert_chain(cert_path)?;
    let key = load_atpd_private_key(key_path)?;
    let tls_config =
        server_config(cert_chain, key, vec![ATP_QUIC_ALPN.to_vec()]).map_err(|err| {
            if matches!(
                err,
                asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
                    code: "server_crypto_provider_unavailable" | "crypto_provider_unavailable",
                    ..
                }
            ) {
                cli_error(format!(
                    "build QUIC server TLS config: no rustls crypto provider available — rebuild \
                 with `--features atpd-daemon,tls-ring` (or `--features atpd-daemon,tls`) for \
                 host QUIC/TLS, or install a rustls CryptoProvider via `tls-core` ({err:?})"
                ))
            } else {
                cli_error(format!("build QUIC server TLS config: {err:?}"))
            }
        })?;

    let base = QuicConfig {
        symbol_size: QUIC_DEFAULT_SYMBOL_SIZE,
        max_transfer_bytes: config.transfers.max_transfer_size,
        ..atpd_quic_config_defaults()
    };
    let mut quic_config = base.use_transport_authenticated_symbols();
    quic_config.server_tls = Some(QuicServerTls { config: tls_config });
    quic_config
        .validate()
        .map_err(|err| cli_error(format!("invalid QUIC listener config: {err}")))?;
    Ok(quic_config)
}

#[cfg(feature = "tls")]
fn spawn_quic_transfer_listener(
    runtime_handle: &asupersync::runtime::RuntimeHandle,
    config: &AtpdConfig,
    identity: &DurablePeerIdentity,
    transfer_stats: Arc<TransferStats>,
    listener_events: mpsc::Sender<DaemonSignal>,
) -> Result<SocketAddr> {
    use asupersync::net::atp::transport_quic::listener::{
        self, QuicListenEvent, QuicListenOptions,
    };

    let quic_config = atpd_quic_config(config).map_err(|err| {
        cli_error(format!(
            "[ASUP-E702] ATP QUIC transfer listener is enabled but misconfigured: {err}"
        ))
    })?;
    let options = QuicListenOptions::new().with_transfer_limit(transfer_stats.limit.clone());
    let bind_addr = config.network.bind_addr;
    let inbox_dir = config.storage.data_dir.join("inbox");
    let peer_label = identity.peer_id_hex();
    let (bind_tx, bind_rx) = mpsc::channel::<std::result::Result<SocketAddr, String>>();
    let listening = transfer_stats
        .shutdown
        .reserve()
        .supervised(listener_events, "ATP QUIC transfer listener");
    let _quic_transfer_listener = runtime_handle.spawn(async move {
        let listener_registration = listening;
        let Some(cx) = asupersync::cx::Cx::current() else {
            let _ = bind_tx.send(Err(
                "no capability context available for the QUIC transfer listener".to_string(),
            ));
            return;
        };
        listener_registration.attach(&cx);
        if transfer_stats.shutdown.requested() {
            let _ = bind_tx.send(Err("daemon stopped before QUIC listener startup".into()));
            return;
        }
        let mut bind_tx = Some(bind_tx);
        let on_event = |event| {
            if let QuicListenEvent::Listening(address) = &event
                && let Some(bind_tx) = bind_tx.take()
            {
                let _ = bind_tx.send(Ok(*address));
            }
            transfer_stats.record_quic_event(event);
        };
        let result = listener::listen(
            &cx,
            bind_addr,
            inbox_dir,
            quic_config,
            peer_label,
            options,
            on_event,
        )
        .await;
        match (result, bind_tx) {
            (Err(err), Some(bind_tx)) => {
                let _ = bind_tx.send(Err(format!("bind QUIC UDP {bind_addr}: {err}")));
            }
            (result, _) => transfer_stats.log_listener_exit("ATP QUIC transfer listener", &result),
        }
    });

    bind_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| {
            cli_error(
                "[ASUP-E702] ATP QUIC transfer listener did not report bind status within 10s",
            )
        })?
        .map_err(|err| {
            cli_error(format!(
                "[ASUP-E702] ATP QUIC transfer listener failed to bind: {err}; refusing to \
                 start a QUIC-enabled transfer daemon that cannot accept QUIC transfers"
            ))
        })
}

#[cfg(not(feature = "tls"))]
fn spawn_quic_transfer_listener(
    _runtime_handle: &asupersync::runtime::RuntimeHandle,
    _config: &AtpdConfig,
    _identity: &DurablePeerIdentity,
    _transfer_stats: Arc<TransferStats>,
    _listener_events: mpsc::Sender<DaemonSignal>,
) -> Result<SocketAddr> {
    Err(cli_error(
        "[ASUP-E702] ATP QUIC transfer listener requires the `tls` feature; refusing to \
         start a QUIC-enabled transfer daemon without native QUIC/TLS support",
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonSignal {
    Interrupt,
    Terminate,
    Reload,
    ListenerExited(&'static str),
}

#[derive(Debug, Clone, Default)]
struct DirectoryStats {
    files: u64,
    directories: u64,
    bytes: u64,
}

#[derive(Debug)]
struct DiagnosticsEndpoint {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl DiagnosticsEndpoint {
    fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(thread) = self.thread.take() {
            if let Err(err) = thread.join() {
                warn!("diagnostics endpoint thread panicked: {:?}", err);
            }
        }
    }
}

/// Live transfer counters shared between the ATP transfer accept loop and the
/// diagnostics endpoint, so diagnostics report what the daemon actually did
/// rather than a static config echo (br-asupersync-qk02uw).
#[derive(Debug, Default)]
struct TransferStats {
    committed: asupersync::sync::atomic::AtomicU64,
    failed: asupersync::sync::atomic::AtomicU64,
    /// Turned away because of a limit, so they are no failed transfers.
    refused: asupersync::sync::atomic::AtomicU64,
    bytes_received: asupersync::sync::atomic::AtomicU64,
    /// Why no QUIC socket is bound at the moment.
    quic_socket_lost: Mutex<Option<String>>,
    /// How many transfers may run at a time.
    limit: asupersync::net::atp::transport_common::TransferLimit,
    shutdown: Arc<ListenerShutdown>,
}

impl TransferStats {
    /// Applies `max_concurrent`, also to the listeners that are running. From four places on, one
    /// source address cannot take them all.
    fn set_limit(&self, transfers: &TransferConfig) {
        let max = transfers.max_concurrent.max(1) as usize;
        self.limit.set(max, max - max / 4);
    }

    fn record_committed(&self, bytes: u64) {
        self.committed.fetch_add(1, Ordering::Relaxed);
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    fn as_json(&self) -> serde_json::Value {
        serde_json::json!({
            "transfers_running": self.limit.running(),
            "transfers_committed": self.committed.load(Ordering::Relaxed),
            "transfers_failed": self.failed.load(Ordering::Relaxed),
            "transfers_refused": self.refused.load(Ordering::Relaxed),
            "bytes_received_total": self.bytes_received.load(Ordering::Relaxed),
        })
    }

    fn quic_socket_lost(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.quic_socket_lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug, Clone, Serialize)]
struct DaemonHealthSnapshot {
    status: &'static str,
    peer_id: String,
    /// Configured transfer bind address.
    bind_addr: SocketAddr,
    /// Address the transfer listener is actually bound to. The daemon fails to
    /// start if this socket cannot be bound, so a serving daemon always reports
    /// a real listening address here.
    transfer_listener_addr: SocketAddr,
    /// Address the optional QUIC transfer listener is actually bound to.
    quic_transfer_listener_addr: Option<SocketAddr>,
    quic_enabled: bool,
    data_dir: PathBuf,
    cache_dir: PathBuf,
    max_concurrent_transfers: u32,
    relay_enabled: bool,
    mailbox_enabled: bool,
    service_order: Vec<&'static str>,
    started_at_micros: u64,
    reload_count: u64,
}

impl DaemonHealthSnapshot {
    fn from_state(
        state: &AtpdState,
        identity: &DurablePeerIdentity,
        service_order: &[AtpdChildRole],
        transfer_listener_addr: SocketAddr,
        quic_transfer_listener_addr: Option<SocketAddr>,
        started_at_micros: u64,
        reload_count: u64,
    ) -> Self {
        Self {
            status: "running",
            peer_id: identity.peer_id_hex(),
            bind_addr: state.config.network.bind_addr,
            transfer_listener_addr,
            quic_transfer_listener_addr,
            quic_enabled: state.config.network.enable_quic,
            data_dir: state.config.storage.data_dir.clone(),
            cache_dir: state.config.storage.cache_dir.clone(),
            max_concurrent_transfers: state.config.transfers.max_concurrent,
            relay_enabled: state.config.network.enable_relay,
            mailbox_enabled: state.config.network.enable_mailbox,
            service_order: service_order
                .iter()
                .map(|role| role.service_name())
                .collect(),
            started_at_micros,
            reload_count,
        }
    }
}

impl AtpdState {
    fn transfer_count(&self) -> usize {
        self.active_transfers.len()
    }

    fn peer_count(&self) -> usize {
        self.peer_directory.len()
    }

    fn inbox_count(&self) -> usize {
        self.inbox_messages.len()
    }

    fn runtime_attached(&self) -> bool {
        let _ = &self.runtime_handle;
        true
    }
}

fn current_time_micros() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| cli_error(format!("system clock is before UNIX_EPOCH: {e}")))?;
    u64::try_from(elapsed.as_micros())
        .map_err(|_| cli_error("current timestamp does not fit in u64 microseconds"))
}

fn current_time_nanos_lossy() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

fn resolve_data_path(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn identity_store_path(config: &AtpdConfig) -> PathBuf {
    resolve_data_path(&config.storage.data_dir, &config.identity.private_key_path)
}

fn init_identity_store_path(data_dir: &Path) -> PathBuf {
    data_dir.join("identity").join("private.key")
}

fn peer_id_path_for_store(store_path: &Path) -> PathBuf {
    store_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("peer_id")
}

fn generate_strong_identity_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| {
        cli_error(format!(
            "secure random identity seed generation failed: {e}"
        ))
    })?;
    Ok(seed)
}

fn create_identity_store(store_path: &Path) -> Result<DurablePeerIdentity> {
    if store_path.exists() {
        return Err(cli_error(format!(
            "identity store already exists at {}",
            store_path.display()
        )));
    }

    let peer_id_path = peer_id_path_for_store(store_path);
    if peer_id_path.exists() {
        return Err(cli_error(format!(
            "peer-id sidecar already exists at {}",
            peer_id_path.display()
        )));
    }

    for _ in 0..8 {
        let seed = generate_strong_identity_seed()?;
        match IdentityKeyStore::create(store_path, seed, current_time_micros()?) {
            Ok(store) => {
                let identity = DurablePeerIdentity::from_key_store(&store)?;
                write_peer_id_sidecar(&peer_id_path, &identity)?;
                return Ok(identity);
            }
            Err(KeyStoreError::WeakSeed(_)) => {}
            Err(err) => return Err(Box::new(err)),
        }
    }

    Err(cli_error(
        "secure random generator repeatedly produced weak identity seed material",
    ))
}

fn load_identity_store(store_path: &Path) -> Result<DurablePeerIdentity> {
    let store = IdentityKeyStore::load(store_path)?;
    Ok(DurablePeerIdentity::from_key_store(&store)?)
}

fn write_peer_id_sidecar(path: &Path, identity: &DurablePeerIdentity) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(identity.peer_id_hex().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn copy_identity_store_without_overwrite(
    source_path: &Path,
    destination_path: &Path,
) -> Result<DurablePeerIdentity> {
    let source_identity = load_identity_store(source_path)?;
    if destination_path.exists() {
        return Err(cli_error(format!(
            "destination identity store already exists at {}",
            destination_path.display()
        )));
    }

    let peer_id_path = peer_id_path_for_store(destination_path);
    if peer_id_path.exists() {
        return Err(cli_error(format!(
            "destination peer-id sidecar already exists at {}",
            peer_id_path.display()
        )));
    }

    if let Some(parent) = destination_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let bytes = std::fs::read(source_path)?;
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(destination_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    harden_identity_file(destination_path)?;

    let imported_identity = load_identity_store(destination_path)?;
    if imported_identity.peer_id_hex() != source_identity.peer_id_hex() {
        return Err(cli_error(
            "imported identity does not match the validated source identity",
        ));
    }
    write_peer_id_sidecar(&peer_id_path, &imported_identity)?;
    Ok(imported_identity)
}

fn export_identity_store_without_overwrite(
    source_path: &Path,
    destination_path: &Path,
) -> Result<DurablePeerIdentity> {
    let identity = load_identity_store(source_path)?;
    if destination_path.exists() {
        return Err(cli_error(format!(
            "export destination already exists at {}",
            destination_path.display()
        )));
    }
    if let Some(parent) = destination_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = std::fs::read(source_path)?;
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(destination_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    harden_identity_file(destination_path)?;
    Ok(identity)
}

#[cfg(unix)]
fn harden_identity_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn harden_identity_file(_path: &Path) -> Result<()> {
    Ok(())
}

fn process_is_running(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Some(pid) = libc::pid_t::try_from(pid).ok() else {
            return false;
        };
        let result = unsafe { libc::kill(pid, 0) };
        if result == 0 {
            return true;
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        errno != libc::ESRCH
    }

    #[cfg(not(unix))]
    {
        let Ok(mut system) = sysinfo::System::new_all() else {
            return false;
        };
        system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        system.process(sysinfo::Pid::from_u32(pid)).is_some()
    }
}

#[cfg(unix)]
fn native_pid(pid: u32) -> Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .map_err(|_| cli_error(format!("PID {pid} is outside the native pid_t range")))
}

fn read_pid_file(path: &Path) -> Result<u32> {
    let pid_content = std::fs::read_to_string(path)
        .map_err(|e| cli_error(format!("Failed to read PID file: {e}")))?;
    let pid: u32 = pid_content
        .trim()
        .parse()
        .map_err(|e| cli_error(format!("Invalid PID in file: {e}")))?;
    // kill(0, ..) signals the caller's whole process group and PID 1 is init:
    // neither can be an ATP daemon (asupersync-fas2rq).
    if pid <= 1 {
        return Err(cli_error(format!(
            "Invalid PID in file: {pid} cannot name an ATP daemon"
        )));
    }
    Ok(pid)
}

/// Whether `pid` names a live ATP daemon process. A PID file can outlive its
/// daemon and the PID can be reused, so a PID read from the file is signalled
/// only after this check (asupersync-fas2rq).
fn pid_is_atpd(pid: u32) -> bool {
    let target = sysinfo::Pid::from_u32(pid);
    let Ok(mut system) = sysinfo::System::new() else {
        return false;
    };
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[target]),
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
    );
    let is_atpd = |name: &std::ffi::OsStr| name.to_string_lossy().starts_with("atpd");
    system.process(target).is_some_and(|process| {
        is_atpd(process.name()) || process.exe().and_then(Path::file_name).is_some_and(is_atpd)
    })
}

/// This daemon's entry in its `--pid-file`, which `atpd stop`, `status` and
/// `reload` read to find it. Written at start and removed on exit while it
/// still names this process (asupersync-fas2rq).
struct PidFileClaim {
    path: PathBuf,
    pid: u32,
}

impl PidFileClaim {
    /// Claim `path` for this process. A file naming another live ATP daemon
    /// refuses the start; one left behind by a daemon that died is replaced.
    /// An unwritable path only warns, as before, so an unprivileged start with
    /// the default /var/run path still runs.
    fn acquire(path: &Path) -> Result<Option<Self>> {
        let pid = std::process::id();
        for _ in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    file.write_all(pid.to_string().as_bytes())?;
                    file.sync_all()?;
                    return Ok(Some(Self {
                        path: path.to_path_buf(),
                        pid,
                    }));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(owner) = read_pid_file(path)
                        && owner != pid
                        && pid_is_atpd(owner)
                    {
                        return Err(cli_error(format!(
                            "ATP daemon already running (PID {owner}, PID file {})",
                            path.display()
                        )));
                    }
                    warn!(path = %path.display(), "replacing a stale ATP daemon PID file");
                    if let Err(err) = std::fs::remove_file(path) {
                        warn!(
                            path = %path.display(),
                            %err,
                            "cannot replace the stale PID file; `atpd stop`, `status` and \
                             `reload` will not find this daemon"
                        );
                        return Ok(None);
                    }
                }
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        %err,
                        "cannot write the PID file; `atpd stop`, `status` and `reload` will not \
                         find this daemon unless --pid-file names a writable path"
                    );
                    return Ok(None);
                }
            }
        }
        Err(cli_error(format!(
            "another process keeps recreating the PID file {}",
            path.display()
        )))
    }
}

impl Drop for PidFileClaim {
    fn drop(&mut self) {
        if read_pid_file(&self.path).ok() == Some(self.pid) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn directory_stats(path: &Path) -> Result<DirectoryStats> {
    let mut stats = DirectoryStats::default();
    if !path.exists() {
        return Ok(stats);
    }

    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                stats.directories = stats.directories.saturating_add(1);
                stack.push(entry.path());
            } else if metadata.is_file() {
                stats.files = stats.files.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(metadata.len());
            }
        }
    }
    Ok(stats)
}

fn install_signal_listener(
    shutdown: Arc<ListenerShutdown>,
) -> Result<(mpsc::Sender<DaemonSignal>, mpsc::Receiver<DaemonSignal>)> {
    let (sender, receiver) = mpsc::channel();
    let listener_events = sender.clone();

    #[cfg(unix)]
    {
        use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
        use signal_hook::iterator::Signals;

        let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
        thread::spawn(move || {
            let mut stopping = false;
            for signal in signals.forever() {
                let event = match signal {
                    // Startup and reload failures also start a drain. Its
                    // first stop signal must force exit even though this
                    // reader has not previously seen INT or TERM.
                    SIGINT | SIGTERM if stopping || shutdown.requested() => {
                        end_by_default_signal_action(signal)
                    }
                    SIGINT => DaemonSignal::Interrupt,
                    SIGTERM => DaemonSignal::Terminate,
                    SIGHUP => DaemonSignal::Reload,
                    _ => continue,
                };
                stopping |= event != DaemonSignal::Reload;
                if sender.send(event).is_err() && event != DaemonSignal::Reload {
                    end_by_default_signal_action(signal);
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        use signal_hook::consts::signal::{SIGBREAK, SIGINT, SIGTERM};
        use signal_hook::flag;
        let interrupt = Arc::new(AtomicBool::new(false));
        let terminate = Arc::new(AtomicBool::new(false));
        let reload = Arc::new(AtomicBool::new(false));

        flag::register(SIGINT, Arc::clone(&interrupt))?;
        flag::register(SIGTERM, Arc::clone(&terminate))?;
        flag::register(SIGBREAK, Arc::clone(&reload))?;
        // As on Unix, a stop signal during a stop forces the exit.
        thread::spawn(move || {
            let mut stopping = false;
            loop {
                if reload.swap(false, Ordering::SeqCst) {
                    let _ = sender.send(DaemonSignal::Reload);
                }
                for (flag, event) in [
                    (&interrupt, DaemonSignal::Interrupt),
                    (&terminate, DaemonSignal::Terminate),
                ] {
                    if flag.swap(false, Ordering::SeqCst) {
                        if stopping || shutdown.requested() || sender.send(event).is_err() {
                            std::process::exit(1);
                        }
                        stopping = true;
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
    }

    Ok((listener_events, receiver))
}

fn start_diagnostics_endpoint(
    addr: SocketAddr,
    snapshot: Arc<Mutex<DaemonHealthSnapshot>>,
    transfer_stats: Arc<TransferStats>,
) -> Result<DiagnosticsEndpoint> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_shutdown = Arc::clone(&shutdown);
    let thread_snapshot = Arc::clone(&snapshot);

    let thread = thread::spawn(move || {
        while !thread_shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _peer_addr)) => {
                    if let Err(err) =
                        serve_diagnostics_connection(stream, &thread_snapshot, &transfer_stats)
                    {
                        warn!("diagnostics endpoint connection failed: {}", err);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(err) => {
                    warn!("diagnostics endpoint accept failed: {}", err);
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
    });

    Ok(DiagnosticsEndpoint {
        shutdown,
        thread: Some(thread),
        local_addr,
    })
}

fn serve_diagnostics_connection(
    mut stream: TcpStream,
    snapshot: &Arc<Mutex<DaemonHealthSnapshot>>,
    transfer_stats: &TransferStats,
) -> Result<()> {
    // The endpoint thread serves one connection at a time and is joined at
    // shutdown, so an idle client must not hold it (asupersync-fas2rq).
    stream.set_read_timeout(Some(DIAGNOSTICS_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(DIAGNOSTICS_IO_TIMEOUT))?;
    let mut request = [0u8; 1024];
    let _ = stream.read(&mut request);

    let snapshot = snapshot
        .lock()
        .map_err(|_| cli_error("diagnostics snapshot mutex poisoned"))?;
    // Merge live transfer counters at request time so diagnostics report real
    // observed activity, not a stale config echo.
    let mut body_value = serde_json::to_value(&*snapshot)?;
    let failed_listener = transfer_stats.shutdown.failed_listener();
    if let (serde_json::Value::Object(map), serde_json::Value::Object(stats)) =
        (&mut body_value, transfer_stats.as_json())
    {
        map.insert("transfers".to_string(), serde_json::Value::Object(stats));
        if let Some(listener) = failed_listener {
            map.insert("status".to_string(), serde_json::json!("failed"));
            map.insert("failed_listener".to_string(), serde_json::json!(listener));
        }
        if let Some(error) = &*transfer_stats.quic_socket_lost() {
            map.insert(
                "quic_transfer_listener_addr".to_string(),
                serde_json::Value::Null,
            );
            map.insert(
                "quic_transfer_listener_error".to_string(),
                serde_json::json!(error),
            );
        }
    }
    let body = serde_json::to_vec_pretty(&body_value)?;
    let status = if failed_listener.is_some() {
        "503 Service Unavailable"
    } else {
        "200 OK"
    };
    let header = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn prepare_daemon_directories(config: &AtpdConfig) -> Result<()> {
    std::fs::create_dir_all(&config.storage.data_dir)?;
    std::fs::create_dir_all(&config.storage.cache_dir)?;
    std::fs::create_dir_all(&config.storage.journal.journal_path)?;
    std::fs::create_dir_all(config.storage.data_dir.join("inbox"))?;
    std::fs::create_dir_all(config.storage.data_dir.join("mailbox"))?;
    std::fs::create_dir_all(config.storage.data_dir.join("transfers"))?;
    std::fs::create_dir_all(config.storage.data_dir.join("diagnostics"))?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = AtpdCli::parse();
    let command = cli.command.clone();

    // Initialize logging
    init_logging(&cli.log_level)?;

    match command {
        AtpdCommand::Start(args) => start_daemon(cli, args),
        AtpdCommand::Stop => stop_daemon(cli),
        AtpdCommand::Status => show_status(cli),
        AtpdCommand::Reload => reload_daemon(cli),
        AtpdCommand::Init(args) => init_daemon(cli, args),
        AtpdCommand::Diagnostics => show_diagnostics(cli),
        AtpdCommand::Identity(args) => manage_identity(cli, args),
    }
}

fn init_logging(level: &str) -> Result<()> {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

    let level = level.parse()?;

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_level(true)
                .with_ansi(atpd_log_colors())
                .with_line_number(true),
        )
        .with(tracing_subscriber::filter::LevelFilter::from_level(level))
        .init();

    Ok(())
}

fn start_daemon(cli: AtpdCli, args: StartArgs) -> Result<()> {
    info!("Starting ATP daemon...");

    // Load configuration
    let mut config = load_daemon_config(&cli.config)?;

    apply_start_overrides(&mut config, args.clone());

    prepare_daemon_directories(&config)?;
    // Held until this function returns, on every path out of the daemon.
    let _pid_file = PidFileClaim::acquire(&cli.pid_file)?;

    // Initialize runtime
    let runtime = RuntimeBuilder::new()
        .worker_threads(4)
        .thread_name_prefix("atpd-worker".to_string())
        .build()?;
    let runtime_handle = runtime.handle().clone();

    info!(
        "ATP daemon starting; transfer port {} (bound during service startup)",
        config.network.bind_addr
    );
    info!("Data directory: {}", config.storage.data_dir.display());
    info!("Cache directory: {}", config.storage.cache_dir.display());
    info!(
        "Max concurrent transfers: {}",
        config.transfers.max_concurrent
    );

    // Enter the runtime and run the daemon
    runtime
        .block_on(async { run_daemon_service(config, cli.config, args, runtime_handle).await })?;

    info!("ATP daemon stopped");
    Ok(())
}

fn apply_start_overrides(config: &mut AtpdConfig, args: StartArgs) {
    if let Some(bind) = args.bind {
        config.network.bind_addr = bind;
    }
    if let Some(data_dir) = args.data_dir {
        config.storage.data_dir.clone_from(&data_dir);
        config.storage.cache_dir = data_dir.join("cache");
        config.storage.journal.journal_path = data_dir.join("journal");
        config.identity.private_key_path = init_identity_store_path(&data_dir);
    }
    if let Some(max_transfers) = args.max_transfers {
        config.transfers.max_concurrent = max_transfers;
    }
    if args.enable_relay {
        config.network.enable_relay = true;
    }
    if args.enable_mailbox {
        config.network.enable_mailbox = true;
    }
    if args.enable_quic {
        config.network.enable_quic = true;
    }
    if let Some(path) = args.quic_server_cert {
        config.network.quic.server_cert_path = Some(path);
    }
    if let Some(path) = args.quic_server_key {
        config.network.quic.server_key_path = Some(path);
    }
    if let Some(key_hex) = args.rq_auth_key_hex {
        config.network.quic.rq_auth_key_hex = Some(key_hex);
    }
    if args.rq_allow_unauthenticated_lab {
        config.network.quic.allow_unauthenticated_lab = true;
    }
    if let Some(addr) = args.diagnostics_bind {
        config.diagnostics.enable_metrics = true;
        config.diagnostics.metrics_bind = Some(addr);
    }
}

async fn run_daemon_service(
    mut config: AtpdConfig,
    config_path: PathBuf,
    start_args: StartArgs,
    runtime_handle: asupersync::runtime::RuntimeHandle,
) -> Result<()> {
    prepare_daemon_directories(&config)?;
    let identity_path = identity_store_path(&config);
    let identity = load_identity_store(&identity_path).map_err(|err| {
        cli_error(format!(
            "daemon identity is not initialized at {}; run `atpd init --new-identity --data-dir {}` first: {err}",
            identity_path.display(),
            config.storage.data_dir.display()
        ))
    })?;

    let mut app_spec = AtpdAppSpec::default_daemon(AtpdRegionId::new(1));
    if config.network.enable_relay {
        app_spec = app_spec.with_relay();
    }
    if config.network.discovery.enable_relay_discovery {
        app_spec = app_spec.with_rendezvous();
    }
    let compiled_app = app_spec.compile()?;
    for event in compiled_app.start_events() {
        if let Some(role) = event.role {
            info!(
                service = role.service_name(),
                action = %event.action,
                "starting ATP daemon child service"
            );
        }
    }

    // Initialize daemon state
    let mut daemon_state = AtpdState {
        config: config.clone(),
        runtime_handle: runtime_handle.clone(),
        start_time: Time::from_nanos(current_time_nanos_lossy()),
        peer_directory: HashMap::new(),
        active_transfers: HashMap::new(),
        inbox_messages: Vec::new(),
    };

    // Bind the REAL ATP transfer listener (br-asupersync-qk02uw). Previously the
    // daemon advertised `bind_addr` but never listened on it — only the
    // diagnostics endpoint bound a socket, so no transfer could ever arrive.
    // This spawns the genuine ATP-over-TCP accept loop, writing verified
    // transfers into the daemon's inbox.
    //
    // Fail-closed startup contract: the daemon refuses to start when the
    // transfer port cannot be bound. A transfer daemon that is not listening
    // for transfers must not run "healthy", and diagnostics must never claim a
    // bind address that no socket backs.
    // Before any listener accepts: a SIGINT/SIGTERM during startup is queued
    // for the drain below instead of killing an in-flight receive by the
    // default action and leaving its staging behind (asupersync-fas2rq).
    let transfer_stats = Arc::new(TransferStats::default());
    transfer_stats.set_limit(&config.transfers);
    let (listener_events, signal_rx) =
        install_signal_listener(Arc::clone(&transfer_stats.shutdown))?;
    // All later startup failures must retire accepted receives before the
    // runtime is dropped, including a failed QUIC or diagnostics bind.
    let mut listener_drain = ListenerDrain::new(
        Arc::clone(&transfer_stats),
        config.service.shutdown_timeout_secs,
    );
    let transfer_listener_addr = {
        use asupersync::net::TcpListener as AsupTcpListener;
        use asupersync::net::atp::transport_tcp::{TransferConfig, serve_with_limit};

        let bind_addr = config.network.bind_addr;
        let inbox_dir = config.storage.data_dir.join("inbox");
        let max_bytes = config.transfers.max_transfer_size;
        let peer_label = identity.peer_id_hex();
        let stats = Arc::clone(&transfer_stats);
        let (bind_tx, bind_rx) = mpsc::channel::<std::result::Result<SocketAddr, String>>();
        // Count the task before spawn so even an unpolled listener is drained.
        let listening = stats
            .shutdown
            .reserve()
            .supervised(listener_events.clone(), "ATP TCP transfer listener");
        let _transfer_listener = runtime_handle.spawn(async move {
            let listener_registration = listening;
            let Some(cx) = asupersync::cx::Cx::current() else {
                let _ = bind_tx.send(Err(
                    "no capability context available for the transfer listener".to_string(),
                ));
                return;
            };
            listener_registration.attach(&cx);
            if stats.shutdown.requested() {
                let _ = bind_tx.send(Err("daemon stopped before TCP listener startup".into()));
                return;
            }
            let listener = match AsupTcpListener::bind(bind_addr).await {
                Ok(listener) => listener,
                Err(err) => {
                    let _ = bind_tx.send(Err(format!("bind {bind_addr}: {err}")));
                    return;
                }
            };
            let local_addr = match listener.local_addr() {
                Ok(addr) => addr,
                Err(err) => {
                    let _ =
                        bind_tx.send(Err(format!("local_addr after binding {bind_addr}: {err}")));
                    return;
                }
            };
            let _ = bind_tx.send(Ok(local_addr));
            info!(bind_addr = %local_addr, "ATP transfer listener bound and accepting");
            let cfg = TransferConfig {
                max_transfer_bytes: max_bytes,
                ..atpd_transfer_config_defaults()
            };
            let limit = stats.limit.clone();
            let on_event = |event| stats.record_tcp_event(event);
            let result =
                serve_with_limit(&cx, listener, inbox_dir, cfg, peer_label, limit, on_event).await;
            stats.log_listener_exit("ATP transfer listener", &result);
        });

        bind_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| {
                cli_error("[ASUP-E702] ATP transfer listener did not report bind status within 10s")
            })?
            .map_err(|err| {
                cli_error(format!(
                    "[ASUP-E702] ATP transfer listener failed to bind: {err}; refusing to \
                     start a transfer daemon that cannot accept transfers"
                ))
            })?
    };
    let quic_transfer_listener_addr = if config.network.enable_quic {
        Some(spawn_quic_transfer_listener(
            &runtime_handle,
            &config,
            &identity,
            Arc::clone(&transfer_stats),
            listener_events.clone(),
        )?)
    } else {
        None
    };
    drop(listener_events);

    info!(
        peer_id = identity.peer_id_hex(),
        services = compiled_app.start_order.len(),
        quic_listener = ?quic_transfer_listener_addr,
        "ATP daemon services started"
    );
    info!(
        runtime_attached = daemon_state.runtime_attached(),
        active_transfers = daemon_state.transfer_count(),
        known_peers = daemon_state.peer_count(),
        inbox_messages = daemon_state.inbox_count(),
        "ATP daemon state initialized"
    );

    let started_at_micros = current_time_micros()?;
    let reload_count = 0u64;
    let health_snapshot = Arc::new(Mutex::new(DaemonHealthSnapshot::from_state(
        &daemon_state,
        &identity,
        &compiled_app.start_order,
        transfer_listener_addr,
        quic_transfer_listener_addr,
        started_at_micros,
        reload_count,
    )));
    let diagnostics_endpoint = if daemon_state.config.diagnostics.enable_metrics
        || daemon_state.config.diagnostics.enable_debug
    {
        match daemon_state.config.diagnostics.metrics_bind {
            Some(addr) => {
                let endpoint = start_diagnostics_endpoint(
                    addr,
                    Arc::clone(&health_snapshot),
                    Arc::clone(&transfer_stats),
                )?;
                info!(
                    bind_addr = %endpoint.local_addr,
                    "ATP daemon diagnostics endpoint started"
                );
                Some(endpoint)
            }
            None => {
                warn!("diagnostics enabled but no metrics_bind address configured");
                None
            }
        }
    } else {
        None
    };

    let mut reload_count = reload_count;
    // A reload that cannot be applied fails the daemon closed, but only after
    // its transfer listeners drain, like any other stop (br-asupersync-ks43rc).
    let mut reload_failure = None;
    loop {
        match signal_rx.recv_timeout(Duration::from_secs(
            daemon_state
                .config
                .service
                .health_check
                .interval_secs
                .max(1),
        )) {
            Ok(DaemonSignal::Reload) => {
                let loaded = load_daemon_config(&config_path).and_then(|mut reloaded| {
                    // What the command line said still goes before the file.
                    apply_start_overrides(&mut reloaded, start_args.clone());
                    prepare_daemon_directories(&reloaded)?;
                    let identity = load_identity_store(&identity_store_path(&reloaded))?;
                    Ok((reloaded, identity))
                });
                let (reloaded, reloaded_identity) = match loaded {
                    Ok(loaded) => loaded,
                    Err(error) => {
                        reload_failure = Some(error);
                        break;
                    }
                };
                if reloaded.network.bind_addr != config.network.bind_addr {
                    warn!(
                        configured = %reloaded.network.bind_addr,
                        listening = %transfer_listener_addr,
                        "bind_addr changed in reloaded config; the transfer listener keeps \
                         its current socket — restart the daemon to rebind"
                    );
                }
                if reloaded.network.enable_quic != config.network.enable_quic
                    || reloaded.network.quic.server_cert_path
                        != config.network.quic.server_cert_path
                    || reloaded.network.quic.server_key_path != config.network.quic.server_key_path
                    || reloaded.network.quic.rq_auth_key_hex != config.network.quic.rq_auth_key_hex
                    || reloaded.network.quic.allow_unauthenticated_lab
                        != config.network.quic.allow_unauthenticated_lab
                {
                    warn!(
                        listening = ?quic_transfer_listener_addr,
                        "QUIC listener configuration changed in reloaded config; restart the \
                         daemon to rebind or reconfigure the QUIC listener"
                    );
                }
                config = reloaded;
                daemon_state.config = config.clone();
                listener_drain.timeout_secs = config.service.shutdown_timeout_secs;
                transfer_stats.set_limit(&config.transfers);
                reload_count = reload_count.saturating_add(1);
                let Ok(mut snapshot) = health_snapshot.lock() else {
                    reload_failure = Some(cli_error("diagnostics snapshot mutex poisoned"));
                    break;
                };
                *snapshot = DaemonHealthSnapshot::from_state(
                    &daemon_state,
                    &reloaded_identity,
                    &compiled_app.start_order,
                    transfer_listener_addr,
                    quic_transfer_listener_addr,
                    started_at_micros,
                    reload_count,
                );
                drop(snapshot);
                info!(reload_count, "ATP daemon configuration reloaded");
            }
            Ok(DaemonSignal::Interrupt | DaemonSignal::Terminate) => {
                break;
            }
            Ok(DaemonSignal::ListenerExited(listener)) => {
                warn!(
                    listener,
                    "ATP daemon listener stopped unexpectedly; draining remaining listeners"
                );
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if daemon_state.config.service.health_check.enable {
                    info!(
                        uptime_nanos = current_time_nanos_lossy()
                            .saturating_sub(daemon_state.start_time.as_nanos()),
                        active_transfers = daemon_state.transfer_count(),
                        known_peers = daemon_state.peer_count(),
                        "ATP daemon health check"
                    );
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                warn!("daemon signal listener disconnected; stopping daemon");
                break;
            }
        }
    }

    if let Some(error) = &reload_failure {
        warn!(%error, "ATP daemon configuration reload failed; draining listeners and stopping");
    } else {
        info!("Stopping ATP daemon...");
    }
    let drained = listener_drain.finish();
    for event in compiled_app.shutdown_events() {
        match event.role {
            Some(role) => info!(
                service = role.service_name(),
                action = %event.action,
                "stopping ATP daemon child service"
            ),
            None => info!(action = %event.action, "joining ATP daemon root"),
        }
    }
    if let Some(endpoint) = diagnostics_endpoint {
        endpoint.stop();
    }
    match (reload_failure, drained) {
        (Some(reload_error), Err(drain_error)) => Err(cli_error(format!(
            "ATP daemon reload failed: {reload_error}; listener shutdown failed: {drain_error}"
        ))),
        (Some(error), Ok(())) => Err(error),
        (None, result) => result,
    }
}

fn stop_daemon(cli: AtpdCli) -> Result<()> {
    info!("Stopping ATP daemon...");

    // Check if PID file exists
    if !cli.pid_file.exists() {
        println!("ATP daemon is not running (no PID file found)");
        return Ok(());
    }

    let pid = read_pid_file(&cli.pid_file)?;
    if !pid_is_atpd(pid) {
        println!("ATP daemon is not running (stale PID file: process {pid} is not an ATP daemon)");
        if let Err(err) = std::fs::remove_file(&cli.pid_file) {
            warn!("Failed to remove stale PID file: {}", err);
        }
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::time::Instant;

        // Send SIGTERM for graceful shutdown using native libc call
        info!("Sending SIGTERM to process {}", pid);

        // SECURITY FIX: Use native libc::kill instead of external command to prevent injection
        let native_pid = native_pid(pid)?;
        let term_result = unsafe { libc::kill(native_pid, libc::SIGTERM) };

        if term_result == 0 {
            println!("Sent shutdown signal to ATP daemon (PID: {})", pid);

            // Wait out the daemon's own drain bound before escalating (ks43rc)
            let start = Instant::now();
            let timeout = stop_wait_bound(&cli.config);
            let mut forced = false;

            loop {
                // Check if process still exists using native libc call (signal 0)
                let check_result = unsafe { libc::kill(native_pid, 0) };

                if check_result != 0 {
                    // Process has stopped (kill returns -1 if process doesn't exist)
                    break;
                }

                if start.elapsed() > timeout {
                    warn!("Graceful shutdown timeout, sending SIGKILL");
                    let _ = unsafe { libc::kill(native_pid, libc::SIGKILL) };
                    forced = true;
                    break;
                }

                std::thread::sleep(Duration::from_millis(100));
            }

            // A force-killed daemon is gone only once the PID stops existing.
            let killed_at = Instant::now();
            while forced && process_is_running(pid) {
                if killed_at.elapsed() > STOP_KILL_CONFIRM {
                    return Err(cli_error(format!(
                        "ATP daemon (PID {pid}) is still running after SIGKILL"
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            // Remove PID file (a daemon that exited cleanly removed its own)
            match std::fs::remove_file(&cli.pid_file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    warn!("Failed to remove PID file: {}", e);
                }
                _ => info!("Removed PID file"),
            }

            if forced {
                // Not a clean stop: receives still in flight were killed.
                return Err(cli_error(format!(
                    "ATP daemon (PID {pid}) did not stop within {} s and was force-killed",
                    timeout.as_secs()
                )));
            }
            println!("ATP daemon stopped successfully");
        } else {
            // Check errno for specific error
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            match errno {
                libc::ESRCH => {
                    println!("Process {} not found (may have already stopped)", pid);
                    // Clean up stale PID file
                    let _ = std::fs::remove_file(&cli.pid_file);
                }
                libc::EPERM => {
                    return Err(cli_error(format!(
                        "Permission denied: cannot send signal to process {}",
                        pid
                    )));
                }
                _ => {
                    return Err(cli_error(format!(
                        "Failed to send signal to process {}: errno {}",
                        pid, errno
                    )));
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::process::Command;
        use std::time::Instant;

        if !process_is_running(pid) {
            println!("Process {} not found (may have already stopped)", pid);
            if let Err(err) = std::fs::remove_file(&cli.pid_file) {
                warn!("Failed to remove stale PID file: {}", err);
            }
            return Ok(());
        }

        info!("Stopping Windows ATP daemon process {}", pid);
        let status = Command::new("taskkill.exe")
            .arg("/PID")
            .arg(pid.to_string())
            .arg("/T")
            .status()
            .map_err(|err| cli_error(format!("failed to invoke taskkill.exe: {err}")))?;

        if !status.success() {
            return Err(cli_error(format!(
                "taskkill.exe failed to request graceful shutdown for process {pid}: {status}"
            )));
        }

        println!("Sent shutdown request to ATP daemon (PID: {})", pid);

        let start = Instant::now();
        let timeout = stop_wait_bound(&cli.config);
        while process_is_running(pid) && start.elapsed() <= timeout {
            std::thread::sleep(Duration::from_millis(100));
        }

        if process_is_running(pid) {
            warn!("Graceful Windows shutdown timeout, forcing termination");
            let force_status = Command::new("taskkill.exe")
                .arg("/PID")
                .arg(pid.to_string())
                .arg("/T")
                .arg("/F")
                .status()
                .map_err(|err| cli_error(format!("failed to invoke taskkill.exe /F: {err}")))?;
            if !force_status.success() {
                return Err(cli_error(format!(
                    "taskkill.exe /F failed for process {pid}: {force_status}"
                )));
            }
        }

        if let Err(err) = std::fs::remove_file(&cli.pid_file) {
            warn!("Failed to remove PID file: {}", err);
        } else {
            info!("Removed PID file");
        }

        println!("ATP daemon stopped successfully");
    }

    #[cfg(not(any(unix, windows)))]
    {
        println!("Daemon stop not supported on this platform");
        println!("Manual process termination required for PID: {}", pid);
    }

    Ok(())
}

fn show_status(cli: AtpdCli) -> Result<()> {
    info!("Checking ATP daemon status...");

    // Check if PID file exists
    if !cli.pid_file.exists() {
        println!("ATP daemon: STOPPED (no PID file found)");
        return Ok(());
    }

    let pid = read_pid_file(&cli.pid_file)?;

    if process_is_running(pid) && pid_is_atpd(pid) {
        println!("ATP daemon: RUNNING (PID: {})", pid);
        println!("PID file: {}", cli.pid_file.display());
        println!("Config file: {}", cli.config.display());
    } else {
        println!("ATP daemon: STOPPED (stale PID file)");
        warn!(
            "PID file exists but process {} is not a running ATP daemon",
            pid
        );
    }

    Ok(())
}

fn reload_daemon(cli: AtpdCli) -> Result<()> {
    info!("Reloading ATP daemon configuration...");

    let _config = load_daemon_config(&cli.config)?;
    if !cli.pid_file.exists() {
        return Err(cli_error(format!(
            "cannot reload ATP daemon because PID file is missing: {}",
            cli.pid_file.display()
        )));
    }
    let pid = read_pid_file(&cli.pid_file)?;
    // SIGHUP's default action terminates an unrelated process that reused the PID.
    if !pid_is_atpd(pid) {
        return Err(cli_error(format!(
            "cannot reload ATP daemon: PID file {} names process {pid}, which is not a \
             running ATP daemon",
            cli.pid_file.display()
        )));
    }

    reload_daemon_by_platform(pid, &cli.config)
}

#[cfg(unix)]
fn reload_daemon_by_platform(pid: u32, config_path: &Path) -> Result<()> {
    let native_pid = native_pid(pid)?;
    let signal_result = unsafe { libc::kill(native_pid, libc::SIGHUP) };
    if signal_result == 0 {
        println!(
            "Sent reload signal to ATP daemon (PID: {}, config: {})",
            pid,
            config_path.display()
        );
        Ok(())
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Err(cli_error(format!(
            "failed to send SIGHUP to ATP daemon process {pid}: errno {errno}"
        )))
    }
}

#[cfg(not(unix))]
fn reload_daemon_by_platform(pid: u32, _config_path: &Path) -> Result<()> {
    let _ = pid;
    Err(cli_error(
        "daemon reload by external signal is only supported on Unix platforms; on Windows, use Ctrl-Break in the daemon console",
    ))
}

fn init_daemon(_cli: AtpdCli, args: InitArgs) -> Result<()> {
    info!("Initializing ATP daemon...");

    // Create data directory structure
    std::fs::create_dir_all(&args.data_dir)?;
    std::fs::create_dir_all(args.data_dir.join("cache"))?;
    std::fs::create_dir_all(args.data_dir.join("identity"))?;
    std::fs::create_dir_all(args.data_dir.join("inbox"))?;
    std::fs::create_dir_all(args.data_dir.join("journal"))?;

    info!(
        "Created data directory structure at {}",
        args.data_dir.display()
    );

    if args.new_identity && args.copy_identity.is_some() {
        return Err(cli_error(
            "--new-identity and --copy-identity are mutually exclusive",
        ));
    }

    let store_path = init_identity_store_path(&args.data_dir);
    if args.new_identity {
        info!("Generating new daemon identity...");
        let identity = create_identity_store(&store_path)?;
        println!("Generated ATP daemon identity");
        println!("  Key store: {}", store_path.display());
        println!("  Peer ID: {}", identity.peer_id_hex());
    }

    if let Some(source_path) = args.copy_identity {
        info!("Copying identity from {}", source_path.display());
        let identity = copy_identity_store_without_overwrite(&source_path, &store_path)?;
        println!("Imported ATP daemon identity");
        println!("  Source: {}", source_path.display());
        println!("  Key store: {}", store_path.display());
        println!("  Peer ID: {}", identity.peer_id_hex());
    }

    println!("ATP daemon initialization complete");
    Ok(())
}

fn show_diagnostics(cli: AtpdCli) -> Result<()> {
    info!("Showing ATP daemon diagnostics...");

    println!("=== ATP Daemon Diagnostics ===");
    println!();

    // Daemon status
    println!("📊 Daemon Status:");
    if cli.pid_file.exists() {
        match std::fs::read_to_string(&cli.pid_file) {
            Ok(pid_content) => {
                if let Ok(pid) = pid_content.trim().parse::<u32>() {
                    if process_is_running(pid) && pid_is_atpd(pid) {
                        println!("  Status: ✅ RUNNING (PID: {})", pid);
                    } else {
                        println!("  Status: ❌ STOPPED (stale PID file)");
                    }
                } else {
                    println!("  Status: ❌ INVALID PID file");
                }
            }
            Err(_) => println!("  Status: ❌ Cannot read PID file"),
        }
    } else {
        println!("  Status: ⭕ STOPPED (no PID file)");
    }

    println!("  Config: {}", cli.config.display());
    println!("  PID file: {}", cli.pid_file.display());
    println!();

    // Configuration info
    println!("⚙️  Configuration:");
    if cli.config.exists() {
        match std::fs::read_to_string(&cli.config) {
            Ok(content) => {
                println!("  Config file: ✅ Found ({} bytes)", content.len());
                // Try to parse as TOML for validation
                match toml::from_str::<toml::Value>(&content) {
                    Ok(_) => println!("  Config syntax: ✅ Valid TOML"),
                    Err(e) => println!("  Config syntax: ❌ Invalid TOML: {}", e),
                }
            }
            Err(e) => println!("  Config file: ❌ Cannot read: {}", e),
        }
    } else {
        println!("  Config file: ⚠️  Not found (will use defaults)");
    }
    println!();

    // System info
    println!("🖥️  System Information:");
    println!("  Platform: {}", std::env::consts::OS);
    println!("  Architecture: {}", std::env::consts::ARCH);

    // Try to get hostname from environment or system
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    println!("  Hostname: {}", hostname);
    println!();

    let config = load_daemon_config(&cli.config)?;
    let identity_path = identity_store_path(&config);
    let identity_status = load_identity_store(&identity_path);
    let cache_stats = directory_stats(&config.storage.cache_dir)?;
    let journal_stats = directory_stats(&config.storage.journal.journal_path)?;
    let inbox_stats = directory_stats(&config.storage.data_dir.join("inbox"))?;
    let transfer_stats = directory_stats(&config.storage.data_dir.join("transfers"))?;

    println!("📈 Transfer State:");
    println!("  Files: {}", transfer_stats.files);
    println!("  Bytes: {}", transfer_stats.bytes);
    println!("  Max concurrent: {}", config.transfers.max_concurrent);
    println!();

    println!("🤝 Peer Identity:");
    match identity_status {
        Ok(identity) => {
            println!("  Peer ID: {}", identity.peer_id_hex());
            println!("  Key store: {}", identity_path.display());
        }
        Err(err) => {
            println!("  Status: identity unavailable: {}", err);
            println!("  Key store: {}", identity_path.display());
        }
    }
    println!();

    println!("💾 Cache Status:");
    println!("  Directory: {}", config.storage.cache_dir.display());
    println!("  Files: {}", cache_stats.files);
    println!("  Directories: {}", cache_stats.directories);
    println!("  Bytes: {}", cache_stats.bytes);
    println!("  Limit bytes: {}", config.storage.max_cache_size);
    println!();

    println!("📋 Journal Status:");
    println!(
        "  Directory: {}",
        config.storage.journal.journal_path.display()
    );
    println!("  Enabled: {}", config.storage.journal.enable);
    println!("  Files: {}", journal_stats.files);
    println!("  Bytes: {}", journal_stats.bytes);
    println!();

    println!("📥 Inbox Status:");
    println!(
        "  Directory: {}",
        config.storage.data_dir.join("inbox").display()
    );
    println!("  Files: {}", inbox_stats.files);
    println!("  Bytes: {}", inbox_stats.bytes);

    Ok(())
}

fn manage_identity(cli: AtpdCli, args: IdentityArgs) -> Result<()> {
    match args.action {
        IdentityAction::Show => {
            info!("Showing daemon identity...");

            // Load daemon configuration to find data directory
            let config = load_daemon_config(&cli.config)?;

            let private_key_file = identity_store_path(&config);
            let identity_dir = private_key_file
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let peer_id_file = peer_id_path_for_store(&private_key_file);

            println!("=== ATP Daemon Identity ===");
            println!();

            println!("📁 Identity Directory:");
            println!("  Path: {}", identity_dir.display());
            if identity_dir.exists() {
                println!("  Status: ✅ Exists");
            } else {
                println!("  Status: ❌ Not found");
                return Ok(());
            }
            println!();

            println!("🆔 Peer Identity:");
            match load_identity_store(&private_key_file) {
                Ok(identity) => {
                    println!("  Peer ID: {}", identity.peer_id_hex());
                    println!("  Fingerprint: {}", identity.fingerprint().to_hex());
                    println!("  Generation: {}", identity.generation());
                    println!("  Status: ✅ Valid key store");
                }
                Err(err) => {
                    println!("  Status: ❌ Cannot load identity: {}", err);
                }
            }
            if peer_id_file.exists() {
                match std::fs::read_to_string(&peer_id_file) {
                    Ok(peer_id) => {
                        println!("  Sidecar Peer ID: {}", peer_id.trim());
                    }
                    Err(e) => println!("  Sidecar Status: ❌ Cannot read peer ID: {}", e),
                }
            } else {
                println!("  Sidecar Status: ❌ Peer ID file not found");
            }
            println!();

            println!("🔑 Private Key:");
            if private_key_file.exists() {
                match std::fs::metadata(&private_key_file) {
                    Ok(metadata) => {
                        println!("  Status: ✅ Present ({} bytes)", metadata.len());

                        // Check file permissions on Unix
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let perms = metadata.permissions();
                            let mode = perms.mode() & 0o777;
                            if mode == 0o600 {
                                println!("  Permissions: ✅ Secure (600)");
                            } else {
                                println!(
                                    "  Permissions: ⚠️  Insecure ({:o}) - should be 600",
                                    mode
                                );
                            }
                        }
                    }
                    Err(e) => println!("  Status: ❌ Cannot access: {}", e),
                }
            } else {
                println!("  Status: ❌ Private key file not found");
            }
            println!();

            if !peer_id_file.exists() || !private_key_file.exists() {
                println!("💡 To generate a new identity, run:");
                println!("   atpd identity generate");
            }
        }
        IdentityAction::Generate => {
            info!("Generating new daemon identity...");
            let config = load_daemon_config(&cli.config)?;
            let store_path = identity_store_path(&config);
            let identity = create_identity_store(&store_path)?;
            println!("Generated ATP daemon identity");
            println!("  Key store: {}", store_path.display());
            println!("  Peer ID: {}", identity.peer_id_hex());
        }
        IdentityAction::Import { path } => {
            info!("Importing identity from {}", path.display());
            let config = load_daemon_config(&cli.config)?;
            let store_path = identity_store_path(&config);
            let identity = copy_identity_store_without_overwrite(&path, &store_path)?;
            println!("Imported ATP daemon identity");
            println!("  Source: {}", path.display());
            println!("  Key store: {}", store_path.display());
            println!("  Peer ID: {}", identity.peer_id_hex());
        }
        IdentityAction::Export { path } => {
            info!("Exporting identity to {}", path.display());
            let config = load_daemon_config(&cli.config)?;
            let store_path = identity_store_path(&config);
            let identity = export_identity_store_without_overwrite(&store_path, &path)?;
            println!("Exported ATP daemon identity");
            println!("  Source: {}", store_path.display());
            println!("  Destination: {}", path.display());
            println!("  Peer ID: {}", identity.peer_id_hex());
        }
    }
    Ok(())
}

/// The metadata the daemon's receivers accept: the policy `atp receive` uses,
/// portable defaults plus timestamps. `MetadataPolicy::default()` denies
/// timestamps, so the daemon refused every manifest `atp send` produces
/// ("timestamps are denied by receiver metadata policy", br-asupersync-t1a9cf).
// Defined after main's body so the unsafe-ledger line pins above stay put.
fn atpd_receive_metadata_policy() -> asupersync::atp::object::MetadataPolicy {
    asupersync::atp::object::MetadataPolicy {
        preserve_timestamps: true,
        ..asupersync::atp::object::MetadataPolicy::default()
    }
}

fn atpd_transfer_config_defaults() -> asupersync::net::atp::transport_tcp::TransferConfig {
    asupersync::net::atp::transport_tcp::TransferConfig {
        metadata_policy: atpd_receive_metadata_policy(),
        ..asupersync::net::atp::transport_tcp::TransferConfig::default()
    }
}

/// Color the daemon's log only on a terminal, and never under NO_COLOR, as the
/// CLI does (src/cli/output.rs). Escape codes in a pipe or a log file break
/// line-oriented readers (br-asupersync-prcxmw).
fn atpd_log_colors() -> bool {
    use std::io::IsTerminal;

    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

#[cfg(feature = "tls")]
fn atpd_quic_config_defaults() -> asupersync::net::atp::transport_quic::QuicConfig {
    asupersync::net::atp::transport_quic::QuicConfig {
        metadata_policy: atpd_receive_metadata_policy(),
        ..asupersync::net::atp::transport_quic::QuicConfig::default()
    }
}

// ─── Stopping the transfer listeners (br-asupersync-vlf155) ───────────────────
//
// Defined after main's body so the unsafe-ledger line pins above stay put.

/// Ends the process by `signal`'s default action.
///
/// A second SIGINT or SIGTERM stops waiting for the listener drain, as does one
/// that arrives after the daemon stopped reading signals: the signal is not
/// swallowed (br-asupersync-vlf155).
#[cfg(unix)]
fn end_by_default_signal_action(signal: i32) -> ! {
    let _ = signal_hook::low_level::emulate_default_handler(signal);
    std::process::exit(128 + signal)
}

/// Extra time `atpd stop` allows beyond the daemon's drain bound.
const STOP_WAIT_MARGIN_SECS: u64 = 5;

/// How long `atpd stop` waits for a force-killed daemon to disappear.
#[cfg(unix)]
const STOP_KILL_CONFIRM: Duration = Duration::from_secs(5);

/// Read and write bound for one diagnostics connection.
const DIAGNOSTICS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long `atpd stop` waits for the daemon to exit before forcing it.
///
/// On SIGTERM the daemon drains its listeners for up to
/// `service.shutdown_timeout_secs` (br-asupersync-vlf155), so the stop command
/// waits that long plus [`STOP_WAIT_MARGIN_SECS`]. A fixed 10 s wait killed a
/// slower drain mid-way (br-asupersync-ks43rc). An unreadable config falls back
/// to the default drain bound.
fn stop_wait_bound(config_path: &PathBuf) -> Duration {
    let drain_secs = load_daemon_config(config_path).map_or_else(
        |_| AtpdConfig::default().service.shutdown_timeout_secs,
        |config| config.service.shutdown_timeout_secs,
    );
    Duration::from_secs(drain_secs.max(1).saturating_add(STOP_WAIT_MARGIN_SECS))
}

/// The part of the stop bound in which running transfers may go on.
///
/// The rest is kept for the receives that have to be aborted: they remove their
/// staging directories, which can take a while on a slow disk. It is a third of
/// the bound, but at least two and at most ten seconds.
fn transfer_grace(bound: Duration) -> Duration {
    let cleanup = (bound / 3).clamp(Duration::from_secs(2), Duration::from_secs(10));
    bound.saturating_sub(cleanup)
}

/// Stops the daemon's transfer listeners and lets them drain.
///
/// Each listener reserves its live slot before spawn and attaches its context
/// when it starts. The first SIGINT or SIGTERM ends the daemon's main loop,
/// which then requests the stop and closes the shared [`TransferLimit`]. The
/// listeners take no new transfer, and each returns when its running ones have
/// ended. For those that are still running after [`transfer_grace`], every
/// attached context is cancelled: the listeners abort and drain them (their
/// staging directories are removed and each failure is reported). The daemon
/// waits for every reserved listener to return before it exits, instead of
/// dropping in-flight receives with the runtime (br-asupersync-vlf155).
///
/// [`TransferLimit`]: asupersync::net::atp::transport_common::TransferLimit
#[derive(Default)]
struct ListenerShutdown {
    state: Mutex<ListenerShutdownState>,
    returned: std::sync::Condvar,
}

#[derive(Default)]
struct ListenerShutdownState {
    contexts: Vec<asupersync::cx::Cx>,
    live: usize,
    requested: bool,
    /// Whether the attached contexts were cancelled. A stop that lets the
    /// running transfers finish is only `requested`.
    cancelled: bool,
    /// The first supervised listener to return before shutdown was requested.
    /// This survives a concurrent signal or reload failure until the drain ends.
    failed_listener: Option<&'static str>,
    /// Receives that the stop aborted.
    ///
    /// They are the receives reported as failed after the contexts were cancelled.
    aborted: u64,
}

impl std::fmt::Debug for ListenerShutdown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (live, requested, aborted) = {
            let state = self.lock();
            (state.live, state.requested, state.aborted)
        };
        formatter
            .debug_struct("ListenerShutdown")
            .field("live", &live)
            .field("requested", &requested)
            .field("aborted", &aborted)
            .finish_non_exhaustive()
    }
}

impl ListenerShutdown {
    /// Counts a listener before it is submitted to the runtime.
    ///
    /// The owned guard retires the slot even when the runtime drops the future
    /// without polling it. Drain cannot mistake queued work for quiescence.
    #[must_use = "the listener counts as running only while the guard lives"]
    fn reserve(self: &Arc<Self>) -> ListenerAttached {
        self.lock().live += 1;
        ListenerAttached {
            shutdown: Arc::clone(self),
            exit_notification: None,
        }
    }

    fn requested(&self) -> bool {
        self.lock().requested
    }

    fn failed_listener(&self) -> Option<&'static str> {
        self.lock().failed_listener
    }

    /// From now on a listener may return, and a second signal ends the process.
    fn request(&self) {
        self.lock().requested = true;
    }

    /// Cancels every attached listener context.
    fn cancel(&self) {
        let contexts = {
            let mut state = self.lock();
            state.requested = true;
            state.cancelled = true;
            state.contexts.clone()
        };
        for cx in &contexts {
            cancel_listener(cx);
        }
    }

    /// Counts a failed receive as aborted when the contexts were already cancelled.
    fn note_failure(&self) {
        let mut state = self.lock();
        if state.cancelled {
            state.aborted += 1;
        }
    }

    fn aborted(&self) -> u64 {
        self.lock().aborted
    }

    /// Waits up to `bound` for every reserved listener to return.
    fn wait_until_returned(&self, bound: Duration) -> bool {
        let state = self.lock();
        let (state, _) = self
            .returned
            .wait_timeout_while(state, bound, |state| state.live > 0)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.live == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ListenerShutdownState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Counts a listener task as running until it returns.
struct ListenerAttached {
    shutdown: Arc<ListenerShutdown>,
    exit_notification: Option<(mpsc::Sender<DaemonSignal>, &'static str)>,
}

impl ListenerAttached {
    /// Wake the service loop if this listener returns or unwinds unexpectedly.
    /// Per-transfer errors do not retire this guard, so they remain recoverable.
    fn supervised(mut self, sender: mpsc::Sender<DaemonSignal>, listener: &'static str) -> Self {
        self.exit_notification = Some((sender, listener));
        self
    }

    /// Registers the running task's context without admitting another slot.
    fn attach(&self, cx: &asupersync::cx::Cx) {
        let requested = {
            let mut state = self.shutdown.lock();
            state.contexts.push(cx.clone());
            state.requested
        };
        if requested {
            cancel_listener(cx);
        }
    }
}

impl Drop for ListenerAttached {
    fn drop(&mut self) {
        let failed = {
            let mut state = self.shutdown.lock();
            state.live = state.live.saturating_sub(1);
            if !state.requested
                && let Some((_, listener)) = &self.exit_notification
            {
                state.failed_listener.get_or_insert(*listener);
                true
            } else {
                false
            }
        };
        self.shutdown.returned.notify_all();
        if failed && let Some((sender, listener)) = &self.exit_notification {
            let _ = sender.send(DaemonSignal::ListenerExited(listener));
        }
    }
}

/// Keeps listener cleanup armed across every fallible startup step.
///
/// Normal shutdown reports a drain error to its caller. An earlier startup
/// error keeps its identity while this guard reports any additional drain
/// failure, and both paths use the same bounded cleanup exactly once.
struct ListenerDrain {
    stats: Arc<TransferStats>,
    timeout_secs: u64,
    armed: bool,
}

impl ListenerDrain {
    fn new(stats: Arc<TransferStats>, timeout_secs: u64) -> Self {
        Self {
            stats,
            timeout_secs,
            armed: true,
        }
    }

    fn finish(&mut self) -> Result<()> {
        self.armed = false;
        self.stats.stop_and_drain(self.timeout_secs)
    }
}

impl Drop for ListenerDrain {
    fn drop(&mut self) {
        if self.armed {
            warn!("ATP daemon service exited before normal shutdown; draining listeners");
            if let Err(error) = self.finish() {
                warn!(%error, "ATP daemon listener cleanup failed during service exit");
            }
        }
    }
}

fn cancel_listener(cx: &asupersync::cx::Cx) {
    cx.cancel_with(
        asupersync::types::CancelKind::User,
        Some("atpd stop requested (SIGINT or SIGTERM)"),
    );
}

impl TransferStats {
    /// Records and logs a failed receive as `{context}: {error}`.
    ///
    /// A failure reported after the stop has cancelled the listeners is a receive
    /// that it aborted, and it is also counted as one.
    fn record_failed_receive(&self, context: &str, error: &impl std::fmt::Display) {
        self.record_failed();
        self.shutdown.note_failure();
        warn!("{context}: {error}");
    }

    /// Counts and logs what the TCP listener reports.
    fn record_tcp_event(&self, event: asupersync::net::atp::transport_tcp::TcpListenEvent) {
        use asupersync::net::atp::transport_tcp::{ReceiveOutcome, TcpListenEvent};

        match event {
            TcpListenEvent::Refused { peer, reason } => {
                self.refused.fetch_add(1, Ordering::Relaxed);
                let running = self.limit.running();
                warn!(address = %peer, running, "ATP transfer refused: {reason}");
            }
            TcpListenEvent::Finished { peer, result } => {
                match result.and_then(ReceiveOutcome::into_result) {
                    Ok(report) => {
                        self.record_committed(report.bytes_received);
                        info!(
                            address = %peer,
                            transfer_id = %report.transfer_id,
                            bytes = report.bytes_received,
                            files = report.files,
                            "ATP transfer committed to inbox"
                        );
                    }
                    Err(error) => {
                        let error = format!("{error} (from {peer})");
                        self.record_failed_receive("ATP transfer failed", &error);
                    }
                }
            }
            TcpListenEvent::Failed(error) => {
                self.record_failed_receive("ATP transfer failed", &error);
            }
            _ => {}
        }
    }

    /// Counts and logs what the QUIC listener reports.
    #[cfg(feature = "tls")]
    fn record_quic_event(
        &self,
        event: asupersync::net::atp::transport_quic::listener::QuicListenEvent,
    ) {
        use asupersync::net::atp::transport_quic::QuicReceiveOutcome;
        use asupersync::net::atp::transport_quic::listener::QuicListenEvent;

        match event {
            QuicListenEvent::Listening(address) => {
                *self.quic_socket_lost() = None;
                info!(bind_addr = %address, "ATP QUIC transfer listener bound and accepting");
            }
            QuicListenEvent::SocketLost(error) => {
                warn!("ATP QUIC transfer listener lost its socket and binds it again: {error}");
                *self.quic_socket_lost() = Some(error);
            }
            QuicListenEvent::Refused { client, reason } => {
                self.refused.fetch_add(1, Ordering::Relaxed);
                warn!(
                    address = %client.address,
                    connection_id = ?client.connection_id,
                    running = self.limit.running(),
                    "ATP QUIC transfer refused: {reason}"
                );
            }
            QuicListenEvent::Finished { client, result } => {
                match result.and_then(QuicReceiveOutcome::into_result) {
                    Ok(report) => {
                        self.record_committed(report.bytes_received);
                        info!(
                            address = %client.address,
                            connection_id = ?client.connection_id,
                            transfer_id = %report.transfer_id,
                            bytes = report.bytes_received,
                            files = report.files,
                            "ATP QUIC transfer committed to inbox"
                        );
                    }
                    Err(error) => {
                        let (address, id) = (client.address, client.connection_id);
                        let context = format!("ATP QUIC transfer failed ({address}, {id:?})");
                        self.record_failed_receive(&context, &error);
                    }
                }
            }
            _ => {}
        }
    }

    /// Logs how a listener task ended: drained on the stop request, or failed.
    fn log_listener_exit(
        &self,
        listener: &str,
        result: &std::result::Result<(), impl std::fmt::Display>,
    ) {
        match result {
            Ok(()) if self.shutdown.requested() => info!("{listener} drained and stopped"),
            Ok(()) => warn!("{listener} stopped without a stop request"),
            Err(err) => warn!("{listener} stopped: {err}"),
        }
    }

    /// Waits for the listeners to return while transfers are running, but not longer than `grace`
    /// from `started`. Returns whether they have.
    ///
    /// Without a running transfer a listener returns at once. One that has not done so a second
    /// later is busy with something else, such as binding a lost socket again.
    fn wait_for_transfers(&self, started: std::time::Instant, grace: Duration) -> bool {
        loop {
            let left = grace.saturating_sub(started.elapsed());
            let idle = self.limit.running() == 0;
            let step = Duration::from_millis(if idle { 1000 } else { 100 });
            if self.shutdown.wait_until_returned(left.min(step)) {
                return true;
            }
            if idle || left.is_zero() {
                return false;
            }
        }
    }

    /// Stops the transfer listeners and waits for their in-flight receives.
    ///
    /// Waits up to `timeout_secs` (`service.shutdown_timeout_secs`, at least one
    /// second), then logs the final transfer counts. Running transfers may go on
    /// for [`transfer_grace`] of that time and are aborted then. A drain that does
    /// not end in time is an error: the runtime teardown that follows would drop
    /// the receives still in flight.
    fn stop_and_drain(&self, timeout_secs: u64) -> Result<()> {
        let bound = Duration::from_secs(timeout_secs.max(1));
        let started = std::time::Instant::now();
        self.shutdown.request();
        self.limit.close();
        let (grace, running) = (transfer_grace(bound), self.limit.running());
        if running > 0 && !grace.is_zero() {
            info!(
                running,
                "ATP daemon takes no more transfers; the running ones have {}s to finish, and a \
                 second signal ends the daemon at once",
                grace.as_secs()
            );
        }
        let mut returned = self.wait_for_transfers(started, grace);
        if !returned {
            let running = self.limit.running();
            if running > 0 {
                warn!(
                    running,
                    "ATP daemon aborts the transfers that are still running"
                );
            }
            self.shutdown.cancel();
            let rest = bound.saturating_sub(started.elapsed());
            returned = self.shutdown.wait_until_returned(rest);
        }
        let committed = self.committed.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let aborted = self.shutdown.aborted();
        if !returned {
            warn!(
                transfers_committed = committed,
                transfers_failed = failed,
                aborted_receives = aborted,
                "ATP transfer listeners did not drain within {}s",
                bound.as_secs()
            );
            return Err(cli_error(format!(
                "ATP transfer listeners did not drain within {}s of the stop request",
                bound.as_secs()
            )));
        }
        info!(
            transfers_committed = committed,
            transfers_failed = failed,
            aborted_receives = aborted,
            "ATP transfer listeners drained"
        );
        if let Some(listener) = self.shutdown.failed_listener() {
            return Err(cli_error(format!(
                "{listener} stopped without a shutdown request; ATP daemon cannot continue serving"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_waits_out_the_configured_drain_bound_before_forcing() {
        let directory = tempfile::tempdir().expect("stop-bound test directory");

        // A daemon configured to drain for 45 s is given 45 s + margin, not
        // the old fixed 10 s (br-asupersync-ks43rc).
        let mut config = AtpdConfig::default();
        config.service.shutdown_timeout_secs = 45;
        let configured = directory.path().join("atpd.toml");
        std::fs::write(&configured, toml::to_string_pretty(&config).unwrap()).unwrap();
        assert_eq!(
            stop_wait_bound(&configured),
            Duration::from_secs(45 + STOP_WAIT_MARGIN_SECS)
        );

        // A zero drain bound still gets at least one second plus the margin.
        config.service.shutdown_timeout_secs = 0;
        std::fs::write(&configured, toml::to_string_pretty(&config).unwrap()).unwrap();
        assert_eq!(
            stop_wait_bound(&configured),
            Duration::from_secs(1 + STOP_WAIT_MARGIN_SECS)
        );

        // A missing or unreadable config falls back to the default drain bound.
        let default_bound = Duration::from_secs(
            AtpdConfig::default().service.shutdown_timeout_secs + STOP_WAIT_MARGIN_SECS,
        );
        assert_eq!(
            stop_wait_bound(&directory.path().join("absent.toml")),
            default_bound
        );
        let garbled = directory.path().join("garbled.toml");
        std::fs::write(&garbled, "service = [not toml").unwrap();
        assert_eq!(stop_wait_bound(&garbled), default_bound);
        assert!(default_bound > Duration::from_secs(10));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn pem_file_loaders_preserve_chain_and_first_key_selection() {
        let directory = tempfile::tempdir().expect("PEM test directory");
        let cert_path = directory.path().join("chain.pem");
        let key_path = directory.path().join("key.pem");
        let cert = include_bytes!("../../tests/fixtures/tls/server.crt");
        std::fs::write(
            &cert_path,
            [cert.as_slice(), b"\n", cert.as_slice()].concat(),
        )
        .unwrap();
        let chain = load_atpd_cert_chain(&cert_path).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], chain[1]);

        let first = b"-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n";
        let second = b"-----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n";
        std::fs::write(&key_path, [first.as_slice(), second.as_slice()].concat()).unwrap();
        let key = load_atpd_private_key(&key_path).unwrap();
        assert!(matches!(key, rustls::pki_types::PrivateKeyDer::Pkcs1(_)));
        assert_eq!(key.secret_der(), &[1, 2, 3]);

        std::fs::write(&key_path, cert).unwrap();
        assert!(
            load_atpd_private_key(&key_path)
                .unwrap_err()
                .to_string()
                .contains("no private key")
        );
        let malformed = b"-----BEGIN PRIVATE KEY-----\n!invalid!\n-----END PRIVATE KEY-----\n";
        std::fs::write(&key_path, malformed).unwrap();
        assert!(
            load_atpd_private_key(&key_path)
                .unwrap_err()
                .to_string()
                .contains("parse key")
        );
        std::fs::write(&cert_path, malformed).unwrap();
        assert!(
            load_atpd_cert_chain(&cert_path)
                .unwrap_err()
                .to_string()
                .contains("parse certs")
        );
    }

    #[cfg(feature = "tls")]
    #[test]
    fn pem_file_loaders_preserve_legacy_error_messages() {
        let directory = tempfile::tempdir().expect("PEM error test directory");
        let path = directory.path().join("invalid.pem");
        let cases: &[(&[u8], &str)] = &[
            (
                b"-----BEGIN PRIVATE KEY-----\nAQID\n",
                "section end \"PRIVATE KEY\" missing",
            ),
            (
                b"-----BEGIN \xff\n",
                "illegal section start: \"-----BEGIN \u{fffd}\\n\"",
            ),
            (
                b"-----BEGIN PRIVATE KEY----\r\n",
                "illegal section start: \"-----BEGIN PRIVATE KEY----\\r\"",
            ),
            (
                b"-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n",
                "InvalidCharacter(33)",
            ),
        ];
        for &(pem, expected) in cases {
            std::fs::write(&path, pem).unwrap();
            assert_eq!(
                load_atpd_private_key(&path).unwrap_err().to_string(),
                format!("parse key in {}: {expected}", path.display())
            );
            assert_eq!(
                load_atpd_cert_chain(&path).unwrap_err().to_string(),
                format!("parse certs in {}: {expected}", path.display())
            );
        }
    }

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn empty_start_args() -> StartArgs {
        StartArgs {
            bind: None,
            data_dir: None,
            max_transfers: None,
            enable_relay: false,
            enable_mailbox: false,
            enable_quic: false,
            quic_server_cert: None,
            quic_server_key: None,
            rq_auth_key_hex: None,
            rq_allow_unauthenticated_lab: false,
            diagnostics_bind: None,
        }
    }

    fn canonical_config_fixture() -> AtpdConfig {
        AtpdConfig {
            identity: IdentityConfig {
                peer_id: "peer-test".to_owned(),
                private_key_path: PathBuf::from("/srv/atpd/identity.key"),
                device_name: "node".to_owned(),
                team_memberships: vec!["alpha".to_owned(), "beta".to_owned()],
            },
            network: NetworkConfig {
                bind_addr: loopback(8472),
                enable_quic: true,
                quic: QuicDaemonConfig {
                    server_cert_path: Some(PathBuf::from("/srv/atpd/server.pem")),
                    server_key_path: Some(PathBuf::from("/srv/atpd/server.key")),
                    rq_auth_key_hex: None,
                    allow_unauthenticated_lab: false,
                },
                enable_relay: true,
                enable_mailbox: false,
                discovery: DiscoveryConfig {
                    enable_local: true,
                    enable_relay_discovery: true,
                    relay_servers: vec!["relay.example:443".to_owned()],
                    bootstrap_peers: vec!["peer-a".to_owned()],
                },
            },
            storage: StorageConfig {
                data_dir: PathBuf::from("/srv/atpd/data"),
                cache_dir: PathBuf::from("/srv/atpd/cache"),
                max_cache_size: 1024,
                cache_retention_secs: 60,
                journal: JournalConfig {
                    enable: true,
                    journal_path: PathBuf::from("/srv/atpd/journal"),
                    max_journal_size: 512,
                    rotation_policy: "daily".to_owned(),
                },
            },
            transfers: TransferConfig {
                max_concurrent: 2,
                default_timeout_secs: 30,
                max_transfer_size: 4096,
                enable_bandwidth_limit: true,
                bandwidth_limit_bps: Some(2048),
            },
            service: ServiceConfig {
                auto_start: true,
                restart_policy: RestartPolicy::OnFailure,
                health_check: HealthCheckConfig {
                    enable: true,
                    interval_secs: 5,
                    timeout_secs: 2,
                    failure_threshold: 3,
                },
                shutdown_timeout_secs: 10,
            },
            diagnostics: DiagnosticsConfig {
                enable_metrics: true,
                metrics_bind: Some(loopback(8473)),
                enable_debug: false,
                logging: LoggingConfig {
                    level: "info".to_owned(),
                    format: "json".to_owned(),
                    file_path: Some(PathBuf::from("/var/log/atpd.log")),
                    rotation: Some(LogRotationConfig {
                        max_size: 100,
                        keep_files: 2,
                        frequency: "daily".to_owned(),
                    }),
                },
            },
        }
    }

    #[test]
    fn atpd_toml_and_json_share_one_model_and_exact_golden() {
        let config = canonical_config_fixture();
        let toml = toml::to_string_pretty(&config).expect("atpd TOML fixture");
        let from_toml: AtpdConfig = toml::from_str(&toml).expect("atpd TOML round trip");
        let canonical = from_toml
            .to_redacted_canonical_json()
            .expect("canonical atpd JSON");

        assert_eq!(
            canonical,
            r#"{"config":{"diagnostics":{"enable_debug":false,"enable_metrics":true,"logging":{"file_path":"/var/log/atpd.log","format":"json","level":"info","rotation":{"frequency":"daily","keep_files":2,"max_size":100}},"metrics_bind":"127.0.0.1:8473"},"identity":{"device_name":"node","peer_id":"peer-test","private_key_path":"/srv/atpd/identity.key","team_memberships":["alpha","beta"]},"network":{"bind_addr":"127.0.0.1:8472","discovery":{"bootstrap_peers":["peer-a"],"enable_local":true,"enable_relay_discovery":true,"relay_servers":["relay.example:443"]},"enable_mailbox":false,"enable_quic":true,"enable_relay":true,"quic":{"allow_unauthenticated_lab":false,"rq_auth_key_hex":null,"server_cert_path":"/srv/atpd/server.pem","server_key_path":"/srv/atpd/server.key"}},"service":{"auto_start":true,"health_check":{"enable":true,"failure_threshold":3,"interval_secs":5,"timeout_secs":2},"restart_policy":"OnFailure","shutdown_timeout_secs":10},"storage":{"cache_dir":"/srv/atpd/cache","cache_retention_secs":60,"data_dir":"/srv/atpd/data","journal":{"enable":true,"journal_path":"/srv/atpd/journal","max_journal_size":512,"rotation_policy":"daily"},"max_cache_size":1024},"transfers":{"bandwidth_limit_bps":2048,"default_timeout_secs":30,"enable_bandwidth_limit":true,"max_concurrent":2,"max_transfer_size":4096}},"schema_version":1}"#
        );
        assert_eq!(AtpdConfig::from_json(&canonical).unwrap(), config);
    }

    #[test]
    fn atpd_json_schema_unknown_and_required_field_rules_are_additive() {
        let canonical = canonical_config_fixture()
            .to_redacted_canonical_json()
            .expect("canonical atpd JSON");
        let without_version = canonical.replacen(",\"schema_version\":1}", "}", 1);
        assert_eq!(
            AtpdConfig::from_json(&without_version).expect("missing outer schema migrates to v1"),
            canonical_config_fixture()
        );

        let with_unknown = canonical.replacen(
            "\"diagnostics\":",
            "\"future_atpd_field\":true,\"diagnostics\":",
            1,
        );
        assert_eq!(
            AtpdConfig::from_json(&with_unknown).expect("unknown fields remain tolerated"),
            canonical_config_fixture()
        );
        assert!(AtpdConfig::from_json(r#"{"config":{}}"#).is_err());
        let unsupported = canonical.replacen(",\"schema_version\":1}", ",\"schema_version\":2}", 1);
        assert!(
            AtpdConfig::from_json(&unsupported)
                .unwrap_err()
                .to_string()
                .contains("schema version 2")
        );
    }

    #[test]
    fn atpd_secret_is_redacted_from_debug_serde_and_canonical_output() {
        const RAW_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let mut config = canonical_config_fixture();
        config.network.quic.rq_auth_key_hex = Some(RAW_KEY.to_owned());

        let debug = format!("{config:?}");
        assert!(!debug.contains(RAW_KEY));
        assert!(debug.contains(ATPD_REDACTED_RQ_AUTH_KEY));

        let direct_json = serde_json::to_string(&config).expect("direct JSON serialization");
        assert!(!direct_json.contains(RAW_KEY));
        assert!(direct_json.contains(ATPD_REDACTED_RQ_AUTH_KEY));

        let canonical = config
            .to_redacted_canonical_json()
            .expect("redacted canonical JSON");
        assert!(!canonical.contains(RAW_KEY));
        assert!(canonical.contains(ATPD_REDACTED_RQ_AUTH_KEY));
        assert!(
            AtpdConfig::from_json(&canonical)
                .unwrap_err()
                .to_string()
                .contains("redacted")
        );

        let raw_json = canonical_config_fixture()
            .to_redacted_canonical_json()
            .unwrap()
            .replacen(
                "\"rq_auth_key_hex\":null",
                &format!("\"rq_auth_key_hex\":\"{RAW_KEY}\""),
                1,
            );
        let loaded = AtpdConfig::from_json(&raw_json).expect("raw secret JSON input");
        assert_eq!(
            loaded.network.quic.rq_auth_key_hex.as_deref(),
            Some(RAW_KEY)
        );
    }

    #[test]
    fn atpd_loader_selects_json_additively_and_retains_toml() {
        let directory = tempfile::tempdir().expect("temporary config directory");
        let config = canonical_config_fixture();

        let json_path = directory.path().join("atpd.json");
        std::fs::write(&json_path, config.to_redacted_canonical_json().unwrap())
            .expect("write JSON fixture");
        assert_eq!(load_daemon_config(&json_path).unwrap(), config);

        let toml_path = directory.path().join("atpd.toml");
        std::fs::write(&toml_path, toml::to_string_pretty(&config).unwrap())
            .expect("write TOML fixture");
        assert_eq!(load_daemon_config(&toml_path).unwrap(), config);
    }

    #[test]
    fn start_rejects_invalid_or_missing_custom_config_before_creating_state() {
        let directory = tempfile::tempdir().expect("startup config directory");
        for (name, contents) in [
            ("broken.toml", Some("service = [not toml")),
            ("broken.json", Some("{not json")),
            ("absent.toml", None),
        ] {
            let config_path = directory.path().join(name);
            if let Some(contents) = contents {
                std::fs::write(&config_path, contents).expect("write invalid config");
            }
            let data_dir = directory.path().join(format!("{name}-data"));
            let pid_file = directory.path().join(format!("{name}.pid"));
            let cli = AtpdCli::try_parse_from([
                std::ffi::OsString::from("atpd"),
                std::ffi::OsString::from("--config"),
                config_path.into_os_string(),
                std::ffi::OsString::from("--pid-file"),
                pid_file.as_os_str().to_owned(),
                std::ffi::OsString::from("start"),
                std::ffi::OsString::from("--data-dir"),
                data_dir.as_os_str().to_owned(),
            ])
            .expect("parse daemon start command");
            let AtpdCommand::Start(args) = cli.command.clone() else {
                panic!("expected a start command");
            };

            let error = start_daemon(cli, args).expect_err("bad config must fail closed");
            assert!(
                !data_dir.exists(),
                "{name} must fail before preparing storage, got {error}"
            );
            assert!(!pid_file.exists(), "{name} must not claim a daemon PID");
        }
    }

    #[cfg(unix)]
    #[test]
    fn atpd_canonical_paths_require_utf8_without_normalizing() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut config = canonical_config_fixture();
        config.storage.data_dir = PathBuf::from(OsString::from_vec(vec![0xff]));
        let error = config
            .to_redacted_canonical_json()
            .expect_err("non-UTF-8 path cannot be represented losslessly in JSON");
        assert!(
            error
                .to_string()
                .contains("storage.data_dir must be valid UTF-8")
        );
    }

    #[test]
    fn quic_listener_is_an_explicit_daemon_capability() {
        let config = AtpdConfig::default();

        assert!(
            !config.network.enable_quic,
            "atpd must not claim a QUIC listener unless it was explicitly enabled"
        );
        assert!(config.network.quic.server_cert_path.is_none());
        assert!(config.network.quic.server_key_path.is_none());
        assert!(config.network.quic.rq_auth_key_hex.is_none());
        assert!(!config.network.quic.allow_unauthenticated_lab);
    }

    #[test]
    fn start_overrides_preserve_configured_quic_listener_when_flags_absent() {
        let mut config = AtpdConfig::default();
        config.network.bind_addr = loopback(9443);
        config.network.enable_relay = true;
        config.network.enable_mailbox = true;
        config.network.enable_quic = true;
        config.network.quic.server_cert_path = Some(PathBuf::from("/etc/atpd/quic/server.pem"));
        config.network.quic.server_key_path = Some(PathBuf::from("/etc/atpd/quic/server.key"));
        config.network.quic.rq_auth_key_hex =
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string());
        config.storage.data_dir = PathBuf::from("/srv/atpd/data");
        config.storage.cache_dir = PathBuf::from("/srv/atpd/data/cache");
        config.storage.journal.journal_path = PathBuf::from("/srv/atpd/data/journal");
        config.identity.private_key_path = PathBuf::from("/srv/atpd/data/identity/peer.key");
        config.transfers.max_concurrent = 64;
        config.diagnostics.metrics_bind = Some(loopback(9444));

        apply_start_overrides(&mut config, empty_start_args());

        assert_eq!(config.network.bind_addr, loopback(9443));
        assert!(config.network.enable_relay);
        assert!(config.network.enable_mailbox);
        assert!(config.network.enable_quic);
        assert_eq!(
            config.network.quic.server_cert_path.as_deref(),
            Some(Path::new("/etc/atpd/quic/server.pem"))
        );
        assert_eq!(
            config.network.quic.server_key_path.as_deref(),
            Some(Path::new("/etc/atpd/quic/server.key"))
        );
        assert_eq!(config.storage.data_dir, PathBuf::from("/srv/atpd/data"));
        assert_eq!(config.transfers.max_concurrent, 64);
        assert_eq!(config.diagnostics.metrics_bind, Some(loopback(9444)));
    }

    #[test]
    fn start_overrides_apply_explicit_quic_listener_flags() {
        let mut config = AtpdConfig::default();
        let mut args = empty_start_args();
        args.bind = Some(loopback(0));
        args.data_dir = Some(PathBuf::from("/tmp/atpd-cli-data"));
        args.max_transfers = Some(8);
        args.enable_relay = true;
        args.enable_mailbox = true;
        args.enable_quic = true;
        args.quic_server_cert = Some(PathBuf::from("/tmp/atpd-cli-data/quic/server.pem"));
        args.quic_server_key = Some(PathBuf::from("/tmp/atpd-cli-data/quic/server.key"));
        args.rq_auth_key_hex =
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string());
        args.diagnostics_bind = Some(loopback(0));

        apply_start_overrides(&mut config, args);

        assert_eq!(config.network.bind_addr, loopback(0));
        assert!(config.network.enable_relay);
        assert!(config.network.enable_mailbox);
        assert!(config.network.enable_quic);
        assert_eq!(
            config.network.quic.server_cert_path.as_deref(),
            Some(Path::new("/tmp/atpd-cli-data/quic/server.pem"))
        );
        assert_eq!(
            config.network.quic.server_key_path.as_deref(),
            Some(Path::new("/tmp/atpd-cli-data/quic/server.key"))
        );
        assert_eq!(
            config.network.quic.rq_auth_key_hex.as_deref(),
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        );
        assert_eq!(config.storage.data_dir, PathBuf::from("/tmp/atpd-cli-data"));
        assert_eq!(
            config.storage.cache_dir,
            PathBuf::from("/tmp/atpd-cli-data/cache")
        );
        assert_eq!(
            config.storage.journal.journal_path,
            PathBuf::from("/tmp/atpd-cli-data/journal")
        );
        assert_eq!(
            config.identity.private_key_path,
            PathBuf::from("/tmp/atpd-cli-data/identity/private.key")
        );
        assert_eq!(config.transfers.max_concurrent, 8);
        assert_eq!(config.diagnostics.metrics_bind, Some(loopback(0)));
    }

    fn test_health_snapshot() -> DaemonHealthSnapshot {
        DaemonHealthSnapshot {
            status: "running",
            peer_id: "peer-test".to_string(),
            bind_addr: loopback(8472),
            transfer_listener_addr: loopback(8472),
            quic_transfer_listener_addr: Some(loopback(8472)),
            quic_enabled: true,
            data_dir: PathBuf::from("/var/lib/atpd"),
            cache_dir: PathBuf::from("/var/lib/atpd/cache"),
            max_concurrent_transfers: 16,
            relay_enabled: false,
            mailbox_enabled: false,
            service_order: vec!["transfer"],
            started_at_micros: 42,
            reload_count: 1,
        }
    }

    #[test]
    fn diagnostics_snapshot_reports_tcp_and_quic_bound_addrs() {
        let body = serde_json::to_value(test_health_snapshot()).expect("snapshot serializes");
        assert_eq!(
            body["transfer_listener_addr"],
            serde_json::Value::String("127.0.0.1:8472".to_string())
        );
        assert_eq!(
            body["quic_transfer_listener_addr"],
            serde_json::Value::String("127.0.0.1:8472".to_string())
        );
        assert_eq!(body["quic_enabled"], serde_json::Value::Bool(true));
    }

    #[test]
    fn diagnostics_refuses_healthy_status_after_listener_exit_before_event_is_handled() {
        let stats = Arc::new(TransferStats::default());
        let (event_tx, event_rx) = mpsc::channel();
        drop(
            stats
                .shutdown
                .reserve()
                .supervised(event_tx, "failed QUIC listener"),
        );
        let snapshot = Arc::new(Mutex::new(test_health_snapshot()));
        let listener = TcpListener::bind(loopback(0)).expect("bind diagnostics test listener");
        let address = listener.local_addr().expect("diagnostics test address");
        let server_stats = Arc::clone(&stats);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept diagnostics request");
            serve_diagnostics_connection(stream, &snapshot, &server_stats)
                .expect("serve diagnostics request");
        });
        let mut client = TcpStream::connect(address).expect("connect diagnostics client");
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("bound diagnostics test read");
        client
            .write_all(b"GET /health HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .expect("request daemon health");
        let mut response = String::new();
        client
            .read_to_string(&mut response)
            .expect("read daemon health");
        server.join().expect("diagnostics server thread");
        let (header, body) = response.split_once("\r\n\r\n").expect("HTTP response");
        assert!(header.starts_with("HTTP/1.1 503 Service Unavailable"));
        let body: serde_json::Value = serde_json::from_str(body).expect("health JSON");
        assert_eq!(body["status"], "failed");
        assert_eq!(body["failed_listener"], "failed QUIC listener");
        assert_eq!(body["transfers"]["transfers_failed"], 0);
        assert_eq!(
            event_rx.try_recv(),
            Ok(DaemonSignal::ListenerExited("failed QUIC listener")),
            "failure must be visible before the service loop consumes its event"
        );
    }

    #[test]
    fn transfer_stats_json_reports_live_shared_counters() {
        let stats = TransferStats::default();
        stats.record_committed(4096);
        stats.record_failed();

        let body = stats.as_json();
        assert_eq!(body["transfers_committed"], serde_json::json!(1));
        assert_eq!(body["transfers_failed"], serde_json::json!(1));
        assert_eq!(body["bytes_received_total"], serde_json::json!(4096));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn enabled_quic_config_requires_tls_material() {
        let mut config = AtpdConfig::default();
        config.network.enable_quic = true;

        let err = atpd_quic_config(&config).expect_err("missing TLS material must fail closed");
        let message = err.to_string();
        assert!(
            message.contains("server_cert_path"),
            "missing cert path should be named, got {message}"
        );
    }

    #[cfg(feature = "tls")]
    #[test]
    fn enabled_quic_config_ignores_legacy_auth_fields_for_direct_transport_auth() {
        let mut config = AtpdConfig::default();
        config.network.enable_quic = true;
        config.network.quic.rq_auth_key_hex =
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string());
        config.network.quic.allow_unauthenticated_lab = true;

        let err = atpd_quic_config(&config).expect_err("missing TLS material must fail closed");
        let message = err.to_string();
        assert!(
            message.contains("server_cert_path") && !message.contains("conflicts"),
            "legacy auth fields should not block direct QUIC transport auth, got {message}"
        );
    }

    /// A runtime and a context owned by one of its tasks, as a listener has.
    fn listener_task_cx() -> (asupersync::runtime::Runtime, asupersync::cx::Cx) {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("listener test runtime");
        let cx = runtime.block_on(
            runtime
                .handle()
                .spawn(async { asupersync::cx::Cx::current().expect("listener test cx") }),
        );
        (runtime, cx)
    }

    /// br-asupersync-vlf155: the stop cancels attached and late listeners.
    #[test]
    fn listener_shutdown_cancels_attached_and_late_listeners() {
        let (_runtime, early) = listener_task_cx();
        let (_late_runtime, late) = listener_task_cx();
        let shutdown = Arc::new(ListenerShutdown::default());
        let early_guard = shutdown.reserve();
        early_guard.attach(&early);
        shutdown.request();
        assert!(
            !early.is_cancel_requested(),
            "a stop that waits for running transfers cancels nothing yet"
        );

        shutdown.cancel();
        assert!(early.is_cancel_requested(), "the stop cancels the listener");
        let late_guard = shutdown.reserve();
        late_guard.attach(&late);
        assert!(late.is_cancel_requested(), "a late listener is cancelled");
        drop((early_guard, late_guard));
        assert!(shutdown.wait_until_returned(Duration::from_secs(1)));
    }

    /// Every stop keeps time for its cleanup, and short bounds are only that.
    #[test]
    fn running_transfers_get_all_of_the_stop_bound_but_the_cleanup() {
        for (bound, grace) in [
            (1, 0),
            (2, 0),
            (3, 1),
            (6, 4),
            (15, 10),
            (30, 20),
            (600, 590),
        ] {
            assert_eq!(
                transfer_grace(Duration::from_secs(bound)),
                Duration::from_secs(grace),
                "{bound} s"
            );
        }
    }

    /// br-asupersync-vlf155: `stop_and_drain` waits for a draining listener.
    ///
    /// Only failures reported after the stop count as aborted receives.
    #[test]
    fn stop_and_drain_waits_for_the_listener_and_counts_aborted_receives() {
        let (_runtime, cx) = listener_task_cx();
        let stats = Arc::new(TransferStats::default());
        stats.record_failed_receive("ATP transfer failed", &"probe closed early");
        let listener_stats = Arc::clone(&stats);
        let (attached_tx, attached_rx) = mpsc::channel();
        let registration = listener_stats.shutdown.reserve();
        let listener = thread::spawn(move || {
            let listening = registration;
            listening.attach(&cx);
            let _ = attached_tx.send(());
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !cx.is_cancel_requested() && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            listener_stats.record_failed_receive("ATP transfer failed", &"aborted by the stop");
        });
        attached_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the listener attached");

        let drained = stats.stop_and_drain(20);
        listener.join().expect("listener thread");
        assert!(drained.is_ok(), "{drained:?}");
        assert_eq!(stats.shutdown.aborted(), 1);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 2);
    }

    /// br-asupersync-vlf155: a listener that never returns fails the drain.
    #[test]
    fn stop_and_drain_reports_a_listener_that_does_not_return() {
        let (_runtime, cx) = listener_task_cx();
        let stats = TransferStats::default();
        let stuck = stats.shutdown.reserve();
        stuck.attach(&cx);
        let drained = stats.stop_and_drain(1);
        assert!(cx.is_cancel_requested());
        let error = drained.expect_err("the drain times out");
        assert!(error.to_string().contains("did not drain"), "{error}");
    }

    #[test]
    fn listener_shutdown_counts_queued_work_and_retires_an_unpolled_future() {
        let shutdown = Arc::new(ListenerShutdown::default());
        let registration = shutdown.reserve();
        let queued = async move {
            let _listening = registration;
            std::future::pending::<()>().await;
        };
        assert_eq!(shutdown.lock().live, 1);
        shutdown.request();
        assert!(shutdown.requested());
        assert!(
            !shutdown.wait_until_returned(Duration::ZERO),
            "a listener queued before its first poll is still live"
        );
        drop(queued);
        assert_eq!(shutdown.lock().live, 0);
        assert!(shutdown.wait_until_returned(Duration::ZERO));
    }

    #[test]
    fn supervised_listener_return_or_unwind_wakes_service_and_stays_failed() {
        for unwind in [false, true] {
            let stats = TransferStats::default();
            let (event_tx, event_rx) = mpsc::channel();
            let registration = stats
                .shutdown
                .reserve()
                .supervised(event_tx, "test transfer listener");
            let listener = thread::spawn(move || {
                let _listening = registration;
                assert!(!unwind, "listener failure witness");
            });
            assert_eq!(
                event_rx
                    .recv_timeout(Duration::from_secs(20))
                    .expect("listener exit must wake the blocked service loop"),
                DaemonSignal::ListenerExited("test transfer listener")
            );
            assert_eq!(listener.join().is_err(), unwind);

            // A simultaneous stop request cannot turn an earlier fatal exit
            // into a successful daemon shutdown.
            stats.shutdown.request();
            let error = stats
                .stop_and_drain(1)
                .expect_err("listener death is fatal");
            assert!(error.to_string().contains("test transfer listener"));
            assert_eq!(
                stats.shutdown.failed_listener(),
                Some("test transfer listener")
            );
        }
    }

    #[test]
    fn supervised_listener_allows_transfer_failure_and_intentional_stop() {
        let stats = TransferStats::default();
        let (event_tx, event_rx) = mpsc::channel();
        let registration = stats
            .shutdown
            .reserve()
            .supervised(event_tx.clone(), "test transfer listener");
        stats.record_failed_receive("ATP transfer failed", &"sender disconnected");
        assert_eq!(stats.failed.load(Ordering::Relaxed), 1);
        assert_eq!(event_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert_eq!(stats.shutdown.failed_listener(), None);

        stats.shutdown.request();
        drop(registration);
        stats.stop_and_drain(1).expect("intentional stop succeeds");
        assert_eq!(event_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert_eq!(stats.shutdown.failed_listener(), None);
    }

    #[test]
    fn fatal_listener_exit_drains_native_peer_before_pid_release() {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("supervised listener runtime");
        let stats = Arc::new(TransferStats::default());
        let directory = tempfile::tempdir().expect("supervised listener PID directory");
        let pid_path = directory.path().join("atpd.pid");
        let (event_tx, event_rx) = mpsc::channel();
        let (parked_tx, parked_rx) = mpsc::channel();
        let cleaned = Arc::new(AtomicBool::new(false));
        let task_cleaned = Arc::clone(&cleaned);
        let registration = stats
            .shutdown
            .reserve()
            .supervised(event_tx.clone(), "surviving TCP listener");
        let listener = runtime.handle().spawn(async move {
            let listening = registration;
            let cx = asupersync::cx::Cx::current().expect("listener context");
            listening.attach(&cx);
            let socket = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind surviving listener");
            let address = socket.local_addr().expect("surviving listener address");
            let mut parked_tx = Some(parked_tx);
            let accepted = std::future::poll_fn(|task| {
                let result = socket.poll_accept(task);
                if result.is_pending()
                    && let Some(parked_tx) = parked_tx.take()
                {
                    parked_tx.send(address).expect("publish parked peer accept");
                }
                result
            })
            .await;
            let error = accepted.expect_err("fatal peer exit cancels native accept");
            assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
            assert!(cx.is_cancel_requested());
            drop(socket);
            task_cleaned.store(true, Ordering::Release);
            drop(listening);
        });
        let address = parked_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("native accept is parked before its peer dies");
        let error = {
            let _pid = PidFileClaim::acquire(&pid_path)
                .expect("claim test daemon PID")
                .expect("PID path is writable");
            let mut drain = ListenerDrain::new(Arc::clone(&stats), 20);
            let failed = stats
                .shutdown
                .reserve()
                .supervised(event_tx, "failed QUIC listener");
            drop(failed);
            assert_eq!(
                event_rx
                    .recv_timeout(Duration::from_secs(20))
                    .expect("fatal listener exit wakes service"),
                DaemonSignal::ListenerExited("failed QUIC listener")
            );
            let error = drain
                .finish()
                .expect_err("daemon exits with listener failure");
            assert!(cleaned.load(Ordering::Acquire));
            assert!(
                pid_path.exists(),
                "PID remains claimed throughout the drain"
            );
            error
        };
        assert!(error.to_string().contains("failed QUIC listener"));
        assert!(
            !pid_path.exists(),
            "daemon exit releases its PID after draining"
        );
        assert_eq!(stats.shutdown.lock().live, 0);
        let rebound = TcpListener::bind(address).expect("drain released surviving listener port");
        drop(rebound);
        runtime.block_on(listener);
    }

    #[test]
    fn listener_startup_error_drains_native_accept_before_returning() {
        for workers in [1, 2] {
            let runtime = RuntimeBuilder::new()
                .worker_threads(workers)
                .build()
                .expect("listener startup-error runtime");
            let stats = Arc::new(TransferStats::default());
            let cleaned = Arc::new(AtomicBool::new(false));
            let task_cleaned = Arc::clone(&cleaned);
            let registration = stats.shutdown.reserve();
            let (parked_tx, parked_rx) = mpsc::channel();
            let listener = runtime.handle().spawn(async move {
                let listener_registration = registration;
                let cx = asupersync::cx::Cx::current().expect("listener context");
                listener_registration.attach(&cx);
                let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind native listener");
                let address = listener.local_addr().expect("native listener address");
                let mut parked_tx = Some(parked_tx);
                let accepted = std::future::poll_fn(|task| {
                    let result = listener.poll_accept(task);
                    if result.is_pending()
                        && let Some(parked_tx) = parked_tx.take()
                    {
                        parked_tx.send(address).expect("publish parked accept");
                    }
                    result
                })
                .await;
                let error = accepted.expect_err("shutdown must cancel native accept");
                assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
                assert!(cx.is_cancel_requested());
                drop(listener);
                task_cleaned.store(true, Ordering::Release);
                drop(listener_registration);
            });
            let address = parked_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("accept must be parked before startup fails");
            let startup: Result<()> = {
                let _drain = ListenerDrain::new(Arc::clone(&stats), 20);
                Err(cli_error("later startup step failed"))
            };
            assert_eq!(
                startup
                    .expect_err("preserve the startup failure")
                    .to_string(),
                "later startup step failed"
            );
            assert!(cleaned.load(Ordering::Acquire));
            assert!(stats.shutdown.requested());
            assert_eq!(stats.shutdown.lock().live, 0);
            let rebound = TcpListener::bind(address).expect("cleanup released the listener port");
            drop(rebound);
            runtime.block_on(listener);
        }
    }

    #[test]
    fn listener_explicit_finish_does_not_repeat_cleanup_on_drop() {
        let stats = Arc::new(TransferStats::default());
        let mut drain = ListenerDrain::new(Arc::clone(&stats), 1);
        drain.finish().expect("empty listener set drains");
        assert!(!drain.armed);
        // A second request would cancel this context. No production listener
        // is admitted after shutdown; this is a direct duplicate-call witness.
        let (_runtime, cx) = listener_task_cx();
        stats.shutdown.lock().contexts.push(cx.clone());
        drop(drain);
        assert!(!cx.is_cancel_requested());
    }

    /// Error-triggered cleanup can start before any termination signal. Test
    /// real default signal actions in child processes after the shared stop
    /// request is witnessed, with a reservation keeping the drain pending.
    #[cfg(unix)]
    #[test]
    fn first_termination_signal_during_error_drain_forces_exit() {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        use std::io::{BufRead as _, BufReader};
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::{Command, Stdio};

        const CHILD_ENV: &str = "ASUPERSYNC_ATPD_ERROR_DRAIN_SIGNAL_CHILD";
        const READY: &str = "ATPD_ERROR_DRAIN_SIGNAL_READY";
        if let Some(mode) = std::env::var_os(CHILD_ENV) {
            let stats = Arc::new(TransferStats::default());
            let signal_rx = install_signal_listener(Arc::clone(&stats.shutdown))
                .expect("child signal listener");
            let shutdown = Arc::clone(&stats.shutdown);
            let listener = shutdown.reserve();
            thread::spawn(move || {
                while !shutdown.requested() {
                    thread::yield_now();
                }
                // libtest can leave its test-name prefix on this line.
                println!("\n{READY}");
                std::io::stdout().flush().expect("flush child readiness");
            });
            let mut drain = ListenerDrain::new(stats, 60);
            match mode.to_str() {
                Some("startup") => drop(drain),
                Some("reload") => {
                    let _ = drain.finish();
                }
                _ => panic!("unknown child cleanup mode: {mode:?}"),
            }
            drop((listener, signal_rx));
            panic!("a stop signal during error cleanup must end this child by default action");
        }

        for mode in ["startup", "reload"] {
            for signal in [Signal::SIGINT, Signal::SIGTERM] {
                let mut child = Command::new(std::env::current_exe().expect("test executable"))
                    .args([
                        "--exact",
                        "tests::first_termination_signal_during_error_drain_forces_exit",
                        "--nocapture",
                    ])
                    .env(CHILD_ENV, mode)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("signal-isolated child");
                let stdout = child.stdout.take().expect("child stdout");
                let (ready_tx, ready_rx) = mpsc::channel();
                let reader = thread::spawn(move || {
                    for line in BufReader::new(stdout).lines() {
                        if line.is_ok_and(|line| line == READY) {
                            let _ = ready_tx.send(());
                            return;
                        }
                    }
                });
                if ready_rx.recv_timeout(Duration::from_secs(20)).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    reader.join().expect("child stdout reader");
                    panic!("child did not witness the {mode}-error drain");
                }
                let pid = Pid::from_raw(i32::try_from(child.id()).expect("child PID"));
                if let Err(error) = kill(pid, signal) {
                    let _ = child.kill();
                    let _ = child.wait();
                    reader.join().expect("child stdout reader");
                    panic!("signal {mode} child: {error}");
                }
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break status,
                        Ok(None) if std::time::Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        result => {
                            let _ = child.kill();
                            let _ = child.wait();
                            reader.join().expect("child stdout reader");
                            panic!(
                                "the first {signal} was swallowed during {mode} cleanup: {result:?}"
                            );
                        }
                    }
                };
                reader.join().expect("child stdout reader");
                assert_eq!(status.signal(), Some(signal as i32), "{mode}: {status}");
            }
        }
    }

    /// Diagnostics never show the address of a QUIC socket that is gone.
    #[cfg(feature = "tls")]
    #[test]
    fn diagnostics_say_so_while_the_quic_socket_is_lost() {
        use asupersync::net::atp::transport_quic::listener::QuicListenEvent;

        let stats = TransferStats::default();
        let snapshot = Arc::new(Mutex::new(test_health_snapshot()));
        let health = || {
            let listener = TcpListener::bind(loopback(0)).expect("bind diagnostics");
            let address = listener.local_addr().expect("diagnostics address");
            let mut client = TcpStream::connect(address).expect("connect");
            client
                .write_all(b"GET /health HTTP/1.1\r\n\r\n")
                .expect("request");
            let (stream, _) = listener.accept().expect("accept");
            serve_diagnostics_connection(stream, &snapshot, &stats).expect("serve");
            let mut response = String::new();
            client.read_to_string(&mut response).expect("response");
            let (header, body) = response.split_once("\r\n\r\n").expect("HTTP response");
            assert!(header.starts_with("HTTP/1.1 200 OK"), "{header}");
            serde_json::from_str::<serde_json::Value>(body).expect("JSON")
        };
        stats.record_quic_event(QuicListenEvent::Listening(loopback(8472)));
        let bound = health();
        assert_eq!(bound["quic_transfer_listener_addr"], "127.0.0.1:8472");
        assert!(bound.get("quic_transfer_listener_error").is_none());

        stats.record_quic_event(QuicListenEvent::SocketLost("network is down".into()));
        let lost = health();
        assert!(lost["quic_transfer_listener_addr"].is_null());
        assert_eq!(lost["quic_transfer_listener_error"], "network is down");
        assert_eq!(lost["transfers"]["transfers_failed"], 0);

        stats.record_quic_event(QuicListenEvent::Listening(loopback(8472)));
        assert_eq!(health(), bound);
    }
}
