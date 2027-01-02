//! `atp` — a small, standalone, distributable ATP file-transfer tool.
//!
//! Unlike the full `asupersync` CLI, this binary exposes only the ATP transfer
//! surface and links a minimal feature set, so it is easy to `scp` to a host and
//! run. It moves actual file bytes, verified end to end, and fails closed. There
//! is no simulated progress.
//!
//! Three real transports are available, plus explicit sender-side fallback:
//! - `--transport tcp` (default): one reliable TCP stream
//!   (`asupersync::net::atp::transport_tcp`). Simple and robust.
//! - `--transport rq`: RaptorQ fountain symbols sprayed over multiple UDP
//!   sockets with a reliable TCP control plane
//!   (`asupersync::net::atp::transport_rq`). Built to saturate a lossy,
//!   high-latency path and tolerate packet loss without head-of-line blocking.
//! - `--transport quic`: ATP over QUIC/TLS-1.3. `atp-cli` bundles `tls` with
//!   the ring crypto provider, and native roots.
//! - `--transport auto`: sender-side selection that tries authenticated,
//!   encrypted QUIC and records failed attempts in the JSON report. Unencrypted
//!   RQ/TCP join the ladder only with the explicit
//!   `--allow-plaintext-fallback` downgrade opt-in.
//!
//! ```text
//! KEY=$(atp rq-keygen)
//! # on the receiver
//! printf '%s\n' "$KEY" | atp recv ./inbox --listen 0.0.0.0:8472 --transport rq --rq-auth-key-stdin
//! # on the sender
//! printf '%s\n' "$KEY" | atp send ./my-folder receiver-host:8472 --transport rq --streams 8 --rq-auth-key-stdin
//!
//! # rsync-like remote bootstrap over SSH; bulk bytes still use ATP
//! # and RQ symbol auth is generated and delivered over protected SSH stdin.
//! atp send ./my-folder user@receiver:/srv/inbox --transport rq --prefer tailscale
//!
//! # list what /srv/inbox/my-folder has and ./my-folder does not, then delete it
//! atp send ./my-folder user@receiver:/srv/inbox --ssh-stdio --mirror
//! atp send ./my-folder user@receiver:/srv/inbox --ssh-stdio --mirror --delete
//! ```

// The shared live command includes scope-owned checkpoint/recovery futures,
// with the same trait-proof depth as the standalone atpd-live executable.
#![recursion_limit = "256"]

// Without a linked provider the build would succeed and every QUIC and live
// transfer would fail at run time.
#[cfg(not(feature = "tls-ring"))]
compile_error!("the `atp` binary needs a linked TLS crypto provider: build it with `atp-cli`");

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, ExitCode, ExitStatus, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::atp::delta::{
    CasChunkRef, ContentAddressedChunkStore as DeltaChunkStore, DeltaResyncMode, DeltaResyncPlan,
    DeltaResyncSendItem, PersistentChunkManifest, ReceiverCasCoverage, ReceiverSubchunkSignature,
    build_delta_resync_send_plan, decode_subdelta_ops,
    plan_incremental_resync_with_receiver_coverage,
};
use asupersync::atp::delta_subchunk::{self, SubBlockSignature, SubDeltaOp};
use asupersync::atp::object::{ContentId, MetadataPolicy};
use asupersync::atp::safety::{
    portable_path_collision_key, validate_portable_path_set, validate_portable_relative_path,
};
use asupersync::cx::Cx;
use asupersync::net::TcpListener;
use asupersync::net::atp::bonding::{
    BondTransferDescriptor, BondTransport, DonorPathChoice, ReceiverEndpoints, TransportPreference,
    detect_local_tailnet, parse_tailscale_ip_line, select_donor_path,
};
#[cfg(test)]
use asupersync::net::atp::channel_bonding;
use asupersync::net::atp::transport_common::metadata::{
    path_is_link_or_reparse, path_is_link_or_reparse_sync,
};
use asupersync::net::atp::transport_common::{
    CompressionLevel, CompressionMode, FilterSet, TransferProgress, plan_transfer_filtered,
};
use asupersync::net::atp::transport_rq::{
    self, DEFAULT_MAX_FEEDBACK_ROUNDS, DEFAULT_REPAIR_OVERHEAD, DEFAULT_ROUND_TAIL_DRAIN_MS,
    DEFAULT_SYMBOL_SIZE, DEFAULT_UDP_FANOUT, RqConfig, RqError,
};
use asupersync::net::atp::transport_tcp::{
    self, DEFAULT_MAX_TRANSFER_BYTES, ReceiveReport, SendOptions, SendReport, TransferConfig,
    TransportError,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::security::{AUTH_KEY_SIZE, AuthKey, SecretString, SecurityContext};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[path = "atp/checkpoint.rs"]
mod checkpoint;
#[cfg(feature = "atp-local")]
#[path = "atp/local.rs"]
mod local;
#[path = "atp/mirror.rs"]
mod mirror;
#[path = "atp/pull.rs"]
mod pull;
#[cfg(unix)]
#[path = "atp/push_tunnel.rs"]
mod push_tunnel;
#[path = "atp/selection.rs"]
mod selection;
#[cfg(unix)]
#[path = "atp/stdio_receiver.rs"]
mod stdio_receiver;
#[cfg(unix)]
#[path = "atp/stdio_sender.rs"]
mod stdio_sender;
use selection::SourceSelection;
#[cfg(all(unix, feature = "tls", not(target_arch = "wasm32")))]
#[path = "atpd_live/mod.rs"]
mod live;

const RQ_AUTH_ENV: &str = "ATP_RQ_AUTH_KEY_HEX";
const SSH_STDIN_CONFIG_CANARY_PATH: &str = "/__atp_ssh_stdin_preflight_canary__";
const DELTA_STATE_DIR: &str = ".asupersync-atp-delta-v1";
const DELTA_STATE_FILE: &str = "state.json";
const DELTA_CHUNK_DIR: &str = "chunks";
const DELTA_SUBCHUNK_DIR: &str = "subchunks";
const DELTA_PACKAGE_PREFIX: &str = ".asupersync-atp-delta-package-";
const DELTA_PACKAGE_FILE: &str = "delta-package.json";
const DELTA_STATE_SCHEMA: &str = "asupersync.atp.cli-delta-state.v1";
const DELTA_SUBCHUNK_SIGNATURE_REQUEST_SCHEMA: &str =
    "asupersync.atp.cli-delta-subchunk-signature-request.v1";
const DELTA_SUBCHUNK_SIGNATURE_RESPONSE_SCHEMA: &str =
    "asupersync.atp.cli-delta-subchunk-signature-response.v1";
const DELTA_PACKAGE_SCHEMA: &str = "asupersync.atp.cli-delta-package.v1";
const DELTA_TREE_OBJECT_MAGIC: &[u8] = b"ASUP_ATP_CLI_DELTA_TREE_OBJECT_V2\0";
const DELTA_TREE_OBJECT_MIN_CHUNK_BYTES: usize = 16 * 1024;
const DELTA_TREE_OBJECT_AVG_CHUNK_BYTES: usize = 32 * 1024;
const DELTA_TREE_OBJECT_MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Gear boundary mask: log2(AVG) = 15 bits placed in the TOP of the hash.
/// Gear's low bits only carry the last few bytes of history (and freeze on
/// runs of equal bytes), while the high bits accumulate ~64 bytes through the
/// shift-add carries — masking the top bits finds boundaries on structured
/// data where a low-bit mask degenerates to max-cap-only chunks
/// (br-asupersync-iz269u).
const DELTA_TREE_OBJECT_BOUNDARY_MASK_BITS: u32 = 15;
const DELTA_TREE_OBJECT_BOUNDARY_MASK: u64 = ((1u64 << DELTA_TREE_OBJECT_BOUNDARY_MASK_BITS) - 1)
    << (64 - DELTA_TREE_OBJECT_BOUNDARY_MASK_BITS);
const _: () = assert!(
    DELTA_TREE_OBJECT_AVG_CHUNK_BYTES == 1 << DELTA_TREE_OBJECT_BOUNDARY_MASK_BITS,
    "boundary mask bits must track the average chunk size"
);
const AUTO_MAX_BLOCK_SIZE: usize = 512 * 1024;
const QUIC_AUTO_MAX_BLOCK_SIZE: usize = AUTO_MAX_BLOCK_SIZE;
const RQ_LOSSY_TAIL_DRAIN_ENABLE_LOSS: f64 = 0.005;
const RQ_BROKEN_TAIL_DRAIN_ENABLE_LOSS: f64 = 0.05;
const RQ_BAD_LINK_TAIL_DRAIN_MS: u64 = 40;
const RQ_BROKEN_LINK_TAIL_DRAIN_MS: u64 = 100;
const DEFAULT_RECV_ACCEPT_TIMEOUT_SECS: u64 = 60;
const DEFAULT_RECV_LISTEN_TIMEOUT_MS: u64 = 0;
const DEFAULT_BOND_UDP_PROBE_TIMEOUT_MS: u64 = 1_500;
const BOND_PATH_PROBE_EVENT: &str = "atp_bond_path_probe";
const SSH_CONFIG_INSPECTION_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_PREFLIGHT_MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
const BOND_PROBE_SSH_STARTUP_ALLOWANCE: Duration = Duration::from_secs(20);
const BOND_TAILNET_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const DIRECT_DELTA_SIDECAR_CONNECT_ATTEMPT_MS: u64 = 750;
const DIRECT_DELTA_SIDECAR_CONNECT_DEADLINE_MS: u64 = 5_000;
const DIRECT_DELTA_SIDECAR_CONNECT_RETRY_SLEEP_MS: u64 = 50;
const DIRECT_DELTA_SIDECAR_CONNECTION_DEADLINE_MS: u64 = 2_000;
const DIRECT_DELTA_SIDECAR_FIRST_BYTE_TIMEOUT_MS: u64 = 50;
/// Upper bound for any one JSON request or response on the unauthenticated
/// direct-delta sidecar. Large 4 GiB manifests can contain ~131k CDC chunks, so
/// keep enough room for legitimate state while bounding hostile allocations.
const DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES: usize = 64 * 1024 * 1024;
const DELTA_MAX_METADATA_BYTES: usize = DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES;
const DELTA_MAX_CHUNK_BYTES: usize = DELTA_TREE_OBJECT_MAX_CHUNK_BYTES;
const DELTA_MAX_SUBDELTA_OPS_BYTES: usize = DELTA_TREE_OBJECT_MAX_CHUNK_BYTES;
const DELTA_SUBDELTA_OPS_MAGIC: &[u8] = b"ASUP_ATP_DELTA_SUBCHUNK_OPS_V1\0";
const DELTA_MIN_SUBDELTA_OP_BYTES: usize = 1 + 8;
const DELTA_MIN_FILE_ENTRY_BYTES: usize = 4 + 1 + 8 + 32;
const DELTA_MIN_PAYLOAD_ENTRY_BYTES: usize = 32 + 8;
const DELTA_MAX_FILE_COUNT: usize = 1_000_000;
/// A 4 GiB object at the 16 KiB minimum CDC size has at most this many chunks.
const DIRECT_DELTA_SIDECAR_MAX_REQUEST_CHUNKS: usize = 4 * 1024 * 1024 * 1024 / 16_384;
/// Bound signature hashing and in-memory response construction before JSON
/// serialization. Each block covers 64 source bytes and expands substantially
/// in JSON, so this remains below the 64 MiB wire ceiling.
const DIRECT_DELTA_SIDECAR_MAX_SIGNATURE_BLOCKS: usize = 256 * 1024;
const DIRECT_DELTA_SIDECAR_RESPONSE_OVERHEAD_BYTES: usize = 1024;

/// Standalone ATP transfer tool.
#[derive(Parser)]
#[command(name = "atp", version, about = "Standalone ATP file-transfer tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send a file or directory to a listening peer.
    Send(SendArgs),
    /// Pull a remote file or directory through an encrypted SSH tunnel.
    Pull(pull::PullArgs),
    /// Receive ATP frames from the SSH command channel.
    #[cfg(unix)]
    #[command(name = "__recv-stdio", hide = true)]
    StdioReceiver(stdio_receiver::StdioReceiverArgs),
    /// Send ATP frames to an SSH pull command on standard output.
    #[cfg(unix)]
    #[command(name = "__send-stdio", hide = true)]
    StdioSender(stdio_sender::StdioSenderArgs),
    /// Receive transfers into a destination directory.
    Recv(RecvArgs),
    /// Alias for `recv` that listens persistently (daemon-style).
    Serve(RecvArgs),
    /// Prepare, send, inspect, or revoke a durable local upload checkpoint.
    Checkpoint(checkpoint::CheckpointArgs),
    #[cfg(feature = "atp-local")]
    #[command(flatten)]
    Local(local::LocalCommand),
    /// Authenticated live transfers, durable sessions and recovery (Unix).
    #[cfg(all(unix, feature = "tls", not(target_arch = "wasm32")))]
    Live(live::Cli),
    /// Donate this host's byte-identical copy as one donor of a bonded
    /// multi-donor transfer (RQ symbols; run one instance per donor host).
    #[command(name = "bond-donate")]
    BondDonate(BondDonateArgs),
    /// Receive one bonded multi-donor transfer: enroll N donors over the TCP
    /// control plane, ingest their RQ symbols into one decoder set, and
    /// commit fail-closed.
    #[command(name = "bond-recv")]
    BondRecv(BondRecvArgs),
    /// Orchestrate a bonded pull: run the bonded receiver locally and launch
    /// `atp bond-donate` on every donor host over SSH (next-gen BitTorrent
    /// pull from a fleet that holds byte-identical copies).
    #[command(name = "bond-pull")]
    BondPull(BondPullArgs),
    /// Derive and print the bonded transfer descriptor for a local source as
    /// JSON (used by `bond-pull` to fetch the agreed descriptor from a donor).
    #[command(name = "__bond-descriptor", hide = true)]
    BondDescriptor(BondDescriptorArgs),
    /// Test the receiver's actual UDP fanout before enrolling this donor.
    #[command(name = "__bond-probe", hide = true)]
    BondProbe(BondProbeArgs),
    /// Generate a validator-accepted RQ symbol-auth key as lowercase hex.
    #[command(name = "rq-keygen")]
    RqKeygen,
    #[command(name = "__delta-state-export", hide = true)]
    DeltaStateExport { dest: PathBuf },
}

/// Which real transport to use.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Transport {
    /// Sender-side selection. Unencrypted RQ/TCP fallback requires opt-in.
    Auto,
    /// One reliable TCP stream.
    Tcp,
    /// RaptorQ fountain symbols over multiple UDP sockets (+ TCP control).
    Rq,
    /// RaptorQ fountain symbols over a real QUIC/TLS-1.3 connection: symbols ride
    /// QUIC DATAGRAMs and the ATP control protocol rides one bidirectional
    /// stream, all under a single authenticated, encrypted UDP flow. Requires a
    /// configured rustls crypto provider (`--features atp-cli,tls-ring` / `tls`
    /// for host CLI builds, or an injected `tls-core` provider).
    Quic,
}

impl Transport {
    const fn cli_arg(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tcp => "tcp",
            Self::Rq => "rq",
            Self::Quic => "quic",
        }
    }

    const fn auto_fallback_order(
        _delta_enabled: bool,
        allow_plaintext_fallback: bool,
        rq_configured: bool,
    ) -> &'static [Self] {
        if allow_plaintext_fallback && rq_configured {
            &[Self::Quic, Self::Rq, Self::Tcp]
        } else if allow_plaintext_fallback {
            &[Self::Quic, Self::Tcp]
        } else {
            &[Self::Quic]
        }
    }
}

/// Whether a transfer leaves out what the receiver already has.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Delta {
    /// Send only what the receiver lacks, as far as both peers can find that out.
    Auto,
    /// Send everything.
    Off,
}

/// Bulk-data compression for `atp send` (br-asupersync-t1fblr.18).
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Compress {
    /// Send every chunk raw.
    Off,
    /// Offer zstd, then send each chunk compressed whenever the receiver
    /// accepted and compressing makes the chunk smaller (`on` is an alias).
    #[value(alias = "on")]
    Zstd,
    /// Offer zstd with the level-1 greedy encoder (also used by zstd and on).
    #[value(name = "level:1")]
    Level1,
    /// Offer zstd with the level-3 double-fast encoder.
    #[value(name = "level:3")]
    Level3,
    /// Offer zstd like `zstd`, but send raw the files whose name or first
    /// bytes mark an already-compressed format, and back off from data that
    /// does not compress.
    Auto,
}

impl Compress {
    const fn mode(self) -> CompressionMode {
        match self {
            Self::Off => CompressionMode::Off,
            Self::Zstd => CompressionMode::Zstd,
            Self::Level1 => CompressionMode::On {
                level: CompressionLevel::Fast,
            },
            Self::Level3 => CompressionMode::On {
                level: CompressionLevel::DoubleFast,
            },
            Self::Auto => CompressionMode::Auto,
        }
    }

    const fn cli_arg(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Zstd => "zstd",
            Self::Level1 => "level:1",
            Self::Level3 => "level:3",
            Self::Auto => "auto",
        }
    }
}

/// Preferred network path when SSH is used only as a bootstrap channel.
#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum PathPreference {
    /// Use explicit data host, Tailscale if requested by config later, else SSH host.
    Auto,
    /// Use the SSH host/public address for ATP data.
    Direct,
    /// Try a Tailscale address reported by the remote host, then fall back.
    Tailscale,
}

/// Remote command interpreter used by SSH bootstrap operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum RemoteShell {
    /// Probe for Windows OpenSSH and otherwise use a POSIX shell.
    Auto,
    /// Quote argv for a POSIX shell.
    Posix,
    /// Invoke Windows PowerShell through a UTF-16LE encoded command.
    Powershell,
}

/// Per-donor dial-transport selection for `bond-pull`.
///
/// Distinct from the wire [`Transport`] enum (`tcp`/`rq`/`quic`): this only
/// steers *which receiver endpoint each donor dials* (direct IP, shared
/// tailnet, or an SSH tunnel), mapping to the pure
/// [`TransportPreference`] selection logic in the bonding module.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum BondDialPreference {
    /// Pick the most-preferred usable transport automatically (tailnet when
    /// both ends share one, else direct IP).
    Auto,
    /// Prefer the shared Tailscale path; fall back to direct when unusable.
    Tailscale,
    /// Bootstrap each donor over an SSH tunnel to the receiver.
    Ssh,
    /// Prefer a direct IP path, ignoring any tailnet endpoint.
    Ip,
}

impl BondDialPreference {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tailscale => "tailscale",
            Self::Ssh => "ssh",
            Self::Ip => "ip",
        }
    }
}

impl From<BondDialPreference> for TransportPreference {
    fn from(pref: BondDialPreference) -> Self {
        match pref {
            BondDialPreference::Auto => Self::Auto,
            BondDialPreference::Tailscale => Self::Tailscale,
            BondDialPreference::Ssh => Self::Ssh,
            // `Ip` names the direct-IP path in CLI terms; the selection layer
            // calls that `Direct`.
            BondDialPreference::Ip => Self::Direct,
        }
    }
}

/// Human/JSON label for a negotiated bonded transport family.
const fn bond_transport_label(transport: BondTransport) -> &'static str {
    match transport {
        BondTransport::DirectIp => "direct",
        BondTransport::Ssh => "ssh",
        BondTransport::Tailscale => "tailscale",
    }
}

#[derive(Parser)]
struct SendArgs {
    /// Source file or directory to send.
    source: PathBuf,
    /// Destination as host:port, or rsync-like SSH target `user@host:/path`.
    target: String,
    /// Transport to use.
    #[arg(long, value_enum, default_value_t = Transport::Tcp)]
    transport: Transport,
    /// This peer's advertised identity label.
    #[arg(long, default_value = "atp-sender")]
    peer_id: String,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    #[command(flatten)]
    selection: SourceSelection,
    #[command(flatten)]
    mirror: mirror::MirrorSendArgs,
    /// Sender bandwidth cap in bytes per second (all transports).
    #[arg(long = "bwlimit", value_name = "BPS")]
    bwlimit_bps: Option<u64>,
    /// Compress bulk data (tcp and quic; rq never compresses). With `zstd` the
    /// sender offers zstd in its handshake, and a receiver that accepts gets
    /// each chunk compressed whenever that makes it smaller; `auto` also sends
    /// already-compressed files raw. A receiver that predates compression, or
    /// was built without the codec, never accepts and gets every chunk raw,
    /// exactly as before. The receiver still verifies the raw bytes' SHA-256
    /// and merkle root. Needs an atp built with the `zstd` cargo feature.
    #[arg(long, value_enum, default_value_t = Compress::Off)]
    compress: Compress,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// Carry TCP over OpenSSH, using a private local socket and a remote loopback
    /// receiver. Requires a Unix sender, an SSH target and TCP forwarding on the server.
    #[arg(long, conflicts_with_all = ["data_host", "remote_listen", "prefer", "allow_plaintext",
        "allow_plaintext_fallback", "rq_auth_key_hex", "rq_auth_key_stdin",
        "rq_allow_unauthenticated_lab", "allow_unauthenticated_delta_sidecar"])]
    ssh_tunnel: bool,
    /// Push through a single SSH command on a Unix peer. No ATP port or SSH
    /// TCP forwarding is required. Both endpoints must support this option.
    #[arg(long, conflicts_with_all = ["ssh_tunnel", "data_host", "remote_listen", "prefer",
        "allow_plaintext", "allow_plaintext_fallback", "rq_auth_key_hex", "rq_auth_key_stdin",
        "rq_allow_unauthenticated_lab", "allow_unauthenticated_delta_sidecar"])]
    ssh_stdio: bool,
    /// Preferred path for SSH-bootstrapped transfers.
    #[arg(long, value_enum, default_value_t = PathPreference::Auto)]
    prefer: PathPreference,
    /// Disable Tailscale probing even when `--prefer tailscale` is present.
    #[arg(long)]
    no_tailscale: bool,
    /// Override the host/IP used for ATP data after SSH bootstrap.
    #[arg(long)]
    data_host: Option<String>,
    /// Remote listen address for the SSH-started receiver. Port 0 lets the
    /// receiver choose a free port; that port must be reachable from the sender.
    #[arg(long, default_value = "0.0.0.0:8472")]
    remote_listen: SocketAddr,
    /// Remote `atp` binary path or command name used by SSH bootstrap.
    #[arg(long, default_value = "atp")]
    remote_atp: String,
    /// Remote command interpreter. Auto detects Windows OpenSSH.
    #[arg(long, value_enum, default_value_t = RemoteShell::Auto)]
    remote_shell: RemoteShell,
    /// Extra raw OpenSSH option; repeat for multiple argv words.
    #[arg(long = "ssh-option")]
    ssh_options: Vec<String>,
    /// Seconds to wait for the remote receiver to bind and print readiness.
    #[arg(long, default_value_t = 15)]
    ssh_ready_timeout_secs: u64,
    // ─── RaptorQ (`--transport rq`) tuning ───
    /// RaptorQ symbol size in bytes. Defaults per transport: 1400 on rq,
    /// auto-sized to fit one QUIC datagram (1144) on quic.
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Number of RQ UDP sender/receiver socket pairs to spray across (rq only).
    #[arg(long, default_value_t = DEFAULT_UDP_FANOUT)]
    streams: usize,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0` (rq/quic only).
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Round-0 repair overhead factor, >= 1.0 (rq only).
    #[arg(long, default_value_t = DEFAULT_REPAIR_OVERHEAD)]
    repair_overhead: f64,
    /// Expected RQ round-0 wire loss percentage used to size proactive repair.
    ///
    /// This is intentionally separate from sender pacing. `0` keeps the default
    /// source-first behavior; lossy matrix cells pass their netem loss here.
    #[arg(long = "rq-round0-loss-pct", default_value_t = 0.0)]
    rq_round0_loss_pct: f64,
    /// Receiver quiet-drain window after each RQ round marker, in milliseconds.
    #[arg(long, default_value_t = DEFAULT_ROUND_TAIL_DRAIN_MS)]
    rq_tail_drain_ms: u64,
    /// Hex-encoded 32-byte ATP auth key, or set ATP_RQ_AUTH_KEY_HEX.
    ///
    /// Direct RQ requires it unless lab mode is explicit. QUIC additionally
    /// uses it for a live client proof before exposing destination delta state.
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex ATP authentication key line from local stdin.
    /// This avoids exposing a caller-supplied key in this process's argv.
    #[arg(long)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    /// This does not enable QUIC delta without a shared authentication key.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
    /// Capture extended attributes over RQ or QUIC. The receiver must also opt
    /// in, and applies only `user.` names on Linux; SSH bootstrap forwards this
    /// option. Disabled by default.
    #[arg(long)]
    preserve_xattrs: bool,
    /// Authorize RQ or QUIC FIFO recreation on the receiver. SSH bootstrap
    /// forwards this option; direct receivers must opt in separately. Sockets
    /// and device nodes remain skipped. Disabled by default.
    #[arg(long)]
    allow_special_files: bool,
    /// Reconstruct long zero runs as filesystem holes on a supported Unix receiver.
    /// For `send`, this is forwarded only to an SSH-bootstrapped receiver.
    #[arg(long)]
    sparse_files: bool,
    // ─── QUIC (`--transport quic`) TLS material ───
    /// PEM file of CA certificate(s) the sender trusts to verify the receiver's
    /// QUIC server certificate (quic only). Required unless the receiver's
    /// certificate chains to a system root; there is no insecure skip-verify.
    #[arg(long, value_name = "PATH")]
    ca: Option<PathBuf>,
    /// Server name to verify against the receiver's certificate SAN (quic only).
    /// Defaults to the target host.
    #[arg(long, value_name = "NAME")]
    server_name: Option<String>,
    /// Maximum QUIC handshake wait before sender fallback, in milliseconds
    /// (quic/auto only).
    #[arg(long, default_value_t = 30_000)]
    quic_handshake_timeout_ms: u64,
    /// For SSH bootstrap with QUIC or auto: path *on the remote host* to the
    /// PEM certificate chain the spawned receiver should present.
    #[arg(long, value_name = "REMOTE_PATH")]
    server_cert: Option<PathBuf>,
    /// For SSH bootstrap with QUIC or auto: path *on the remote host* to the
    /// PEM private key for the spawned receiver's certificate.
    #[arg(long, value_name = "REMOTE_PATH")]
    server_key: Option<PathBuf>,
    /// Compute and print the transfer plan (file list, sizes, total bytes, Merkle
    /// root) as JSON without connecting or sending anything (rsync `--dry-run`).
    /// RQ and QUIC plans also include their exact transport-specific content and
    /// metadata commitments under `transport_integrity`.
    #[arg(long)]
    dry_run: bool,
    /// Send only what the receiver lacks, or everything.
    ///
    /// Over TCP the receiver always says what it has. Over RQ and QUIC it does so
    /// for a sender with the same shared key, which an SSH target gets from this
    /// command, and over QUIC only with --compress off. Where it cannot, everything
    /// is sent.
    #[arg(long, value_enum, value_name = "MODE", default_value_t = Delta::Auto)]
    delta: Delta,
    /// The same as --delta off.
    #[arg(long, conflicts_with = "delta")]
    no_delta: bool,
    /// Go on where an earlier attempt to send the same was interrupted.
    ///
    /// Requires --transport quic, --compress off, a shared key that is the same in
    /// every attempt, and --resume on a Unix receiver, which an SSH target gets
    /// from this command. A file continues within, a directory with the first file
    /// that was not complete. More than 1 GiB starts again. Both sides give up when
    /// they have heard nothing from the other for 20 seconds.
    #[arg(
        long,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_authenticated_control",
            "rq_delta_chunks",
            "rq_cdc_delta",
            "quic_delta_chunks",
            "quic_cdc_delta",
            "quic_tree_delta",
            "quic_resume"
        ]
    )]
    resume: bool,
    /// Refuse everything that is not signed with the shared key for this transfer.
    ///
    /// Requires --transport rq, a shared key, and the same option on the receiver,
    /// which an SSH target gets from this command. Without it, the key signs the UDP
    /// symbols, but the list of files of a directory, the requests for repair and the
    /// receipt can arrive unsigned. A changed file is sent whole. The contents are
    /// readable on the way; --transport quic encrypts them. Excludes --delta off.
    #[arg(
        long,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "quic_delta_chunks",
            "quic_cdc_delta",
            "quic_tree_delta",
            "quic_resume"
        ]
    )]
    rq_authenticated_control: bool,
    /// Negotiate fixed-chunk reuse for one regular file over authenticated RQ
    /// control. Requires --transport rq and a shared key. Enable on both peers
    /// (forwarded over SSH). Peers offering only authenticated full/no-op
    /// transfers keep that path.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta", "rq_allow_unauthenticated_lab", "rq_cdc_delta",
            "quic_delta_chunks", "quic_cdc_delta", "quic_tree_delta", "quic_resume"
        ]
    )]
    rq_delta_chunks: bool,
    /// Reuse content-defined chunks of one bounded regular file over authenticated RQ
    /// control. Requires --transport rq, a shared auth key, and a receiver with
    /// --rq-cdc-delta (forwarded for SSH targets). Peers without CDC can use
    /// authenticated fixed-chunk/full fallback; legacy control is refused.
    #[arg(long, hide = true, conflicts_with_all = ["no_delta", "rq_allow_unauthenticated_lab"])]
    rq_cdc_delta: bool,
    /// Send only missing fixed chunks of one regular file over authenticated
    /// QUIC. Requires --transport quic and a shared authentication key. Enable
    /// this mode on the receiver too (forwarded for SSH targets); other peers
    /// retain full/no-op fallback. Changed chunks currently require --compress off.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["no_delta", "rq_allow_unauthenticated_lab", "rq_cdc_delta"]
    )]
    quic_delta_chunks: bool,
    /// Reuse content-defined chunks after insertions and deletions in one regular
    /// file over authenticated QUIC. Requires --transport quic, a shared key,
    /// --compress off, and --quic-cdc-delta on the receiver (forwarded over SSH).
    /// Other peers retain authenticated fixed-chunk or full/no-op fallback.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks"
        ]
    )]
    quic_cdc_delta: bool,
    /// Reuse unchanged regular files in a directory over authenticated QUIC,
    /// including small files packed together for transport. Requires --transport
    /// quic, a shared key, --compress off, and --quic-tree-delta on the receiver
    /// (forwarded over SSH). Other peers retain full transfer fallback. Receiver-only
    /// files are preserved; this option does not enable mirror deletions.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks",
            "quic_cdc_delta"
        ]
    )]
    quic_tree_delta: bool,
    /// Retain verified data so an interrupted QUIC transfer
    /// can resume on reconnect or re-invocation. Requires --transport quic, a
    /// shared key, --compress off, and --quic-resume on the receiver (forwarded
    /// over SSH). Supply the same shared key on every SSH attempt using
    /// --rq-auth-key-stdin, ATP_RQ_AUTH_KEY_HEX, or --rq-auth-key-hex.
    /// Use fixed 256 KiB chunks by default, or combine with --quic-cdc-delta on
    /// both peers for FastCDC. Combine with --quic-tree-delta on both peers to
    /// retain whole files in a directory. Resumable manifests fit 4096 ranges and 1 GiB;
    /// persistence requires a Unix receiver. Resume data is retained beneath
    /// the destination. Peers without this option retain the existing
    /// authenticated transfer path.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks"
        ]
    )]
    quic_resume: bool,
    /// Removed legacy plaintext RQ sidecar flag. Passing it is an error; RQ
    /// delta negotiation now runs inside authenticated framed control.
    #[arg(long, hide = true)]
    allow_unauthenticated_delta_sidecar: bool,
    /// Permit `--transport auto` to fall back from encrypted QUIC to unencrypted
    /// RQ and plaintext TCP. Without this opt-in, trust failures never downgrade.
    #[arg(long)]
    allow_plaintext_fallback: bool,
    /// Permit plaintext, unauthenticated `--transport tcp` to a non-loopback
    /// peer. Without it such a send is refused; loopback never needs it. An SSH
    /// bootstrap forwards it to the remote receiver.
    #[arg(long)]
    allow_plaintext: bool,
}

#[derive(Parser)]
struct RecvArgs {
    /// Destination directory for received transfers.
    dest: PathBuf,
    /// Address to listen on (TCP control + the RQ UDP socket binds on this IP).
    #[arg(long, default_value = "0.0.0.0:8472")]
    listen: SocketAddr,
    /// Transport to accept.
    #[arg(long, value_enum, default_value_t = Transport::Tcp)]
    transport: Transport,
    /// Permit plaintext, unauthenticated `--transport tcp` on a non-loopback
    /// listen address (including the default 0.0.0.0). Without it such a
    /// receiver is refused; a loopback `--listen` never needs it.
    #[arg(long)]
    allow_plaintext: bool,
    /// Receive exactly one transfer, then exit (handy for scripted tests).
    #[arg(long)]
    once: bool,
    #[command(flatten)]
    mirror: mirror::MirrorReceiveArgs,
    /// This peer's advertised identity label.
    #[arg(long, default_value = "atp-receiver")]
    peer_id: String,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    /// Maximum seconds a one-shot receiver waits for the sender to connect.
    #[arg(long, default_value_t = DEFAULT_RECV_ACCEPT_TIMEOUT_SECS)]
    accept_timeout_secs: u64,
    /// Optional millisecond override for how long a one-shot receiver waits for
    /// the sender to connect. Pass 0 to use --accept-timeout-secs.
    #[arg(long, default_value_t = DEFAULT_RECV_LISTEN_TIMEOUT_MS)]
    listen_timeout_ms: u64,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// RaptorQ symbol size in bytes (must match the sender). Defaults per
    /// transport: 1400 on rq, auto-sized to fit one QUIC datagram (1144) on
    /// quic — the sender's defaults, so set it explicitly only when the
    /// sender did.
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0` (rq/quic only; must match the sender).
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Round-0 repair overhead factor (rq only).
    #[arg(long, default_value_t = DEFAULT_REPAIR_OVERHEAD)]
    repair_overhead: f64,
    /// Expected RQ round-0 wire loss percentage used to size proactive repair.
    #[arg(long = "rq-round0-loss-pct", default_value_t = 0.0)]
    rq_round0_loss_pct: f64,
    /// Receiver quiet-drain window after each RQ round marker, in milliseconds.
    #[arg(long, default_value_t = DEFAULT_ROUND_TAIL_DRAIN_MS)]
    rq_tail_drain_ms: u64,
    /// Hex-encoded 32-byte ATP auth key, or set ATP_RQ_AUTH_KEY_HEX.
    ///
    /// RQ uses it for symbols. QUIC additionally uses it to verify a live
    /// client proof before reading receiver delta state.
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex ATP authentication key line from stdin.
    #[arg(long)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
    /// Accept and apply extended attributes over RQ or QUIC. The sender must
    /// also opt in. On Linux only `user.` names are applied: no ACLs, SELinux
    /// labels or file capabilities. Disabled by default.
    #[arg(long)]
    preserve_xattrs: bool,
    /// Allow RQ or QUIC FIFO recreation in the destination. Sockets and device
    /// nodes remain skipped. Disabled by default.
    #[arg(long)]
    allow_special_files: bool,
    /// Reconstruct long zero runs as filesystem holes on a supported Unix receiver.
    #[arg(long)]
    sparse_files: bool,
    /// PEM certificate chain the QUIC receiver presents to senders (quic only).
    #[arg(long, value_name = "PATH")]
    server_cert: Option<PathBuf>,
    /// PEM private key for the QUIC receiver's certificate (quic only).
    #[arg(long, value_name = "PATH")]
    server_key: Option<PathBuf>,
    /// Maximum QUIC handshake wait, in milliseconds (quic only).
    #[arg(long, default_value_t = 30_000)]
    quic_handshake_timeout_ms: u64,
    /// Tell senders what is here already, so that they leave it out, or take
    /// everything.
    ///
    /// Over RQ and QUIC only a sender with the same shared key learns that.
    #[arg(long, value_enum, value_name = "MODE", default_value_t = Delta::Auto)]
    delta: Delta,
    /// The same as --delta off.
    #[arg(long, conflicts_with = "delta")]
    no_delta: bool,
    /// Keep what arrives, so that `atp send --resume` can go on after an
    /// interruption.
    ///
    /// Requires Unix, --transport quic and a shared key. Until a transfer is
    /// complete, everything that was received is also in the destination, below
    /// `.atp-quic-resume-*`. What nobody continues stays there and can be deleted.
    #[arg(
        long,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_authenticated_control",
            "rq_delta_chunks",
            "rq_cdc_delta",
            "quic_delta_chunks",
            "quic_cdc_delta",
            "quic_tree_delta",
            "quic_resume"
        ]
    )]
    resume: bool,
    /// Refuse everything that is not signed with the shared key for this transfer.
    ///
    /// Requires --transport rq, a shared key, and the same option on the sender. It
    /// covers the list of files, each UDP symbol, the requests for repair and the
    /// receipt. Excludes --delta off.
    #[arg(
        long,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "quic_delta_chunks",
            "quic_cdc_delta",
            "quic_tree_delta",
            "quic_resume"
        ]
    )]
    rq_authenticated_control: bool,
    /// Accept fixed-chunk reuse for one regular file over authenticated RQ control.
    /// Requires --transport rq and a shared key. Legacy unauthenticated control is refused.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta", "rq_allow_unauthenticated_lab", "rq_cdc_delta",
            "quic_delta_chunks", "quic_cdc_delta", "quic_tree_delta", "quic_resume"
        ]
    )]
    rq_delta_chunks: bool,
    /// Accept authenticated bounded single regular-file RQ delta transfers from
    /// senders using --rq-cdc-delta. Requires --transport rq and a shared auth
    /// key. Negotiates content-defined chunk reuse or authenticated fallback;
    /// legacy unauthenticated control and directory transfers are refused.
    #[arg(long, hide = true, conflicts_with_all = ["no_delta", "rq_allow_unauthenticated_lab"])]
    rq_cdc_delta: bool,
    /// Accept authenticated fixed-chunk reuse from --quic-delta-chunks senders.
    /// Requires --transport quic and a shared authentication key. Full and
    /// already-in-sync transfers from existing peers retain their ordinary path.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["no_delta", "rq_allow_unauthenticated_lab", "rq_cdc_delta"]
    )]
    quic_delta_chunks: bool,
    /// Accept content-defined chunk reuse after insertions and deletions in one
    /// regular file. Requires --transport quic and a shared authentication key.
    /// Enable --quic-cdc-delta on the sender too; other peers retain authenticated
    /// fixed-chunk or full/no-op fallback.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks"
        ]
    )]
    quic_cdc_delta: bool,
    /// Accept directory file reuse from --quic-tree-delta senders. Requires
    /// --transport quic and a shared authentication key. Receiver-only files
    /// remain intact; peers without this option retain full transfers.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks",
            "quic_cdc_delta"
        ]
    )]
    quic_tree_delta: bool,
    /// Persist verified chunks from --quic-resume senders beneath the
    /// destination, and reuse them after an interrupted connection or process.
    /// Requires Unix, --transport quic, and a shared authentication key. Stored bytes
    /// are rechecked before reuse; the destination is published only after full
    /// verification. Combine with --quic-cdc-delta for FastCDC or --quic-tree-delta
    /// for whole files in directories. Both peers must select the same layout.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = [
            "no_delta",
            "rq_allow_unauthenticated_lab",
            "rq_cdc_delta",
            "quic_delta_chunks"
        ]
    )]
    quic_resume: bool,
    /// Removed legacy plaintext RQ sidecar flag. Passing it is an error; RQ
    /// delta negotiation now runs inside authenticated framed control.
    #[arg(long, hide = true)]
    allow_unauthenticated_delta_sidecar: bool,
}

#[derive(Parser)]
struct BondDonateArgs {
    /// Source file or directory this donor holds. Every donor must hold a
    /// byte-identical copy: the bonded descriptor is derived from these bytes,
    /// and the donor byte proof refuses to spray on any mismatch.
    source: PathBuf,
    /// Receiver bonded CONTROL address (host:port, TCP). The donor enrolls
    /// there, receives its donor index/count and UDP symbol endpoints from the
    /// receiver, sprays its assigned fountain slice, then serves aggregated
    /// feedback until the receiver broadcasts its fail-closed commit receipt.
    #[arg(long = "to", value_name = "HOST:PORT")]
    to: String,
    /// Carry authenticated RaptorQ symbols over the TCP control connection,
    /// including repairs. Use this through an SSH forward when UDP is blocked.
    /// Requires a receiver that supports bonded stream protocol v4.
    #[arg(long)]
    symbols_over_control: bool,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    /// Limit this donor's encoded symbol bytes per second, including repairs,
    /// over UDP or the control stream. Other donors have independent limits.
    #[arg(long = "bwlimit", value_name = "BYTES_PER_SEC")]
    bwlimit_bps: Option<u64>,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// RaptorQ symbol size in bytes (default 1400). Must be identical on every
    /// donor and the receiver: it is part of the agreed bonded descriptor.
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0`. Must be
    /// identical on every donor and the receiver: it fixes per-block K in the
    /// agreed bonded descriptor.
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Round-0 repair overhead factor, >= 1.0.
    #[arg(long, default_value_t = DEFAULT_REPAIR_OVERHEAD)]
    repair_overhead: f64,
    /// Hex-encoded 32-byte RQ symbol-auth key, or set ATP_RQ_AUTH_KEY_HEX.
    /// All bonded donors and the receiver must share the same key.
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex RQ authentication key line from stdin.
    #[arg(long, hide = true)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
}

#[derive(Parser)]
struct BondRecvArgs {
    /// Destination directory for the committed bonded transfer.
    dest: PathBuf,
    /// Local byte-identical copy of the transfer content, used to derive the
    /// agreed bonded descriptor (the exact derivation every donor runs). The
    /// landed enrollment protocol never transmits the descriptor: donors and
    /// the receiver each derive it from their own bytes and enrollment fails
    /// closed on any transfer-id / merkle-root / metadata mismatch.
    source: PathBuf,
    /// TCP control address to listen on for donor enrollment (donors dial
    /// this with `bond-donate --to`).
    #[arg(long, default_value = "0.0.0.0:8473")]
    listen: SocketAddr,
    /// Number of donor assignment slots. All must enroll unless --min-donors is set.
    #[arg(long = "expect-donors", value_name = "N")]
    expect_donors: u32,
    /// Minimum successful enrollments needed to proceed when other donors are unavailable.
    /// Defaults to all requested donors. After this minimum is met, the receiver gives
    /// the remaining donors one shared --accept-timeout-secs window to join.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    min_donors: Option<u32>,
    /// IP the bonded UDP symbol sockets bind on. Defaults to the --listen IP.
    #[arg(long = "udp-bind", value_name = "IP")]
    udp_bind: Option<String>,
    /// Receiver UDP IP reachable by donors; repeat to advertise every direct
    /// or tailnet address. Values are combined with all bound UDP fanout ports
    /// in the enrollment handshake. No interface is guessed.
    #[arg(long = "udp-advertise", value_name = "IP")]
    udp_advertise: Vec<IpAddr>,
    /// This peer's advertised identity label.
    #[arg(long, default_value = "atp-bond-receiver")]
    peer_id: String,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// Maximum seconds to wait for each donor enrollment accept and for donor
    /// symbol/control progress before failing closed.
    #[arg(long, default_value_t = DEFAULT_RECV_ACCEPT_TIMEOUT_SECS)]
    accept_timeout_secs: u64,
    /// RaptorQ symbol size in bytes (default 1400). Must match every donor.
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0`. Must match
    /// every donor.
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Round-0 repair overhead factor, >= 1.0.
    #[arg(long, default_value_t = DEFAULT_REPAIR_OVERHEAD)]
    repair_overhead: f64,
    /// Hex-encoded 32-byte RQ symbol-auth key, or set ATP_RQ_AUTH_KEY_HEX.
    /// All bonded donors and the receiver must share the same key.
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex RQ authentication key line from stdin.
    #[arg(long)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
    /// Authorize FIFO recreation in the bonded destination. Sockets and device
    /// nodes remain skipped. Disabled by default.
    #[arg(long)]
    allow_special_files: bool,
    /// Reconstruct long zero runs as filesystem holes on a supported Unix
    /// bonded receiver. Disabled by default.
    #[arg(long)]
    sparse_files: bool,
}

#[derive(Parser)]
struct BondPullArgs {
    /// Path ON EVERY DONOR HOST of the byte-identical source to pull.
    source: String,
    /// Local destination directory for the committed transfer.
    dest: PathBuf,
    /// Comma-separated donor SSH hosts (`user@host` or `host`); one
    /// `bond-donate` leg is launched on each.
    #[arg(long, value_delimiter = ',', required = true, value_name = "HOSTS")]
    donors: Vec<String>,
    /// Require this SHA-256 for a single regular source file before receiver startup.
    /// The receiver verifies the same descriptor against staged bytes before publication.
    #[arg(long, value_name = "HEX", value_parser = parse_bond_file_sha256)]
    expect_file_sha256: Option<String>,
    /// Minimum successful enrollments needed to proceed when other donors are unavailable.
    /// Defaults to all requested donors. After this minimum is met, the receiver gives
    /// the remaining donors one shared --accept-timeout-secs window to join.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    min_donors: Option<u32>,
    /// Direct control address (ip:port) donors can reach. Otherwise a specific
    /// --listen IP supplies the direct candidate. With a wildcard listener and
    /// no advertisement, auto/tailscale can use a detected tailnet or SSH;
    /// explicit ip mode requires a direct address. SSH targets the local listener.
    #[arg(long, value_name = "IP:PORT")]
    advertise: Option<SocketAddr>,
    /// Local TCP control address the bonded receiver listens on.
    #[arg(long, default_value = "0.0.0.0:8473")]
    listen: SocketAddr,
    /// IP the bonded UDP symbol sockets bind on. Defaults to the --listen IP.
    #[arg(long = "udp-bind", value_name = "IP")]
    udp_bind: Option<String>,
    /// Remote `atp` binary path or command name on the donor hosts.
    #[arg(long, default_value = "atp")]
    remote_atp: String,
    /// Remote donor command interpreter. Auto probes each SSH host.
    #[arg(long, value_enum, default_value_t = RemoteShell::Auto)]
    remote_shell: RemoteShell,
    /// Per-donor transport preference. auto/tailscale probe the shared tailnet,
    /// then direct IP, and use an SSH stream when neither UDP path works.
    /// ip forces direct UDP; ssh forces the forwarded stream without probing.
    #[arg(long, value_enum, default_value_t = BondDialPreference::Auto)]
    transport: BondDialPreference,
    /// Donor-side loopback port for explicit or automatic SSH. Defaults to the bound
    /// receiver control port. Choose another port if that port is already in
    /// use on a donor; forwarding failures never fall back to direct dialing.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    ssh_forward_port: Option<u16>,
    /// Per-candidate UDP reachability deadline in milliseconds (1..=10000).
    /// Used by auto/tailscale before launching any transfer donors.
    #[arg(long, default_value_t = DEFAULT_BOND_UDP_PROBE_TIMEOUT_MS,
        value_parser = clap::value_parser!(u64).range(1..=10_000))]
    udp_probe_timeout_ms: u64,
    /// Extra raw OpenSSH option; repeat for multiple argv words.
    #[arg(long = "ssh-option")]
    ssh_options: Vec<String>,
    /// Seconds to wait for the remote descriptor derivation (a full source
    /// hash pass on the first donor) before failing closed.
    #[arg(long, default_value_t = 300)]
    descriptor_timeout_secs: u64,
    /// This peer's advertised identity label.
    #[arg(long, default_value = "atp-bond-pull")]
    peer_id: String,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    /// Limit each donor's encoded symbol bytes per second, including repairs.
    /// Applies to direct UDP and SSH control streams. The aggregate can
    /// reach the donor count times this limit. Omit for unlimited sends.
    #[arg(long = "bwlimit", value_name = "BYTES_PER_SEC")]
    bwlimit_bps: Option<u64>,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// Maximum seconds to wait for each donor enrollment accept and for donor
    /// symbol/control progress before failing closed.
    #[arg(long, default_value_t = DEFAULT_RECV_ACCEPT_TIMEOUT_SECS)]
    accept_timeout_secs: u64,
    /// RaptorQ symbol size in bytes (default 1400 on every leg).
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0` (forwarded
    /// to every donor so all legs agree).
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Round-0 repair overhead factor, >= 1.0 (forwarded to every donor).
    #[arg(long, default_value_t = DEFAULT_REPAIR_OVERHEAD)]
    repair_overhead: f64,
    /// Hex-encoded 32-byte RQ symbol-auth key, or set ATP_RQ_AUTH_KEY_HEX.
    /// Generated per-transfer when omitted and delivered to the donors over
    /// protected SSH stdin (mirrors the `atp send` SSH bootstrap).
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex RQ authentication key line from local stdin.
    /// This avoids exposing a caller-supplied key in this process's argv.
    #[arg(long)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
    /// Authorize FIFO recreation in the local bonded destination. This
    /// receiver-only option is not forwarded to donors. Disabled by default.
    #[arg(long)]
    allow_special_files: bool,
    /// Reconstruct long zero runs as filesystem holes in the local bonded
    /// destination on supported Unix receivers. This receiver-only option is
    /// not forwarded to donors. Disabled by default.
    #[arg(long)]
    sparse_files: bool,
}

#[derive(Parser)]
struct BondDescriptorArgs {
    /// Source file or directory to derive the bonded descriptor from.
    source: PathBuf,
    /// Maximum transfer size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    /// Worker threads for the local runtime.
    #[arg(long, default_value_t = 2)]
    workers: usize,
    /// RaptorQ symbol size in bytes (default 1400).
    #[arg(long)]
    symbol_size: Option<u16>,
    /// Maximum RaptorQ source-block size in bytes, `auto`, or `0`.
    #[arg(
        long,
        default_value_t = MaxBlockSizeArg::Auto,
        value_parser = parse_max_block_size_arg
    )]
    max_block_size: MaxBlockSizeArg,
    /// Hex-encoded 32-byte RQ symbol-auth key, or set ATP_RQ_AUTH_KEY_HEX.
    /// Note: CLI arguments and environment variables may be visible in process
    /// listings (`ps`, `/proc`). Prefer `--rq-auth-key-stdin` to pass key material securely.
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    /// Read one 64-hex RQ authentication key line from stdin.
    #[arg(long, hide = true)]
    rq_auth_key_stdin: bool,
    /// Explicitly disable RQ symbol authentication for loopback/lab-only runs.
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
}

#[derive(Parser)]
struct BondProbeArgs {
    #[arg(long = "to", value_name = "IP:PORT")]
    to: SocketAddr,
    #[arg(long)]
    transfer_id: String,
    #[arg(long, default_value_t = DEFAULT_BOND_UDP_PROBE_TIMEOUT_MS,
        value_parser = clap::value_parser!(u64).range(1..=10_000))]
    timeout_ms: u64,
    #[arg(long)]
    symbol_size: Option<u16>,
    #[arg(long, value_name = "HEX")]
    rq_auth_key_hex: Option<String>,
    #[arg(long, hide = true)]
    rq_auth_key_stdin: bool,
    #[arg(long)]
    rq_allow_unauthenticated_lab: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum MaxBlockSizeArg {
    #[default]
    Auto,
    Bytes(usize),
}

impl std::fmt::Display for MaxBlockSizeArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Bytes(bytes) => write!(f, "{bytes}"),
        }
    }
}

impl std::str::FromStr for MaxBlockSizeArg {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        parse_max_block_size_arg(raw)
    }
}

fn parse_max_block_size_arg(raw: &str) -> Result<MaxBlockSizeArg, String> {
    let value = raw.trim();
    if value.eq_ignore_ascii_case("auto") {
        return Ok(MaxBlockSizeArg::Auto);
    }
    let bytes = parse_max_block_size_bytes(value)?;
    if bytes == 0 {
        Ok(MaxBlockSizeArg::Auto)
    } else {
        Ok(MaxBlockSizeArg::Bytes(bytes))
    }
}

fn parse_max_block_size_bytes(value: &str) -> Result<usize, String> {
    let lower = value.to_ascii_lowercase();
    let (digits, multiplier) = [
        ("gib", 1024usize * 1024 * 1024),
        ("gb", 1024usize * 1024 * 1024),
        ("g", 1024usize * 1024 * 1024),
        ("mib", 1024usize * 1024),
        ("mb", 1024usize * 1024),
        ("m", 1024usize * 1024),
        ("kib", 1024usize),
        ("kb", 1024usize),
        ("k", 1024usize),
        ("b", 1usize),
    ]
    .iter()
    .find_map(|(suffix, multiplier)| {
        lower
            .strip_suffix(suffix)
            .map(|digits| (digits, *multiplier))
    })
    .unwrap_or((value, 1usize));

    let count = digits.trim().parse::<usize>().map_err(|_| {
        format!(
            "invalid --max-block-size {value:?}: expected positive bytes, auto, 0, or K/M/G suffix"
        )
    })?;
    count
        .checked_mul(multiplier)
        .ok_or_else(|| format!("invalid --max-block-size {value:?}: byte count overflows usize"))
}

impl MaxBlockSizeArg {
    fn effective(self, symbol_size: u16) -> Result<usize, String> {
        self.effective_with_auto(symbol_size, AUTO_MAX_BLOCK_SIZE)
    }

    fn effective_for_quic(self, symbol_size: u16) -> Result<usize, String> {
        self.effective_with_auto(symbol_size, QUIC_AUTO_MAX_BLOCK_SIZE)
    }

    fn effective_with_auto(
        self,
        symbol_size: u16,
        auto_max_block_size: usize,
    ) -> Result<usize, String> {
        match self {
            Self::Auto => normalize_max_block_size(symbol_size, auto_max_block_size),
            Self::Bytes(bytes) => normalize_max_block_size(symbol_size, bytes),
        }
    }

    fn remote_arg(self) -> String {
        self.to_string()
    }
}

fn tcp_config(max_bytes: u64, enable_delta: bool) -> TransferConfig {
    TransferConfig {
        max_transfer_bytes: max_bytes,
        enable_delta,
        metadata_policy: selected_cli_metadata_policy(),
        preserve_hardlinks: true,
        ..TransferConfig::default()
    }
}

fn selected_cli_metadata_policy() -> MetadataPolicy {
    MetadataPolicy {
        preserve_timestamps: true,
        ..MetadataPolicy::default()
    }
}

fn selected_cli_opt_in_metadata_policy(preserve_xattrs: bool) -> MetadataPolicy {
    MetadataPolicy {
        preserve_extended_attributes: preserve_xattrs,
        ..selected_cli_metadata_policy()
    }
}

fn validate_transport_metadata_options(
    transport: Transport,
    preserve_xattrs: bool,
    allow_special_files: bool,
) -> Result<(), String> {
    if preserve_xattrs && !matches!(transport, Transport::Rq | Transport::Quic) {
        return Err("--preserve-xattrs requires --transport rq or quic".to_string());
    }
    if allow_special_files && !matches!(transport, Transport::Rq | Transport::Quic) {
        return Err("--allow-special-files requires --transport rq or quic".to_string());
    }
    Ok(())
}

fn validate_receiver_sparse_platform(sparse_files: bool) -> Result<(), String> {
    if sparse_files && !cfg!(unix) {
        return Err(
            "--sparse-files currently requires a Unix receiver; Windows needs FSCTL_SET_SPARSE"
                .to_string(),
        );
    }
    Ok(())
}

fn tcp_receive_config(
    max_bytes: u64,
    enable_delta: bool,
    one_shot: bool,
    sparse_files: bool,
) -> TransferConfig {
    let mut config = tcp_config(max_bytes, enable_delta);
    config.sparse_files = sparse_files;
    if !one_shot {
        // Delta refresh and commit mutate one destination-wide state tree.
        config.max_active_connections = 1;
    }
    config
}

fn tcp_receive_options(mirror: &mirror::MirrorReceiveArgs) -> transport_tcp::ReceiveOptions {
    let options = transport_tcp::ReceiveOptions::new();
    mirror
        .allow_mirror
        .map_or(options, |percent| options.with_mirror_allowed(percent))
}

fn recv_accept_timeout(seconds: u64) -> Result<Duration, String> {
    if seconds == 0 {
        return Err("--accept-timeout-secs must be greater than 0".to_string());
    }
    Ok(Duration::from_secs(seconds))
}

fn recv_listen_timeout(args: &RecvArgs) -> Result<Duration, String> {
    if args.listen_timeout_ms == 0 {
        recv_accept_timeout(args.accept_timeout_secs)
    } else {
        Ok(Duration::from_millis(args.listen_timeout_ms))
    }
}

fn rq_config_base(
    max_bytes: u64,
    symbol_size: u16,
    streams: usize,
    max_block_size: usize,
    repair_overhead: f64,
    rq_round0_loss_pct: f64,
    tail_drain_ms: u64,
) -> Result<RqConfig, String> {
    let max_block_size = normalize_max_block_size(symbol_size, max_block_size)?;
    let round0_loss_target = normalize_loss_pct(rq_round0_loss_pct, "--rq-round0-loss-pct")?;
    let tail_drain_ms = calibrated_rq_tail_drain_ms(round0_loss_target, tail_drain_ms);
    Ok(RqConfig {
        symbol_size,
        udp_fanout: streams.max(1),
        max_block_size,
        repair_overhead: repair_overhead.max(1.0),
        round0_loss_target,
        max_transfer_bytes: max_bytes,
        metadata_policy: selected_cli_metadata_policy(),
        preserve_hardlinks: true,
        max_feedback_rounds: DEFAULT_MAX_FEEDBACK_ROUNDS,
        round_tail_drain: Duration::from_millis(tail_drain_ms),
        ..RqConfig::default()
    })
}

fn rq_receive_options(
    allow_special_files: bool,
    sparse_files: bool,
) -> transport_rq::RqReceiveOptions {
    transport_rq::RqReceiveOptions::new()
        .with_allow_special_files(allow_special_files)
        .with_sparse_files(sparse_files)
}

fn rq_cli_receive_options(args: &RecvArgs) -> transport_rq::RqReceiveOptions {
    let options = rq_receive_options(args.allow_special_files, args.sparse_files)
        .with_authenticated_control(args.rq_authenticated_control)
        .with_delta_chunks(args.rq_delta_chunks)
        .with_cdc_delta(args.rq_cdc_delta)
        .with_auto_delta(!args.no_delta);
    args.mirror
        .allow_mirror
        .map_or(options, |percent| options.with_mirror_allowed(percent))
}

fn rq_cli_send_options(args: &SendArgs) -> transport_rq::RqSendOptions {
    transport_rq::RqSendOptions::new()
        .with_authenticated_control(args.rq_authenticated_control)
        .with_delta_chunks(args.rq_delta_chunks)
        .with_cdc_delta(args.rq_cdc_delta)
        .with_auto_delta(!args.no_delta)
}

// A private validator over explicit CLI mode flags, not a public configuration API.
#[allow(clippy::fn_params_excessive_bools)]
fn validate_rq_control_options(
    transport: Transport,
    authenticated_control: bool,
    fixed_delta: bool,
    cdc_delta: bool,
    no_delta: bool,
    unauthenticated_lab: bool,
) -> Result<(), String> {
    let option = if fixed_delta {
        "--rq-delta-chunks"
    } else if authenticated_control {
        "--rq-authenticated-control"
    } else if cdc_delta {
        "--rq-cdc-delta"
    } else {
        return Ok(());
    };
    if transport != Transport::Rq {
        return Err(format!("{option} requires --transport rq"));
    }
    if no_delta {
        return Err(format!("{option} conflicts with --delta off"));
    }
    if unauthenticated_lab {
        return Err(format!(
            "{option} requires a shared authentication key and conflicts with \
             --rq-allow-unauthenticated-lab"
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
// A private CLI validator over the command line's four QUIC delta-mode flags, not public API.
#[allow(clippy::fn_params_excessive_bools)]
fn validate_quic_delta_chunks_options(
    transport: Transport,
    enabled: bool,
    cdc_enabled: bool,
    tree_enabled: bool,
    resume_enabled: bool,
    no_delta: bool,
    unauthenticated_lab: bool,
    compression: Compress,
) -> Result<(), String> {
    if !enabled && !cdc_enabled && !tree_enabled && !resume_enabled {
        return Ok(());
    }
    let option = if resume_enabled {
        "--quic-resume"
    } else if tree_enabled {
        "--quic-tree-delta"
    } else if cdc_enabled {
        "--quic-cdc-delta"
    } else {
        "--quic-delta-chunks"
    };
    if transport != Transport::Quic {
        return Err(format!("{option} requires --transport quic"));
    }
    if no_delta {
        return Err(format!("{option} conflicts with --delta off"));
    }
    if unauthenticated_lab {
        return Err(format!(
            "{option} requires shared-key authentication and conflicts with \
             --rq-allow-unauthenticated-lab"
        ));
    }
    if compression != Compress::Off {
        return Err(format!("{option} currently requires --compress off"));
    }
    Ok(())
}

/// `--resume` has the requirements of `--quic-resume`, and names itself when one is not met.
fn validate_resume_option(
    resume: bool,
    transport: Transport,
    no_delta: bool,
    unauthenticated_lab: bool,
    compression: Compress,
) -> Result<(), String> {
    validate_quic_delta_chunks_options(
        transport,
        false,
        false,
        false,
        resume,
        no_delta,
        unauthenticated_lab,
        compression,
    )
    .map_err(naming_resume)
}

fn naming_resume(error: String) -> String {
    error.replacen("--quic-resume", "--resume", 1)
}

#[cfg(feature = "tls")]
// A private CLI validator over the command line's four QUIC delta-mode flags, not public API.
#[allow(clippy::fn_params_excessive_bools)]
fn validate_quic_delta_chunks_auth(
    enabled: bool,
    cdc_enabled: bool,
    tree_enabled: bool,
    resume_enabled: bool,
    config: &asupersync::net::atp::transport_quic::QuicConfig,
) -> Result<(), String> {
    if (enabled || cdc_enabled || tree_enabled || resume_enabled)
        && !config
            .delta_control_auth_context
            .as_ref()
            .is_some_and(|context| context.mode() == asupersync::security::AuthMode::Strict)
    {
        let option = if resume_enabled {
            "--quic-resume"
        } else if tree_enabled {
            "--quic-tree-delta"
        } else if cdc_enabled {
            "--quic-cdc-delta"
        } else {
            "--quic-delta-chunks"
        };
        return Err(format!(
            "{option} requires --rq-auth-key-hex, --rq-auth-key-stdin, or {RQ_AUTH_ENV}"
        ));
    }
    Ok(())
}

#[cfg(feature = "tls")]
fn quic_cli_send_options(args: &SendArgs) -> asupersync::net::atp::transport_quic::QuicSendOptions {
    asupersync::net::atp::transport_quic::QuicSendOptions::new()
        .with_compression(args.compress.mode())
        .with_delta_chunks(args.quic_delta_chunks)
        .with_cdc_delta(args.quic_cdc_delta)
        .with_tree_delta(args.quic_tree_delta || (args.resume && args.source.is_dir()))
        .with_resume(args.quic_resume || args.resume)
        .with_auto_delta(!args.no_delta)
}

#[cfg(feature = "tls")]
fn quic_cli_receive_options(
    args: &RecvArgs,
) -> asupersync::net::atp::transport_quic::QuicReceiveOptions {
    let options = asupersync::net::atp::transport_quic::QuicReceiveOptions::new()
        .with_sparse_files(args.sparse_files)
        .with_delta_chunks(args.quic_delta_chunks)
        .with_cdc_delta(args.quic_cdc_delta)
        // This accepts the pieces of one file as well.
        .with_tree_delta(args.quic_tree_delta || args.resume)
        .with_resume(args.quic_resume || args.resume)
        .with_resume_cleanup(args.resume)
        .with_auto_delta(!args.no_delta);
    args.mirror
        .allow_mirror
        .map_or(options, |percent| options.with_mirror_allowed(percent))
}

#[cfg(test)]
fn rq_config(
    max_bytes: u64,
    symbol_size: u16,
    streams: usize,
    max_block_size: usize,
    repair_overhead: f64,
    rq_round0_loss_pct: f64,
    tail_drain_ms: u64,
    rq_auth_key_hex: Option<&str>,
    rq_allow_unauthenticated_lab: bool,
) -> Result<RqConfig, String> {
    let config = rq_config_base(
        max_bytes,
        symbol_size,
        streams,
        max_block_size,
        repair_overhead,
        rq_round0_loss_pct,
        tail_drain_ms,
    )?;
    let auth = resolve_rq_auth_choice(rq_auth_key_hex, rq_allow_unauthenticated_lab, false)?;
    Ok(config_with_rq_auth(config, &auth))
}

fn rq_send_config(args: &SendArgs) -> Result<RqConfig, String> {
    let auth = resolve_rq_auth_choice(
        args.rq_auth_key_hex.as_deref(),
        args.rq_allow_unauthenticated_lab,
        false,
    )?;
    rq_send_config_with_auth(args, &auth)
}

fn rq_send_config_with_auth(args: &SendArgs, auth: &RqAuthChoice) -> Result<RqConfig, String> {
    Ok(config_with_rq_auth(rq_source_config(args)?, auth))
}

fn rq_source_config(args: &SendArgs) -> Result<RqConfig, String> {
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let mut config = rq_config_base(
        args.max_bytes,
        symbol_size,
        args.streams,
        args.max_block_size.effective(symbol_size)?,
        args.repair_overhead,
        args.rq_round0_loss_pct,
        args.rq_tail_drain_ms,
    )?;
    config.metadata_policy = selected_cli_opt_in_metadata_policy(args.preserve_xattrs);
    config.enable_delta = !args.no_delta;
    Ok(config)
}

fn rq_dry_run_config(args: &SendArgs) -> Result<RqConfig, String> {
    // Source roots use the metadata and transfer limits only. Defer credentials
    // normally taken from stdin or generated by SSH until there is a real peer.
    if args.rq_auth_key_stdin {
        validate_rq_stdin_choice(
            args.rq_auth_key_hex.is_some(),
            args.rq_allow_unauthenticated_lab,
        )?;
        return rq_source_config(args);
    }
    if RemoteTarget::parse(&args.target).is_some()
        && configured_rq_auth_key(args.rq_auth_key_hex.as_deref()).is_none()
        && !args.rq_allow_unauthenticated_lab
    {
        return rq_source_config(args);
    }
    rq_send_config(args)
}

fn normalize_max_block_size(symbol_size: u16, max_block_size: usize) -> Result<usize, String> {
    if max_block_size == 0 {
        return Err("--max-block-size must be greater than 0".to_string());
    }
    Ok(max_block_size.max(usize::from(symbol_size.max(1))))
}

fn normalize_loss_pct(value: f64, flag: &str) -> Result<f64, String> {
    if !value.is_finite() || value < 0.0 || value >= 100.0 {
        return Err(format!("{flag} must be finite and in [0, 100)"));
    }
    Ok(value / 100.0)
}

fn calibrated_rq_tail_drain_ms(round0_loss_target: f64, requested_ms: u64) -> u64 {
    if requested_ms == 0 {
        return 0;
    }
    if round0_loss_target >= RQ_BROKEN_TAIL_DRAIN_ENABLE_LOSS {
        requested_ms.max(RQ_BROKEN_LINK_TAIL_DRAIN_MS)
    } else if round0_loss_target >= RQ_LOSSY_TAIL_DRAIN_ENABLE_LOSS {
        requested_ms.max(RQ_BAD_LINK_TAIL_DRAIN_MS)
    } else {
        requested_ms
    }
}

fn normalize_bwlimit_bps(bwlimit_bps: Option<u64>) -> Result<Option<u64>, String> {
    match bwlimit_bps {
        Some(0) => Err("--bwlimit must be greater than 0".to_string()),
        Some(cap) => Ok(Some(cap)),
        None => Ok(None),
    }
}

fn validate_requested_bwlimit_transport(
    _requested: Transport,
    bwlimit_bps: Option<u64>,
) -> Result<(), String> {
    normalize_bwlimit_bps(bwlimit_bps).map(|_| ())
}

/// `--compress` is refused wherever it would be silently ignored: on rq,
/// which has no codec path, and in an atp built without the `zstd` cargo
/// feature, whose senders make no offer (br-asupersync-t1fblr.18). Under
/// `--transport auto` the rq candidate is skipped instead (see
/// `send_to_addr_with_transport`).
fn validate_requested_compression(requested: Transport, compress: Compress) -> Result<(), String> {
    if compress == Compress::Off {
        return Ok(());
    }
    if requested == Transport::Rq {
        return Err(format!(
            "--compress {} is wired for --transport tcp, quic and auto; \
             --transport rq would send every chunk raw",
            compress.cli_arg()
        ));
    }
    if !cfg!(feature = "zstd") {
        return Err(format!(
            "--compress {} needs an atp built with the zstd cargo feature \
             (cargo build --release --features atp-cli,zstd --bin atp)",
            compress.cli_arg()
        ));
    }
    Ok(())
}

/// The note `atp send` prints when it offers compression: what the receiver
/// gets depends on whether it accepts.
fn print_compression_offer(compress: Compress) {
    if compress != Compress::Off {
        eprintln!(
            "[atp] compression: zstd offered ({}); chunks go compressed only if the \
             receiver accepts",
            compress.cli_arg()
        );
    }
}

// ─── QUIC (`--transport quic`) TLS material + config ─────────────────────────

// This binary keeps its existing PEM diagnostics without expanding the library API.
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

/// Load a PEM certificate chain (one or more certificates) from `path`.
#[cfg(feature = "tls")]
fn load_cert_chain(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pem = std::fs::read(path).map_err(|e| format!("read cert {}: {e}", path.display()))?;
    let mut reader = std::io::BufReader::new(pem.as_slice());
    let certs = CertificateDer::pem_reader_iter(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "parse certs in {}: {}",
                path.display(),
                pem_error_message(e)
            )
        })?;
    if certs.is_empty() {
        return Err(format!("no certificates found in {}", path.display()));
    }
    Ok(certs)
}

/// Load the platform trust store without consulting environment-selected CA
/// paths. `atp-cli` enables the loader dependency directly, so an empty result is an
/// actionable host-configuration error rather than a silent empty trust store.
#[cfg(feature = "tls")]
fn reject_environment_selected_native_roots(
    cert_file: Option<&std::ffi::OsStr>,
    cert_dir: Option<&std::ffi::OsStr>,
) -> Result<(), String> {
    if cert_file.is_some() || cert_dir.is_some() {
        return Err(
            "SSL_CERT_FILE/SSL_CERT_DIR would replace the platform trust store; \
             unset them and retry, or pass the intended certificate with --ca <PEM>"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(all(feature = "tls", feature = "atp-cli"))]
fn load_native_root_certs() -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    let cert_file = env::var_os("SSL_CERT_FILE");
    let cert_dir = env::var_os("SSL_CERT_DIR");
    reject_environment_selected_native_roots(cert_file.as_deref(), cert_dir.as_deref())?;
    let result = rustls_native_certs::load_native_certs();
    if result.certs.is_empty() {
        let details = result.errors.first().map_or_else(
            || "no platform certificates found".to_string(),
            ToString::to_string,
        );
        return Err(format!(
            "load system trust roots: {details}; pass --ca <PEM> explicitly"
        ));
    }
    if !result.errors.is_empty() {
        eprintln!(
            "[atp] warning: loaded {} system trust root(s) with {} rejected certificate(s)",
            result.certs.len(),
            result.errors.len()
        );
    }
    Ok(result.certs)
}

#[cfg(all(feature = "tls", not(feature = "atp-cli")))]
fn load_native_root_certs() -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    Err("this atp build has no native trust-root support; pass --ca <PEM> explicitly".to_string())
}

/// Load a single PEM private key from `path`.
#[cfg(feature = "tls")]
fn load_private_key(
    path: &std::path::Path,
) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};

    let pem = std::fs::read(path).map_err(|e| format!("read key {}: {e}", path.display()))?;
    let mut reader = std::io::BufReader::new(pem.as_slice());
    PrivateKeyDer::pem_reader_iter(&mut reader)
        .next()
        .transpose()
        .map_err(|e| format!("parse key in {}: {}", path.display(), pem_error_message(e)))?
        .ok_or_else(|| format!("no private key found in {}", path.display()))
}

#[cfg(feature = "tls")]
fn format_quic_tls_config_error(
    role: &str,
    err: &asupersync::net::quic_native::tls::QuicTlsError,
) -> String {
    format!("build QUIC {role} TLS config: {err:?}")
}

#[cfg(feature = "tls")]
fn quic_cli_client_config(
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    pinned_leafs: Vec<rustls::pki_types::CertificateDer<'static>>,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ClientConfig>, asupersync::net::quic_native::tls::QuicTlsError> {
    quic_cli_client_config_with_provider(roots, pinned_leafs, alpn, None)
}

#[cfg(feature = "tls")]
fn quic_cli_client_config_with_provider(
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    pinned_leafs: Vec<rustls::pki_types::CertificateDer<'static>>,
    alpn: Vec<Vec<u8>>,
    explicit_provider: Option<&Arc<rustls::crypto::CryptoProvider>>,
) -> Result<Arc<rustls::ClientConfig>, asupersync::net::quic_native::tls::QuicTlsError> {
    let provider = asupersync::tls::resolve_crypto_provider(explicit_provider).map_err(|_| {
        asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
            provider: "rustls-quic-handshake",
            code: "client_crypto_provider_unavailable",
        }
    })?;
    let mut root_store = rustls::RootCertStore::empty();
    if pinned_leafs.is_empty() {
        let (accepted, rejected) = root_store.add_parsable_certificates(roots);
        if accepted == 0 {
            return Err(
                asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
                    provider: "rustls-quic-handshake",
                    code: "client_no_valid_native_roots",
                },
            );
        }
        if rejected > 0 {
            eprintln!(
                "[atp] warning: ignored {rejected} malformed or unsupported system trust root(s)"
            );
        }
    } else {
        for cert in roots {
            root_store.add(cert).map_err(|_| {
                asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
                    provider: "rustls-quic-handshake",
                    code: "client_root_add_failed",
                }
            })?;
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(
            |_| asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
                provider: "rustls-quic-handshake",
                code: "client_protocol_versions",
            },
        )?;
    let mut config = if pinned_leafs.is_empty() {
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            provider,
        )
        .build()
        .map_err(|_| {
            asupersync::net::quic_native::tls::QuicTlsError::CryptoProviderFailure {
                provider: "rustls-quic-handshake",
                code: "client_verifier_build_failed",
            }
        })?;
        let verifier =
            asupersync::net::quic_native::handshake_driver::webpki_server_verifier_with_exact_leaf_fallback(
                webpki,
                pinned_leafs,
            );
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

/// Best-effort default SNI: the host portion of a `host:port` target.
fn default_server_name(target: &str) -> String {
    let target = target.trim();
    let host = if let Some(after_open) = target.strip_prefix('[') {
        match after_open.split_once(']') {
            Some((host, "")) => host,
            Some((host, after_close))
                if after_close.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                }) =>
            {
                host
            }
            None => target,
            _ => target,
        }
    } else {
        match target.rsplit_once(':') {
            Some((host, port))
                if target.matches(':').count() == 1
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit()) =>
            {
                host
            }
            _ => target,
        }
    };
    host.to_string()
}

#[cfg(feature = "tls")]
fn quic_server_name(name: String) -> Result<rustls::pki_types::ServerName<'static>, String> {
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::from(ip));
    }

    rustls::pki_types::ServerName::try_from(name.clone())
        .map_err(|e| format!("invalid --server-name {name:?}: {e}"))
}

fn default_quic_server_name_for_ssh(remote: &RemoteTarget) -> String {
    default_server_name(ssh_host_without_user(&remote.ssh_host))
}

/// Resolve the effective RaptorQ symbol size for a transport.
///
/// An explicit `--symbol-size` always wins (and still fails closed downstream
/// when it cannot fit the transport, e.g. > 1144 on QUIC). Without one, each
/// transport gets a default that just works: 1400 on rq, and the largest
/// payload that fits one QUIC DATAGRAM on quic — so users never have to size
/// symbols by hand.
fn resolved_symbol_size(explicit: Option<u16>, quic: bool) -> u16 {
    explicit.unwrap_or(if quic {
        asupersync::net::atp::transport_quic::QUIC_DEFAULT_SYMBOL_SIZE
    } else {
        DEFAULT_SYMBOL_SIZE
    })
}

/// Apply the direct QUIC/TLS authentication posture to a base QUIC config.
#[cfg(feature = "tls")]
fn quic_with_transport_auth(
    base: asupersync::net::atp::transport_quic::QuicConfig,
    rq_auth_key_hex: Option<&str>,
    rq_allow_unauthenticated_lab: bool,
) -> Result<asupersync::net::atp::transport_quic::QuicConfig, String> {
    let base = base.use_transport_authenticated_symbols();
    let configured_key = configured_rq_auth_key(rq_auth_key_hex);
    if rq_allow_unauthenticated_lab && configured_key.is_some() {
        return Err(format!(
            "--rq-allow-unauthenticated-lab conflicts with --rq-auth-key-hex/{RQ_AUTH_ENV}"
        ));
    }
    if let Some(key_hex) = configured_key {
        let key = auth_key_from_configured_hex(key_hex.as_str())?;
        return Ok(base.with_delta_control_auth(SecurityContext::new(key)));
    }
    Ok(base)
}

#[cfg(feature = "tls")]
fn quic_with_resolved_auth(
    base: asupersync::net::atp::transport_quic::QuicConfig,
    auth: &RqAuthChoice,
) -> asupersync::net::atp::transport_quic::QuicConfig {
    let base = base.use_transport_authenticated_symbols();
    match auth {
        RqAuthChoice::Key(key) => base.with_delta_control_auth(SecurityContext::new(key.clone())),
        RqAuthChoice::UnauthenticatedLab => base,
    }
}

/// How long the peer may be silent. An attempt that can be resumed ends soon, since a receiver
/// that waits for a sender which is gone is in the way of the next attempt. This is less than
/// the default of `--quic-handshake-timeout-ms`, with which that attempt waits for it.
#[cfg(feature = "tls")]
fn quic_idle_timeout(resume: bool) -> Duration {
    if resume {
        Duration::from_secs(20)
    } else {
        asupersync::net::atp::transport_quic::DEFAULT_IDLE_TIMEOUT
    }
}

/// Build the sending QUIC config: client TLS trust + transport auth + tuning.
#[cfg(feature = "tls")]
fn quic_source_config(
    args: &SendArgs,
    auth_override: Option<&RqAuthChoice>,
) -> Result<asupersync::net::atp::transport_quic::QuicConfig, String> {
    use asupersync::net::atp::transport_quic::QuicConfig;
    let symbol_size = resolved_symbol_size(args.symbol_size, true);
    let base = QuicConfig {
        symbol_size,
        max_block_size: args.max_block_size.effective_for_quic(symbol_size)?,
        repair_overhead: args.repair_overhead.max(1.0),
        round0_loss_target: normalize_loss_pct(args.rq_round0_loss_pct, "--rq-round0-loss-pct")?,
        max_transfer_bytes: args.max_bytes,
        enable_delta: cli_quic_delta_enabled(args.no_delta),
        bwlimit_bps: normalize_bwlimit_bps(args.bwlimit_bps)?,
        handshake_timeout: Duration::from_millis(args.quic_handshake_timeout_ms),
        metadata_policy: selected_cli_opt_in_metadata_policy(args.preserve_xattrs),
        allow_special_files: args.allow_special_files,
        preserve_hardlinks: true,
        idle_timeout: quic_idle_timeout(args.resume),
        ..QuicConfig::default()
    };
    let cfg = match auth_override {
        Some(auth) => quic_with_resolved_auth(base, auth),
        None => quic_with_transport_auth(
            base,
            args.rq_auth_key_hex.as_deref(),
            args.rq_allow_unauthenticated_lab,
        )?,
    };
    validate_quic_delta_chunks_auth(
        args.quic_delta_chunks,
        args.quic_cdc_delta,
        args.quic_tree_delta,
        args.quic_resume,
        &cfg,
    )?;
    validate_quic_delta_chunks_auth(false, false, false, args.resume, &cfg)
        .map_err(naming_resume)?;
    Ok(cfg)
}

/// Build the sending QUIC config: client TLS trust + transport auth + tuning.
#[cfg(feature = "tls")]
fn quic_config_send(
    args: &SendArgs,
    auth_override: Option<&RqAuthChoice>,
) -> Result<asupersync::net::atp::transport_quic::QuicConfig, String> {
    use asupersync::net::atp::transport_quic::native_link::QuicClientTls;
    use asupersync::net::quic_native::handshake_driver::ATP_QUIC_ALPN;

    let (roots, pinned_leafs) = match args.ca.as_deref() {
        Some(path) => {
            let roots = load_cert_chain(path)?;
            let pinned_leafs = roots.clone();
            (roots, pinned_leafs)
        }
        None => (load_native_root_certs()?, Vec::new()),
    };
    let name = args
        .server_name
        .clone()
        .unwrap_or_else(|| default_server_name(&args.target));
    let server_name = quic_server_name(name)?;
    let config = quic_cli_client_config(roots, pinned_leafs, vec![ATP_QUIC_ALPN.to_vec()])
        .map_err(|e| format_quic_tls_config_error("client", &e))?;

    let mut cfg = quic_source_config(args, auth_override)?;
    cfg.client_tls = Some(QuicClientTls {
        server_name,
        config,
    });
    Ok(cfg)
}

/// Build the receiving QUIC config: server cert/key + transport auth + tuning.
#[cfg(feature = "tls")]
fn quic_config_recv(
    args: &RecvArgs,
    auth_override: Option<&RqAuthChoice>,
) -> Result<asupersync::net::atp::transport_quic::QuicConfig, String> {
    use asupersync::net::atp::transport_quic::{QuicConfig, native_link::QuicServerTls};
    use asupersync::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, server_config};

    let cert_path = args.server_cert.as_deref().ok_or_else(|| {
        "atp recv --transport quic requires --server-cert <PEM chain>".to_string()
    })?;
    let key_path = args
        .server_key
        .as_deref()
        .ok_or_else(|| "atp recv --transport quic requires --server-key <PEM key>".to_string())?;
    let cert_chain = load_cert_chain(cert_path)?;
    let key = load_private_key(key_path)?;
    let config = server_config(cert_chain, key, vec![ATP_QUIC_ALPN.to_vec()])
        .map_err(|e| format_quic_tls_config_error("server", &e))?;

    let symbol_size = resolved_symbol_size(args.symbol_size, true);
    let base = QuicConfig {
        symbol_size,
        max_block_size: args.max_block_size.effective_for_quic(symbol_size)?,
        repair_overhead: args.repair_overhead.max(1.0),
        round0_loss_target: normalize_loss_pct(args.rq_round0_loss_pct, "--rq-round0-loss-pct")?,
        max_transfer_bytes: args.max_bytes,
        enable_delta: cli_quic_delta_enabled(args.no_delta),
        accept_timeout: recv_listen_timeout(args)?,
        handshake_timeout: Duration::from_millis(args.quic_handshake_timeout_ms),
        metadata_policy: selected_cli_opt_in_metadata_policy(args.preserve_xattrs),
        allow_special_files: args.allow_special_files,
        preserve_hardlinks: true,
        idle_timeout: quic_idle_timeout(args.resume),
        ..QuicConfig::default()
    };
    let mut cfg = match auth_override {
        Some(auth) => quic_with_resolved_auth(base, auth),
        None => quic_with_transport_auth(
            base,
            args.rq_auth_key_hex.as_deref(),
            args.rq_allow_unauthenticated_lab,
        )?,
    };
    validate_quic_delta_chunks_auth(
        args.quic_delta_chunks,
        args.quic_cdc_delta,
        args.quic_tree_delta,
        args.quic_resume,
        &cfg,
    )?;
    validate_quic_delta_chunks_auth(false, false, false, args.resume, &cfg)
        .map_err(naming_resume)?;
    cfg.server_tls = Some(QuicServerTls { config });
    Ok(cfg)
}

#[derive(Clone, PartialEq, Eq)]
enum RqAuthChoice {
    Key(AuthKey),
    UnauthenticatedLab,
}

impl std::fmt::Debug for RqAuthChoice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(_) => formatter.write_str("Key([REDACTED])"),
            Self::UnauthenticatedLab => formatter.write_str("UnauthenticatedLab"),
        }
    }
}

fn configured_rq_auth_key(explicit_key_hex: Option<&str>) -> Option<SecretString> {
    if let Some(key) = explicit_key_hex
        .map(str::trim)
        .filter(|key| !key.is_empty())
    {
        return Some(SecretString::new(key));
    }
    env::var(RQ_AUTH_ENV).ok().and_then(|key| {
        if key.trim().is_empty() {
            None
        } else {
            Some(SecretString::from_string(key))
        }
    })
}

fn resolve_rq_auth_choice(
    explicit_key_hex: Option<&str>,
    allow_unauthenticated_lab: bool,
    generate_if_missing: bool,
) -> Result<RqAuthChoice, String> {
    let explicit_key = explicit_key_hex.map(SecretString::new);
    resolve_rq_auth_choice_owned(explicit_key, allow_unauthenticated_lab, generate_if_missing)
}

fn resolve_rq_auth_choice_owned(
    explicit_key_hex: Option<SecretString>,
    allow_unauthenticated_lab: bool,
    generate_if_missing: bool,
) -> Result<RqAuthChoice, String> {
    let configured_key = explicit_key_hex.or_else(|| configured_rq_auth_key(None));

    if allow_unauthenticated_lab {
        if configured_key.is_some() {
            return Err(format!(
                "--rq-allow-unauthenticated-lab conflicts with --rq-auth-key-hex/{RQ_AUTH_ENV}"
            ));
        }
        return Ok(RqAuthChoice::UnauthenticatedLab);
    }

    if let Some(key_hex) = configured_key {
        return auth_key_from_configured_hex(key_hex.as_str()).map(RqAuthChoice::Key);
    }

    if generate_if_missing {
        return generate_rq_auth_key().map(RqAuthChoice::Key);
    }

    Err(format!(
        "RQ transport requires symbol authentication: read a key with --rq-auth-key-stdin, \
         set {RQ_AUTH_ENV}, pass --rq-auth-key-hex <64-hex>, use SSH bootstrap so atp can generate a per-transfer key, \
         or explicitly pass --rq-allow-unauthenticated-lab for loopback/lab only"
    ))
}

fn config_with_rq_auth(config: RqConfig, auth: &RqAuthChoice) -> RqConfig {
    match auth {
        RqAuthChoice::Key(key) => config.with_symbol_auth(SecurityContext::new(key.clone())),
        RqAuthChoice::UnauthenticatedLab => config.allow_unauthenticated_for_trusted_transport(),
    }
}

#[cfg(test)]
fn normalize_rq_auth_key_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let key_hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let _ = auth_key_from_hex(key_hex)?;
    Ok(key_hex.to_ascii_lowercase())
}

fn auth_key_from_configured_hex(raw: &str) -> Result<AuthKey, String> {
    let trimmed = raw.trim();
    auth_key_from_hex(trimmed.strip_prefix("0x").unwrap_or(trimmed))
}

fn auth_key_from_hex(key_hex: &str) -> Result<AuthKey, String> {
    if key_hex.len() != AUTH_KEY_SIZE * 2 {
        return Err(format!(
            "RQ auth key must be exactly {} hex characters for a {AUTH_KEY_SIZE}-byte key",
            AUTH_KEY_SIZE * 2
        ));
    }
    if !key_hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("RQ auth key must contain only hexadecimal characters".to_string());
    }

    let mut bytes = [0u8; AUTH_KEY_SIZE];
    let result = hex::decode_to_slice(key_hex, &mut bytes)
        .map_err(|err| format!("decode RQ auth key hex: {err}"))
        .and_then(|()| {
            // The library's weak-key diagnostic names the offending byte value
            // and its frequency; a rejected key is still key material, so the
            // CLI reports a fixed message and never echoes any of it.
            AuthKey::from_bytes(bytes).map_err(|_| {
                "RQ auth key rejected: the key does not meet the entropy requirements; \
                 generate a fresh random 32-byte key"
                    .to_string()
            })
        });
    bytes.zeroize();
    result
}

fn generate_rq_auth_key() -> Result<AuthKey, String> {
    for _ in 0..128 {
        let mut bytes = [0u8; AUTH_KEY_SIZE];
        if let Err(error) = getrandom::fill(&mut bytes) {
            bytes.zeroize();
            return Err(format!("generate RQ auth key: {error}"));
        }
        let candidate = AuthKey::from_bytes(bytes);
        bytes.zeroize();
        if let Ok(key) = candidate {
            return Ok(key);
        }
    }
    Err("generated 128 candidate RQ auth keys, but all failed entropy validation".to_string())
}

fn generate_rq_auth_key_hex() -> Result<String, String> {
    generate_rq_auth_key().map(|key| hex::encode(key.as_bytes()))
}

/// Read exactly one newline-terminated RQ key from a bounded secret channel.
/// The temporary encoded bytes are zeroized before this function returns.
fn read_rq_auth_key_stdin<R: BufRead>(reader: &mut R) -> Result<AuthKey, String> {
    const HEX_BYTES: usize = AUTH_KEY_SIZE * 2;
    let mut encoded = [0u8; HEX_BYTES + 3];
    let mut used = 0;
    let terminated = loop {
        if used == encoded.len() {
            break false;
        }
        match reader.fill_buf() {
            Ok([]) => break false,
            Ok(available) => {
                let through_newline = available
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(available.len(), |index| index + 1);
                let remaining = encoded.len().saturating_sub(used);
                if through_newline > remaining {
                    reader.consume(remaining);
                    used += remaining;
                    break false;
                }
                encoded[used..used + through_newline]
                    .copy_from_slice(&available[..through_newline]);
                reader.consume(through_newline);
                used += through_newline;
                if encoded[used - 1] == b'\n' {
                    break true;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                encoded.zeroize();
                return Err(format!("read RQ authentication key from stdin: {error}"));
            }
        }
    };

    let key_end = match (terminated, &encoded[..used]) {
        (true, bytes) if bytes.len() == HEX_BYTES + 1 && bytes[HEX_BYTES] == b'\n' => {
            Some(HEX_BYTES)
        }
        (true, bytes)
            if bytes.len() == HEX_BYTES + 2
                && bytes[HEX_BYTES] == b'\r'
                && bytes[HEX_BYTES + 1] == b'\n' =>
        {
            Some(HEX_BYTES)
        }
        _ => None,
    };
    let result = key_end
        .ok_or_else(|| {
            format!(
                "RQ authentication key stdin must contain exactly {HEX_BYTES} hex characters followed by a newline"
            )
        })
        .and_then(|end| {
            std::str::from_utf8(&encoded[..end])
                .map_err(|_| "RQ authentication key stdin must be UTF-8 hex".to_string())
                .and_then(auth_key_from_hex)
        });
    encoded.zeroize();
    result
}

fn resolve_rq_auth_choice_with_stdin<R: BufRead>(
    explicit_key_hex: Option<SecretString>,
    allow_unauthenticated_lab: bool,
    read_stdin: bool,
    reader: &mut R,
) -> Result<RqAuthChoice, String> {
    if !read_stdin {
        return resolve_rq_auth_choice_owned(explicit_key_hex, allow_unauthenticated_lab, false);
    }
    validate_rq_stdin_choice(explicit_key_hex.is_some(), allow_unauthenticated_lab)?;
    read_rq_auth_key_stdin(reader).map(RqAuthChoice::Key)
}

fn validate_rq_stdin_choice(
    explicit_key: bool,
    allow_unauthenticated_lab: bool,
) -> Result<(), String> {
    if explicit_key {
        return Err("--rq-auth-key-stdin conflicts with --rq-auth-key-hex".to_string());
    }
    if allow_unauthenticated_lab {
        return Err(
            "--rq-auth-key-stdin conflicts with --rq-allow-unauthenticated-lab".to_string(),
        );
    }
    Ok(())
}

fn build_runtime(workers: usize) -> Result<asupersync::runtime::Runtime, String> {
    // The RQ transport needs a real platform reactor for efficient UDP I/O; the
    // TCP transport benefits from it too. Enable it for both.
    // A blocking pool is required for CPU-bound fan-out (parallel RaptorQ per-block encode/decode,
    // F3/F6.3): without it `Cx::spawn_blocking` silently runs inline on a worker, capping parallelism
    // at `worker_threads`. Size it from the host parallelism so the encode/decode can use the cores.
    if workers > 64 {
        return Err("--workers must be at most 64".to_string());
    }
    let max_blocking = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(workers.max(2), 64);
    RuntimeBuilder::multi_thread()
        .worker_threads(workers.max(1))
        .enable_platform_reactor(true)
        .blocking_threads(workers.max(2), max_blocking)
        .build()
        .map_err(|e| format!("build runtime: {e}"))
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string(value) {
        Ok(json) => println!("{json}"),
        Err(err) => eprintln!("{{\"error\":\"json: {err}\"}}"),
    }
}

fn throughput_bytes_per_sec(bytes: u64, elapsed: Option<Duration>) -> Option<u64> {
    let elapsed = elapsed?;
    let micros = elapsed.as_micros();
    if micros == 0 {
        return None;
    }
    let rate = u128::from(bytes).saturating_mul(1_000_000) / micros;
    Some(rate.min(u128::from(u64::MAX)) as u64)
}

fn atp_metrics_json(
    bytes: u64,
    symbols_sent: Option<u64>,
    symbols_accepted: Option<u64>,
    feedback_rounds: u32,
    decode_count: Option<u64>,
    decode_micros: Option<u64>,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "bytes": bytes,
        "elapsed_micros": elapsed.map(|duration| {
            let micros = duration.as_micros();
            micros.min(u128::from(u64::MAX)) as u64
        }),
        "throughput_bytes_per_sec": throughput_bytes_per_sec(bytes, elapsed),
        "symbols_sent": symbols_sent,
        "symbols_accepted": symbols_accepted,
        "feedback_rounds": feedback_rounds,
        "decode_count": decode_count,
        "decode_micros": decode_micros,
        "chosen_fanout": chosen_fanout,
        "ring_peak_occupancy": Option::<u64>::None,
        "ring_avg_occupancy": Option::<u64>::None,
        "drop_count": Option::<u64>::None,
        "park_count": Option::<u64>::None,
    })
}

fn print_atp_metrics_line(
    direction: &str,
    transport: Transport,
    bytes: u64,
    symbols_sent: Option<u64>,
    symbols_accepted: Option<u64>,
    feedback_rounds: u32,
    decode_micros: Option<u64>,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) {
    let throughput = throughput_bytes_per_sec(bytes, elapsed)
        .map_or_else(|| "n/a".to_string(), |value| value.to_string());
    let symbols_sent = symbols_sent.map_or_else(|| "n/a".to_string(), |value| value.to_string());
    let symbols_accepted =
        symbols_accepted.map_or_else(|| "n/a".to_string(), |value| value.to_string());
    let decode_micros = decode_micros.map_or_else(|| "n/a".to_string(), |value| value.to_string());
    eprintln!(
        "[atp] progress metrics direction={direction} transport={} bytes={bytes} \
         throughput_bytes_per_sec={throughput} symbols_sent={symbols_sent} \
         symbols_accepted={symbols_accepted} feedback_rounds={feedback_rounds} \
         decode_micros={decode_micros} fanout={chosen_fanout} \
         ring_peak_occupancy=n/a ring_avg_occupancy=n/a drop_count=n/a park_count=n/a",
        transport.cli_arg(),
    );
}

fn print_rq_udp_send_acceleration_line(report: &transport_rq::UdpSendAccelerationReport) {
    eprintln!(
        "[atp] progress rq_udp_send_acceleration flushes={} datagrams={} \
         payload_bytes={} native_batch_flushes={} native_batch_datagrams={} \
         gso_flushes={} gso_datagrams={} fallback_flushes={} fallback_datagrams={} \
         partial_flushes={} error_flushes={}",
        report.flushes,
        report.datagrams,
        report.payload_bytes,
        report.native_batch_flushes,
        report.native_batch_datagrams,
        report.gso_flushes,
        report.gso_datagrams,
        report.fallback_flushes,
        report.fallback_datagrams,
        report.partial_flushes,
        report.error_flushes,
    );
}

fn deduplicate_resolved_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    let mut seen = BTreeSet::new();
    addresses
        .into_iter()
        .filter(|address| seen.insert(*address))
        .collect()
}

fn resolve(target: &str) -> Result<Vec<SocketAddr>, String> {
    let addresses = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve {target}: {e}"))?;
    let addresses = deduplicate_resolved_addresses(addresses);
    if addresses.is_empty() {
        Err(format!("{target} resolved to no addresses"))
    } else {
        Ok(addresses)
    }
}

fn send_filter(args: &SendArgs) -> FilterSet {
    args.selection.compile()
}

fn run_send(mut args: SendArgs) -> Result<(), String> {
    args.no_delta |= args.delta == Delta::Off;
    validate_rq_control_options(
        args.transport,
        args.rq_authenticated_control,
        args.rq_delta_chunks,
        args.rq_cdc_delta,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
    )?;
    validate_quic_delta_chunks_options(
        args.transport,
        args.quic_delta_chunks,
        args.quic_cdc_delta,
        args.quic_tree_delta,
        args.quic_resume,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
        args.compress,
    )?;
    validate_resume_option(
        args.resume,
        args.transport,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
        args.compress,
    )?;
    validate_transport_metadata_options(
        args.transport,
        args.preserve_xattrs,
        args.allow_special_files,
    )?;
    validate_requested_bwlimit_transport(args.transport, args.bwlimit_bps)?;
    validate_requested_compression(args.transport, args.compress)?;
    mirror::validate(&args)?;
    if args.quic_tree_delta {
        let metadata = fs::symlink_metadata(&args.source)
            .map_err(|error| format!("inspect delta source {}: {error}", args.source.display()))?;
        if !metadata.is_dir() {
            return Err(
                "--quic-tree-delta requires a directory; regular files, symlinks, and special \
                 files are not supported in this mode"
                    .to_string(),
            );
        }
    }
    if args.resume {
        let metadata = fs::symlink_metadata(&args.source)
            .map_err(|error| format!("inspect source {}: {error}", args.source.display()))?;
        if !(metadata.is_file() || metadata.is_dir()) {
            return Err("--resume requires a regular file or a directory".to_string());
        }
    }
    let rq_chunks = args.rq_delta_chunks || args.rq_cdc_delta;
    let strict_rq = args.rq_authenticated_control || rq_chunks;
    if strict_rq
        || args.quic_delta_chunks
        || args.quic_cdc_delta
        || (args.quic_resume && !args.quic_tree_delta)
    {
        let option = if args.quic_resume {
            "--quic-resume"
        } else if args.rq_delta_chunks {
            "--rq-delta-chunks"
        } else if args.rq_cdc_delta {
            "--rq-cdc-delta"
        } else if args.rq_authenticated_control {
            "--rq-authenticated-control"
        } else if args.quic_cdc_delta {
            "--quic-cdc-delta"
        } else {
            "--quic-delta-chunks"
        };
        let metadata = fs::symlink_metadata(&args.source)
            .map_err(|error| format!("inspect delta source {}: {error}", args.source.display()))?;
        let allow_tree = args.rq_authenticated_control && !rq_chunks;
        if !(metadata.is_file() || (allow_tree && metadata.is_dir()))
            || (strict_rq
                && path_is_link_or_reparse_sync(&args.source).map_err(|error| {
                    format!("inspect delta source {}: {error}", args.source.display())
                })?)
        {
            if allow_tree {
                return Err(format!("{option} requires a regular file or directory"));
            }
            return Err(format!(
                "{option} requires one regular file; directories, symlinks, and special \
                 files are not supported in this mode"
            ));
        }
        if rq_chunks && metadata.len() > transport_rq::MAX_FIXED_DELTA_BYTES {
            return Err(format!(
                "{option} source exceeds the fixed RQ manifest limit of {} bytes",
                transport_rq::MAX_FIXED_DELTA_BYTES,
            ));
        }
    }
    validate_user_transfer_namespace_filtered(&args.source, &send_filter(&args))?;
    validate_auto_security_policy(&args)?;
    if args.ssh_tunnel || args.ssh_stdio {
        let option = if args.ssh_stdio {
            "--ssh-stdio"
        } else {
            "--ssh-tunnel"
        };
        if !cfg!(unix) {
            return Err(format!("{option} requires a Unix sender"));
        }
        if args.transport != Transport::Tcp {
            return Err(format!("{option} requires --transport tcp"));
        }
        if args.ssh_stdio && args.remote_shell == RemoteShell::Powershell {
            return Err("--ssh-stdio requires a Unix remote with a POSIX shell".to_owned());
        }
        let remote = RemoteTarget::parse(&args.target)
            .ok_or_else(|| format!("{option} requires an SSH target such as user@host:/path"))?;
        if args.dry_run {
            return run_send_dry_run(&args);
        }
        #[cfg(unix)]
        return push_tunnel::run(args, remote);
        #[cfg(not(unix))]
        let _ = remote;
    }
    // `--dry-run` computes the transfer plan from the source and prints it
    // without resolving the target or opening any socket (rsync `--dry-run`).
    if args.dry_run {
        return run_send_dry_run(&args);
    }
    if args.rq_auth_key_stdin
        && !matches!(
            args.transport,
            Transport::Rq | Transport::Quic | Transport::Auto
        )
    {
        return Err(
            "--rq-auth-key-stdin is valid only with --transport rq, quic, or auto".to_string(),
        );
    }
    let prepared_auth = if args.rq_auth_key_stdin {
        let stdin = std::io::stdin();
        Some(resolve_rq_auth_choice_with_stdin(
            args.rq_auth_key_hex.take().map(SecretString::from_string),
            args.rq_allow_unauthenticated_lab,
            true,
            &mut stdin.lock(),
        )?)
    } else {
        None
    };
    match resolve(&args.target) {
        Ok(addresses) => {
            validate_send_sparse_delivery(args.sparse_files, false)?;
            let rq_config_override = prepared_auth
                .as_ref()
                .filter(|_| matches!(args.transport, Transport::Rq | Transport::Auto))
                .map(|auth| rq_send_config_with_auth(&args, auth))
                .transpose()?;
            let quic_auth_override = matches!(args.transport, Transport::Quic | Transport::Auto)
                .then(|| prepared_auth.clone())
                .flatten();
            drop(prepared_auth);
            run_send_to_addrs(
                args,
                &addresses,
                true,
                rq_config_override,
                quic_auth_override,
            )
        }
        Err(resolve_error) => {
            if let Some(remote) = RemoteTarget::parse(&args.target) {
                validate_send_sparse_delivery(args.sparse_files, true)?;
                run_send_via_ssh(args, &remote, prepared_auth)
            } else {
                Err(resolve_error)
            }
        }
    }
}

fn validate_send_sparse_delivery(sparse_files: bool, ssh_bootstrap: bool) -> Result<(), String> {
    if sparse_files && !ssh_bootstrap {
        return Err(
            "--sparse-files on send requires an SSH target so the receiver can opt in".to_string(),
        );
    }
    Ok(())
}

fn validate_auto_security_policy(args: &SendArgs) -> Result<(), String> {
    if args.allow_plaintext_fallback && args.transport != Transport::Auto {
        return Err("--allow-plaintext-fallback is valid only with --transport auto".to_string());
    }
    Ok(())
}

/// asupersync-bi2462.126: `--transport tcp` is plaintext and unauthenticated, and its
/// integrity check trusts a manifest an on-path attacker can substitute. It is refused
/// toward (send) or on (recv/serve listen) any non-loopback address unless the caller
/// passes `--allow-plaintext`. Loopback keeps working without the flag; other transports
/// are unaffected (`auto` keeps its own `--allow-plaintext-fallback` opt-in).
fn validate_plaintext_tcp(
    transport: Transport,
    addresses: &[SocketAddr],
    allow_plaintext: bool,
    role: &str,
) -> Result<(), String> {
    if transport != Transport::Tcp || allow_plaintext {
        return Ok(());
    }
    match addresses.iter().find(|address| !address.ip().is_loopback()) {
        Some(address) => Err(format!(
            "refusing plaintext, unauthenticated --transport tcp {role} {address}: an on-path \
             attacker could substitute the manifest and the bytes. Use --transport quic (or \
             auto) for an authenticated, encrypted transfer, or pass --allow-plaintext to \
             accept the risk (loopback addresses never need it)"
        )),
        None => Ok(()),
    }
}

/// Print the transfer plan (file list, sizes, total bytes, Merkle root) the
/// transport *would* send, computed via a bounded-memory streaming hash pass
/// with no network I/O. RQ and QUIC also emit transport-owned content and
/// metadata roots; TCP retains the original transport-agnostic plan shape.
fn run_send_dry_run(args: &SendArgs) -> Result<(), String> {
    let runtime = build_runtime(args.workers)?;
    let source = args.source.clone();
    let filter = send_filter(args);
    // Use the shared transfer-plan config as the base, then overlay QUIC's
    // explicit xattr opt-in so dry-run reports the same metadata capture policy
    // as the real send. Chunking, symlink/dir/special handling, and hardlink
    // dedup otherwise remain identical.
    let mut cfg = tcp_config(args.max_bytes, false);
    cfg.metadata_policy = selected_cli_opt_in_metadata_policy(args.preserve_xattrs);
    let rq_cfg = (args.transport == Transport::Rq)
        .then(|| rq_dry_run_config(args))
        .transpose()?;
    #[cfg(feature = "tls")]
    let quic_cfg = (args.transport == Transport::Quic)
        .then(|| quic_source_config(args, None))
        .transpose()?;
    let plan_metadata_policy = rq_cfg.as_ref().map_or_else(
        || cfg.metadata_policy.clone(),
        |rq| rq.metadata_policy.clone(),
    );
    let plan_preserve_hardlinks = rq_cfg
        .as_ref()
        .map_or(cfg.preserve_hardlinks, |rq| rq.preserve_hardlinks);
    let (plan, transport_integrity) = runtime
        .block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("dry-run cx");
            let transport_integrity = if let Some(rq_cfg) = rq_cfg.as_ref() {
                let (flat_merkle_root_hex, metadata_commitment_hex) =
                    transport_rq::source_integrity_roots_filtered(&cx, &source, rq_cfg, &filter)
                        .await
                        .map_err(|error| error.to_string())?;
                Some((flat_merkle_root_hex, Some(metadata_commitment_hex)))
            } else {
                #[cfg(feature = "tls")]
                if let Some(quic_cfg) = quic_cfg.as_ref() {
                    let roots =
                        asupersync::net::atp::transport_quic::source_integrity_roots_filtered(
                            &cx, &source, quic_cfg, &filter,
                        )
                        .await
                        .map_err(|error| error.to_string())?;
                    Some(roots)
                } else {
                    None
                }
                #[cfg(not(feature = "tls"))]
                None
            };
            let plan = plan_transfer_filtered(
                &cx,
                &source,
                cfg.chunk_size,
                &plan_metadata_policy,
                plan_preserve_hardlinks,
                &filter,
            )
            .await
            .map_err(|error| error.to_string())?;
            Ok::<_, String>((plan, transport_integrity))
        }))
        .map_err(|e| e.to_string())?;
    enforce_transfer_size("send source", plan.total_bytes, args.max_bytes)?;
    let mut output = serde_json::to_value(&plan)
        .map_err(|error| format!("serialize dry-run transfer plan: {error}"))?;
    if let Some((flat_merkle_root_hex, metadata_commitment_hex)) = transport_integrity {
        output
            .as_object_mut()
            .expect("serialized transfer plan is an object")
            .insert(
                "transport_integrity".to_string(),
                serde_json::json!({
                    "transport": args.transport.cli_arg(),
                    "flat_merkle_root_hex": flat_merkle_root_hex,
                    "metadata_commitment_hex": metadata_commitment_hex,
                }),
            );
    }
    if args.rq_delta_chunks || args.rq_cdc_delta {
        output["requested_rq_chunking"] = serde_json::json!(if args.rq_cdc_delta {
            "content_defined"
        } else {
            "fixed"
        });
    }
    if args.ssh_stdio {
        output["path"] = serde_json::json!("ssh-stdio");
    } else if args.ssh_tunnel {
        output["path"] = serde_json::json!("ssh");
    }
    if args.transport == Transport::Auto {
        output["requested_transport"] = serde_json::json!("auto");
        output["permitted_transports"] = serde_json::json!(
            auto_send_order(args, false)
                .iter()
                .map(|transport| transport.cli_arg())
                .collect::<Vec<_>>()
        );
    }
    print_json(&output);
    Ok(())
}

fn enforce_transfer_size(label: &str, total_bytes: u64, max_bytes: u64) -> Result<(), String> {
    if total_bytes > max_bytes {
        return Err(format!(
            "{label} is {total_bytes} bytes which exceeds --max-bytes {max_bytes}"
        ));
    }
    Ok(())
}

// ─── Channel bonding: `atp bond-donate` / `bond-recv` / `bond-pull` ─────────

/// Run one donor leg of a bonded multi-donor transfer (z01bbr Phase F, donor
/// side): derive the shared descriptor from the LOCAL source bytes, then run
/// the full [`transport_rq::donate_bonded_with_options`] control loop — enroll on the
/// receiver's TCP control plane (which assigns this donor's index/count and
/// UDP endpoints), spray the assigned fountain slice, and serve aggregated
/// NeedMore feedback until the receiver broadcasts its commit receipt.
///
/// The donor byte proof inside the donate path re-hashes this host's bytes
/// against the descriptor (per-entry SHA-256 + merkle root) before any symbol
/// is sent, so a donor whose copy has drifted refuses instead of poisoning
/// the bonded fountain.
fn run_bond_donate(mut args: BondDonateArgs) -> Result<(), String> {
    let bwlimit_bps = normalize_bwlimit_bps(args.bwlimit_bps)?;
    let stdin = std::io::stdin();
    let rq_auth = resolve_rq_auth_choice_with_stdin(
        args.rq_auth_key_hex.take().map(SecretString::from_string),
        args.rq_allow_unauthenticated_lab,
        args.rq_auth_key_stdin,
        &mut stdin.lock(),
    )?;
    let control_addrs = resolve(&args.to)?;
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let config = rq_config_base(
        args.max_bytes,
        symbol_size,
        DEFAULT_UDP_FANOUT,
        args.max_block_size.effective(symbol_size)?,
        args.repair_overhead,
        0.0,
        DEFAULT_ROUND_TAIL_DRAIN_MS,
    )?;
    let config = config_with_rq_auth(config, &rq_auth);
    let auth_key_id = bond_auth_key_id_for_choice(&rq_auth);
    drop(rq_auth);
    let runtime = build_runtime(args.workers)?;
    let source = args.source.clone();
    let max_bytes = args.max_bytes;
    let start = Instant::now();
    let descriptor_config = config.clone();
    let descriptor_source = source.clone();
    let (descriptor, source_root) = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("bond donor cx");
        let descriptor = derive_bond_transfer_descriptor(
            &cx,
            &descriptor_source,
            &descriptor_config,
            max_bytes,
            auth_key_id,
        )
        .await?;
        let source_root = bond_source_root(&descriptor_source)?;
        Ok::<_, String>((descriptor, source_root))
    }))?;
    let symbols_over_control = args.symbols_over_control;
    let report = try_address_candidates(Transport::Rq, &control_addrs, |control_addr| {
        let descriptor = descriptor.clone();
        let source_root = source_root.clone();
        let config = config.clone();
        runtime
            .block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("bond donor cx");
                let options =
                    transport_rq::BondedSendOptions::new().with_bandwidth_limit(bwlimit_bps);
                if symbols_over_control {
                    transport_rq::donate_bonded_over_control_with_options(
                        &cx,
                        &descriptor,
                        control_addr,
                        &source_root,
                        config,
                        options,
                    )
                    .await
                } else {
                    transport_rq::donate_bonded_with_options(
                        &cx,
                        &descriptor,
                        control_addr,
                        &source_root,
                        config,
                        options,
                    )
                    .await
                }
            }))
            .map_err(classify_rq_send_failure)
    })
    .map_err(|failure| failure.message)?;
    let elapsed = start.elapsed();
    if symbols_over_control {
        eprintln!(
            "[atp] progress metrics direction=bond-donate transport=rq \
             symbol_transport=control-stream bytes=n/a throughput_bytes_per_sec=n/a \
             symbols_sent={} symbols_accepted={} feedback_rounds={} fanout=1",
            report.symbols_sent, report.receipt.symbols_accepted, report.feedback_rounds,
        );
    } else {
        print_atp_metrics_line(
            "bond-donate",
            Transport::Rq,
            report.spray.udp_send_acceleration.payload_bytes,
            Some(report.symbols_sent),
            Some(report.receipt.symbols_accepted),
            report.feedback_rounds,
            None,
            report.spray.receiver_endpoints.len(),
            Some(elapsed),
        );
        print_rq_udp_send_acceleration_line(&report.spray.udp_send_acceleration);
    }
    print_json(&bond_donate_json(
        &report,
        Some(elapsed),
        symbols_over_control,
    ));
    if report.receipt.committed {
        Ok(())
    } else {
        Err(format!(
            "bonded receiver did not commit: {}",
            report
                .receipt
                .reason
                .as_deref()
                .unwrap_or("verification failed")
        ))
    }
}

/// The donor-leg body `atp bond-donate` runs (and the in-process donor leg the
/// bonded e2e drives): derive the agreed descriptor from local bytes, then run
/// the full enrollment + spray + feedback loop against the receiver's control
/// address.
#[cfg(test)]
async fn bond_donate_transfer(
    cx: &Cx,
    source: &Path,
    control_addr: SocketAddr,
    config: RqConfig,
    max_bytes: u64,
    auth_key_id: Option<String>,
) -> Result<transport_rq::BondedDonateReport, String> {
    let descriptor =
        derive_bond_transfer_descriptor(cx, source, &config, max_bytes, auth_key_id).await?;
    let source_root = bond_source_root(source)?;
    transport_rq::donate_bonded(cx, &descriptor, control_addr, &source_root, config)
        .await
        .map_err(|error| error.to_string())
}

/// Run the bonded receiver leg (z01bbr Phase F, receiver side): derive the
/// agreed descriptor from a LOCAL byte-identical copy — the landed enrollment
/// protocol never transmits the descriptor, it only cross-checks agreement —
/// then enroll `--expect-donors` donors and drive [`transport_rq::receive_bonded`]
/// to a fail-closed commit.
fn run_bond_recv(mut args: BondRecvArgs) -> Result<(), String> {
    let minimum = bond_minimum_donors(args.expect_donors, args.min_donors)?;
    validate_receiver_sparse_platform(args.sparse_files)?;
    let receive_options = rq_receive_options(args.allow_special_files, args.sparse_files);
    let stdin = std::io::stdin();
    let rq_auth = resolve_rq_auth_choice_with_stdin(
        args.rq_auth_key_hex.take().map(SecretString::from_string),
        args.rq_allow_unauthenticated_lab,
        args.rq_auth_key_stdin,
        &mut stdin.lock(),
    )?;
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let config = rq_config_base(
        args.max_bytes,
        symbol_size,
        DEFAULT_UDP_FANOUT,
        args.max_block_size.effective(symbol_size)?,
        args.repair_overhead,
        0.0,
        DEFAULT_ROUND_TAIL_DRAIN_MS,
    )?;
    let mut config = config_with_rq_auth(config, &rq_auth);
    config.accept_timeout = recv_accept_timeout(args.accept_timeout_secs)?;
    let auth_key_id = bond_auth_key_id_for_choice(&rq_auth);
    drop(rq_auth);
    let chosen_fanout = config.udp_fanout.max(1);
    let udp_bind_ip = args
        .udp_bind
        .clone()
        .unwrap_or_else(|| args.listen.ip().to_string());
    let udp_advertise = args.udp_advertise.clone();
    let runtime = build_runtime(args.workers)?;
    let source = args.source.clone();
    let dest = args.dest.clone();
    let listen = args.listen;
    let expect_donors = args.expect_donors;
    let peer_id = args.peer_id.clone();
    let max_bytes = args.max_bytes;
    let start = Instant::now();
    let report = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("bond receiver cx");
        let descriptor =
            derive_bond_transfer_descriptor(&cx, &source, &config, max_bytes, auth_key_id).await?;
        bond_recv_serve(
            &cx,
            &descriptor,
            &dest,
            listen,
            &udp_bind_ip,
            &udp_advertise,
            minimum..=expect_donors,
            config,
            receive_options,
            &peer_id,
            None,
            None,
        )
        .await
    }))?;
    let elapsed = start.elapsed();
    print_atp_metrics_line(
        "bond-receive",
        Transport::Rq,
        report.bytes_received,
        None,
        Some(report.symbols_accepted),
        report.feedback_rounds,
        None,
        chosen_fanout,
        Some(elapsed),
    );
    print_json(&bond_recv_json(&report, chosen_fanout, Some(elapsed)));
    Ok(())
}

/// The receiver-leg body shared by `bond-recv` and `bond-pull`: create the
/// destination, bind the TCP control listener, print the readiness line, and
/// run the landed bonded receive loop to a fail-closed commit.
///
/// `on_bound` reports the actually-bound control address (for `--listen`
/// port 0 and the in-process orchestrator, which must not launch donors
/// before the listener exists).
#[allow(clippy::too_many_arguments)]
async fn bond_recv_serve(
    cx: &Cx,
    descriptor: &BondTransferDescriptor,
    dest: &Path,
    listen: SocketAddr,
    udp_bind_ip: &str,
    advertised_udp_ips: &[IpAddr],
    donors: std::ops::RangeInclusive<u32>,
    config: RqConfig,
    receive_options: transport_rq::RqReceiveOptions,
    peer_id: &str,
    on_bound: Option<mpsc::Sender<(SocketAddr, Cx)>>,
    preflight_timeout: Option<Duration>,
) -> Result<transport_rq::BondedReceiveReport, String> {
    create_receive_destination(dest).await?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!(
        "atp: bonded control listening on {bound} (udp on {udp_bind_ip}), dest {}, expecting {} donor(s), minimum {}",
        dest.display(),
        donors.end(),
        donors.start()
    );
    if let Some(ready) = on_bound {
        if ready.send((bound, cx.clone())).is_err() {
            return Err("bonded receiver owner stopped before binding completed".to_string());
        }
    }
    transport_rq::receive_bonded_with_enrollment_range(
        cx,
        descriptor,
        dest,
        &listener,
        udp_bind_ip,
        donors,
        config,
        peer_id,
        None,
        receive_options,
        advertised_udp_ips,
        preflight_timeout,
    )
    .await
    .map_err(|error| error.to_string())
}

/// Hidden helper backing `bond-pull`'s descriptor fetch: derive the bonded
/// descriptor from local source bytes and print it as one JSON line on stdout.
fn run_bond_descriptor(mut args: BondDescriptorArgs) -> Result<(), String> {
    let stdin = std::io::stdin();
    let rq_auth = resolve_rq_auth_choice_with_stdin(
        args.rq_auth_key_hex.take().map(SecretString::from_string),
        args.rq_allow_unauthenticated_lab,
        args.rq_auth_key_stdin,
        &mut stdin.lock(),
    )?;
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let config = rq_config_base(
        args.max_bytes,
        symbol_size,
        DEFAULT_UDP_FANOUT,
        args.max_block_size.effective(symbol_size)?,
        DEFAULT_REPAIR_OVERHEAD,
        0.0,
        DEFAULT_ROUND_TAIL_DRAIN_MS,
    )?;
    let config = config_with_rq_auth(config, &rq_auth);
    let auth_key_id = bond_auth_key_id_for_choice(&rq_auth);
    drop(rq_auth);
    let runtime = build_runtime(args.workers)?;
    let source = args.source.clone();
    let max_bytes = args.max_bytes;
    let descriptor = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("bond descriptor cx");
        derive_bond_transfer_descriptor(&cx, &source, &config, max_bytes, auth_key_id).await
    }))?;
    print_json(&descriptor);
    Ok(())
}

/// Only pre-transfer routing failures permit an automatic carrier change.
/// Authentication, malformed protocol data, and local configuration errors
/// must remain visible even though SSH would also carry authenticated symbols.
fn bond_probe_routing_failure(error: &RqError) -> bool {
    matches!(error, RqError::Io(error) if connect_only_io_error(error)
        || error.kind() == std::io::ErrorKind::TimedOut)
}

fn run_bond_probe(mut args: BondProbeArgs) -> Result<(), String> {
    let stdin = std::io::stdin();
    let rq_auth = resolve_rq_auth_choice_with_stdin(
        args.rq_auth_key_hex.take().map(SecretString::from_string),
        args.rq_allow_unauthenticated_lab,
        args.rq_auth_key_stdin,
        &mut stdin.lock(),
    )?;
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let config = rq_config_base(
        DEFAULT_MAX_TRANSFER_BYTES,
        symbol_size,
        DEFAULT_UDP_FANOUT,
        AUTO_MAX_BLOCK_SIZE,
        DEFAULT_REPAIR_OVERHEAD,
        0.0,
        DEFAULT_ROUND_TAIL_DRAIN_MS,
    )?;
    let config = config_with_rq_auth(config, &rq_auth);
    drop(rq_auth);
    let runtime = build_runtime(2)?;
    let transfer_id = args.transfer_id.clone();
    let control_addr = args.to;
    let timeout = Duration::from_millis(args.timeout_ms);
    let outcome = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("bond probe cx");
        transport_rq::probe_bonded_path(&cx, &transfer_id, control_addr, &config, timeout).await
    }));
    let report = match outcome {
        Ok(report) => report,
        Err(error) if bond_probe_routing_failure(&error) => transport_rq::BondedPathProbeReport {
            udp_reachable: false,
            receiver_endpoints: Vec::new(),
            confirmed_endpoints: 0,
            reason: Some(format!(
                "path probe timed out or route unavailable: {error}"
            )),
        },
        Err(error) => return Err(format!("bonded path probe refused: {error}")),
    };
    print_json(&serde_json::json!({
        "event": BOND_PATH_PROBE_EVENT,
        "transfer_id": args.transfer_id,
        "control_addr": control_addr,
        "probe": report,
    }));
    Ok(())
}

/// Number of donors accepted by one bonded receive.
fn validate_bond_expected_donors(expected: u32) -> Result<(), String> {
    let max = asupersync::net::atp::bonding::MAX_BONDING_DONORS;
    if expected == 0 {
        return Err("--expect-donors must be at least 1".to_string());
    }
    if expected > max {
        return Err(format!(
            "--expect-donors {expected} exceeds the bonding ceiling of {max} donors"
        ));
    }
    Ok(())
}

fn bond_minimum_donors(expected: u32, minimum: Option<u32>) -> Result<u32, String> {
    validate_bond_expected_donors(expected)?;
    let minimum = minimum.unwrap_or(expected);
    if minimum == 0 || minimum > expected {
        return Err(format!("--min-donors must be in 1..={expected}"));
    }
    Ok(minimum)
}

/// Resolve the control address donors dial back for `bond-pull`.
///
/// Explicit `--advertise` wins (and must be a real routable ip:port). Without
/// it, the `--listen` IP is reused only when it is routable (never
/// `0.0.0.0`/`[::]`); the port comes from the actually-bound listener so
/// `--listen` port 0 still advertises the real port. Inference from the SSH
/// connection is deliberately not offered — see the `--advertise` help.
fn bond_pull_control_advertise(
    advertise: Option<SocketAddr>,
    listen: SocketAddr,
    bound_port: u16,
) -> Result<SocketAddr, String> {
    if let Some(addr) = advertise {
        if addr.ip().is_unspecified() {
            return Err(
                "--advertise must name a routable IP donors can dial, not 0.0.0.0/[::]".to_string(),
            );
        }
        if addr.port() == 0 {
            return Err("--advertise must carry the real control port, not 0".to_string());
        }
        return Ok(addr);
    }
    if listen.ip().is_unspecified() {
        return Err(
            "bond-pull cannot know which address the donors can dial: pass --advertise <ip:port> \
             (e.g. this host's LAN/Tailscale IP + the control port), or bind --listen on a \
             routable IP"
                .to_string(),
        );
    }
    Ok(SocketAddr::new(listen.ip(), bound_port))
}

/// The target of a reverse forward is reached on the receiver host itself.
/// A wildcard bind is dialed through the matching loopback family, without
/// requiring a public advertisement or NAT hairpin routing.
fn bond_pull_local_endpoint(bound: SocketAddr) -> SocketAddr {
    let ip = match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, bound.port())
}

fn bond_pull_control_endpoint(args: &BondPullArgs, bound_port: u16) -> Result<SocketAddr, String> {
    Ok(bond_pull_direct_endpoint(args, bound_port)?
        .unwrap_or_else(|| bond_pull_local_endpoint(SocketAddr::new(args.listen.ip(), bound_port))))
}

fn bond_pull_direct_endpoint(
    args: &BondPullArgs,
    bound_port: u16,
) -> Result<Option<SocketAddr>, String> {
    if args.transport == BondDialPreference::Ssh
        || (args.transport != BondDialPreference::Ip
            && args.advertise.is_none()
            && args.listen.ip().is_unspecified())
    {
        return Ok(None);
    }
    bond_pull_control_advertise(args.advertise, args.listen, bound_port).map(Some)
}

/// Probe preferred paths in order, without inventing direct reachability from
/// a wildcard listener or repeating a tailnet/direct endpoint that is identical.
fn bond_pull_probe_candidates(
    endpoints: &ReceiverEndpoints,
    donor_on_tailnet: bool,
) -> Vec<DonorPathChoice> {
    let mut candidates = Vec::with_capacity(2);
    if donor_on_tailnet && let Some(dial) = endpoints.tailnet {
        candidates.push(DonorPathChoice {
            transport: BondTransport::Tailscale,
            dial,
        });
    }
    if let Some(dial) = endpoints.direct
        && candidates.iter().all(|candidate| candidate.dial != dial)
    {
        candidates.push(DonorPathChoice {
            transport: BondTransport::DirectIp,
            dial,
        });
    }
    candidates
}

/// Remote argv for one `bond-donate` leg launched over SSH by `bond-pull`.
fn bond_pull_donor_argv(
    args: &BondPullArgs,
    control: SocketAddr,
    symbols_over_control: bool,
) -> Vec<String> {
    let mut argv = vec![
        args.remote_atp.clone(),
        "bond-donate".to_string(),
        args.source.clone(),
        "--to".to_string(),
        control.to_string(),
        "--max-bytes".to_string(),
        args.max_bytes.to_string(),
        "--workers".to_string(),
        args.workers.max(1).to_string(),
        "--max-block-size".to_string(),
        args.max_block_size.remote_arg(),
        "--repair-overhead".to_string(),
        args.repair_overhead.to_string(),
    ];
    if let Some(bwlimit_bps) = args.bwlimit_bps {
        argv.push("--bwlimit".to_string());
        argv.push(bwlimit_bps.to_string());
    }
    // Forward --symbol-size only when set explicitly: every leg resolves the
    // same rq default (1400), mirroring the `atp send` SSH bootstrap.
    if let Some(symbol_size) = args.symbol_size {
        argv.push("--symbol-size".to_string());
        argv.push(symbol_size.to_string());
    }
    if args.rq_allow_unauthenticated_lab {
        argv.push("--rq-allow-unauthenticated-lab".to_string());
    }
    if symbols_over_control {
        argv.push("--symbols-over-control".to_string());
    }
    argv
}

/// Remote argv for the descriptor fetch `bond-pull` runs on the first donor.
fn bond_pull_descriptor_argv(args: &BondPullArgs) -> Vec<String> {
    let mut argv = vec![
        args.remote_atp.clone(),
        "__bond-descriptor".to_string(),
        args.source.clone(),
        "--max-bytes".to_string(),
        args.max_bytes.to_string(),
        "--max-block-size".to_string(),
        args.max_block_size.remote_arg(),
    ];
    if let Some(symbol_size) = args.symbol_size {
        argv.push("--symbol-size".to_string());
        argv.push(symbol_size.to_string());
    }
    if args.rq_allow_unauthenticated_lab {
        argv.push("--rq-allow-unauthenticated-lab".to_string());
    }
    argv
}

/// A child-pipe reader whose completion is joined before its output is parsed.
struct CapturedChildPipe {
    log: Arc<Mutex<String>>,
    reader: Option<thread::JoinHandle<()>>,
}

impl CapturedChildPipe {
    fn snapshot(&self) -> String {
        locked_log_snapshot(&self.log)
    }

    fn finish(&mut self) -> String {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        self.snapshot()
    }
}

fn auth_key_hex_secret(key: &AuthKey) -> SecretString {
    SecretString::from_string(hex::encode(key.as_bytes()))
}

fn redact_captured_line(line: String, redaction: Option<&SecretString>) -> String {
    let Some(secret) = redaction else {
        return line;
    };
    let sensitive_line = SecretString::from_string(line);
    let line = sensitive_line.as_str();
    let secret = secret.as_str().as_bytes();
    if secret.is_empty() || secret.len() > line.len() {
        return line.to_string();
    }

    // Hex is case-insensitive at the CLI boundary. Redact every ASCII-case
    // spelling so a remote wrapper cannot disclose the same key merely by
    // uppercasing it (including inside a `0x...` representation).
    let mut redacted = String::with_capacity(line.len());
    let mut copied_through = 0;
    while let Some(relative_start) = line.as_bytes()[copied_through..]
        .windows(secret.len())
        .position(|candidate| candidate.eq_ignore_ascii_case(secret))
    {
        let start = copied_through + relative_start;
        redacted.push_str(&line[copied_through..start]);
        redacted.push_str("[REDACTED]");
        copied_through = start + secret.len();
    }
    redacted.push_str(&line[copied_through..]);
    redacted
}

/// Spawn a thread that drains one child pipe into a shared, redacted log.
fn capture_child_pipe<R: Read + Send + 'static>(
    pipe: R,
    redaction: Option<SecretString>,
) -> CapturedChildPipe {
    let log = Arc::new(Mutex::new(String::new()));
    let log_for_thread = Arc::clone(&log);
    let reader = thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let line = line
                .map(|line| redact_captured_line(line, redaction.as_ref()))
                .unwrap_or_else(|err| format!("<pipe read error: {err}>"));
            if let Ok(mut log) = log_for_thread.lock() {
                log.push_str(&line);
                log.push('\n');
            }
        }
    });
    CapturedChildPipe {
        log,
        reader: Some(reader),
    }
}

fn locked_log_snapshot(log: &Arc<Mutex<String>>) -> String {
    log.lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| "<log unavailable>".to_string())
}

/// Fetch the agreed bonded descriptor from a donor host over SSH by running
/// the hidden `__bond-descriptor` derivation there (the descriptor is a pure
/// function of the source bytes + agreed symbol params, so any donor that
/// truly holds the bytes can produce it; every other donor and the receiver
/// then fail closed on any disagreement during enrollment and commit).
fn parse_bond_file_sha256(value: &str) -> Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected a 64-digit hexadecimal SHA-256".to_owned());
    }
    Ok(value.to_ascii_lowercase())
}

fn check_bond_file_identity(
    descriptor: &BondTransferDescriptor,
    source: &str,
    expected: &str,
) -> Result<(), String> {
    // Portable single-file descriptors for plain files carry no topology
    // records. In particular a link can have the same data digest as an empty
    // file; checking the digest alone would accept the wrong kind of object.
    let name = source.rsplit(['/', '\\']).next().unwrap_or("");
    let [entry] = descriptor.entries.as_slice() else {
        return Err("expected exactly one bonded file entry".to_owned());
    };
    if descriptor.is_directory
        || name.is_empty()
        || descriptor.root_name != name
        || entry.rel_path != name
        || entry.index != 0
        || entry.size != descriptor.total_bytes
        || !descriptor
            .metadata
            .as_ref()
            .is_some_and(|metadata| metadata.entries.is_empty() && metadata.directories.is_none())
    {
        return Err("expected a portable regular file with the requested name".to_owned());
    }
    if entry.sha256_hex != expected {
        return Err(format!(
            "bonded file SHA-256 mismatch: expected {expected}, donor declared {}",
            entry.sha256_hex
        ));
    }
    Ok(())
}

fn bond_pull_fetch_descriptor(
    args: &BondPullArgs,
    host: &str,
    rq_auth: &RqAuthChoice,
    remote_shell: RemoteShell,
) -> Result<BondTransferDescriptor, String> {
    let argv = bond_pull_descriptor_argv(args);
    let key = rq_auth_key(Some(rq_auth));
    let mut command = ssh_base_command(&args.ssh_options, host);
    let remote_command =
        configure_remote_command(&mut command, &args.ssh_options, remote_shell, &argv, key)?;
    preflight_ssh_secret_stdin(&args.ssh_options, host, &remote_command, key)?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| format!("spawn ssh descriptor fetch on {host}: {err}"))?;
    write_remote_secret_stdin(&mut child, key, &format!("SSH descriptor fetch on {host}"))?;
    let stdout_log = child
        .stdout
        .take()
        .map(|pipe| capture_child_pipe(pipe, key.map(auth_key_hex_secret)));
    let stderr_log = child
        .stderr
        .take()
        .map(|pipe| capture_child_pipe(pipe, key.map(auth_key_hex_secret)));
    let (Some(mut stdout_log), Some(mut stderr_log)) = (stdout_log, stderr_log) else {
        terminate_and_reap(&mut child);
        return Err("ssh descriptor output pipe unavailable".to_string());
    };
    let status = wait_child_timeout(
        &mut child,
        Duration::from_secs(args.descriptor_timeout_secs.max(1)),
        &format!("descriptor derivation on {host}"),
    );
    let stdout = stdout_log.finish();
    let stderr = stderr_log.finish();
    let status = status?;
    if !status.success() {
        return Err(format!(
            "descriptor derivation on {host} failed ({status}); stderr: {}",
            last_log_lines(&stderr, 8)
        ));
    }
    let descriptor = stdout
        .lines()
        .find_map(|line| serde_json::from_str::<BondTransferDescriptor>(line.trim()).ok())
        .ok_or_else(|| {
            format!(
                "descriptor derivation on {host} printed no descriptor JSON; stdout: {}",
                last_log_lines(&stdout, 4)
            )
        })?;
    descriptor
        .validate()
        .map_err(|error| format!("descriptor from {host} is invalid: {error}"))?;
    if let Some(expected) = &args.expect_file_sha256 {
        check_bond_file_identity(&descriptor, &args.source, expected)
            .map_err(|error| format!("descriptor from {host}: {error}"))?;
    }
    Ok(descriptor)
}

fn bond_pull_probe_argv(
    args: &BondPullArgs,
    transfer_id: &str,
    control: SocketAddr,
) -> Vec<String> {
    let mut argv = vec![
        args.remote_atp.clone(),
        "__bond-probe".to_string(),
        "--to".to_string(),
        control.to_string(),
        "--transfer-id".to_string(),
        transfer_id.to_string(),
        "--timeout-ms".to_string(),
        args.udp_probe_timeout_ms.to_string(),
        "--symbol-size".to_string(),
        resolved_symbol_size(args.symbol_size, false).to_string(),
    ];
    if args.rq_allow_unauthenticated_lab {
        argv.push("--rq-allow-unauthenticated-lab".to_string());
    }
    argv
}

fn bond_pull_parse_probe(
    stdout: &str,
    transfer_id: &str,
    control: SocketAddr,
) -> Result<transport_rq::BondedPathProbeReport, String> {
    let envelope = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
        .find(|value| value["event"] == BOND_PATH_PROBE_EVENT)
        .ok_or_else(|| "SSH path probe printed no recognized result".to_string())?;
    let reported_control: SocketAddr = serde_json::from_value(envelope["control_addr"].clone())
        .map_err(|error| format!("invalid path probe control endpoint: {error}"))?;
    if envelope["transfer_id"].as_str() != Some(transfer_id) || reported_control != control {
        return Err(
            "SSH path probe result belongs to a different transfer or endpoint".to_string(),
        );
    }
    let report: transport_rq::BondedPathProbeReport =
        serde_json::from_value(envelope["probe"].clone())
            .map_err(|error| format!("invalid SSH path probe result: {error}"))?;
    let unique: BTreeSet<SocketAddr> = report.receiver_endpoints.iter().copied().collect();
    if unique.len() != report.receiver_endpoints.len()
        || unique
            .iter()
            .any(|endpoint| endpoint.ip() != control.ip() || endpoint.port() == 0)
        || report.confirmed_endpoints > unique.len()
        || (report.udp_reachable
            && (unique.is_empty() || report.confirmed_endpoints != unique.len()))
    {
        return Err("SSH path probe reported inconsistent UDP endpoint evidence".to_string());
    }
    Ok(report)
}

/// Execute a bounded probe in the donor's network namespace over the same
/// protected SSH bootstrap used for the transfer. A nonzero helper exit is
/// fatal: only a successful, structured routing result can select a fallback.
fn bond_pull_probe_donor(
    args: &BondPullArgs,
    host: &str,
    shell: RemoteShell,
    transfer_id: &str,
    control: SocketAddr,
    key: Option<&AuthKey>,
) -> Result<transport_rq::BondedPathProbeReport, String> {
    let argv = bond_pull_probe_argv(args, transfer_id, control);
    let mut command = ssh_base_command(&args.ssh_options, host);
    let remote_command =
        configure_remote_command(&mut command, &args.ssh_options, shell, &argv, key)?;
    preflight_ssh_secret_stdin(&args.ssh_options, host, &remote_command, key)?;
    let label = format!("SSH path probe on {host}");
    let (stdout, stderr) = capture_ssh_preflight_output(&mut command, &label)?;
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn SSH path probe on {host}: {error}"))?;
    write_remote_secret_stdin(&mut child, key, &label)?;
    // Includes the SSH connect timeout plus the remote probe's single deadline.
    let limit = BOND_PROBE_SSH_STARTUP_ALLOWANCE
        .saturating_add(Duration::from_millis(args.udp_probe_timeout_ms));
    let status = wait_child_timeout(&mut child, limit, &label)?;
    let redaction = key.map(auth_key_hex_secret);
    let stdout = redact_captured_line(
        String::from_utf8_lossy(&read_ssh_preflight_output(stdout, &label)?).into_owned(),
        redaction.as_ref(),
    );
    let stderr = redact_captured_line(
        String::from_utf8_lossy(&read_ssh_preflight_output(stderr, &label)?).into_owned(),
        redaction.as_ref(),
    );
    if !status.success() {
        return Err(format!(
            "SSH path probe on {host} failed ({status}); stderr: {}",
            last_log_lines(&stderr, 8),
        ));
    }
    bond_pull_parse_probe(&stdout, transfer_id, control)
        .map_err(|error| format!("SSH path probe on {host}: {error}"))
}

/// One enrolled donor plus its selected dial transport (`z01bbr.4.2`/`.4.4`).
struct DonorSpec {
    /// SSH host (`user@host` or `host`) the `bond-donate` leg runs on.
    host: String,
    /// Resolved remote command interpreter for this host.
    shell: RemoteShell,
    /// The per-donor transport family + dial endpoint chosen by
    /// [`select_donor_path`].
    choice: DonorPathChoice,
    /// Observed candidate reachability, in preference order.
    path_probes: Vec<serde_json::Value>,
}

/// Probe one donor's Tailscale membership over SSH by running
/// `tailscale ip -4` there and parsing the first CGNAT line.
///
/// Mirrors the send-path [`probe_remote_tailscale_ipv4`], but returns the parsed
/// [`Ipv4Addr`](std::net::Ipv4Addr) (a `Some` result *is* the "donor is on the
/// tailnet" signal) and is `bond-pull`-local so it can be driven by the resolved
/// per-donor [`RemoteShell`]. Any failure (ssh error, tailscale not installed,
/// non-CGNAT output) is treated as "not on the tailnet".
fn probe_donor_tailnet_ipv4(
    host: &str,
    ssh_options: &[String],
    remote_shell: RemoteShell,
) -> Option<std::net::Ipv4Addr> {
    let argv = ["tailscale".to_string(), "ip".to_string(), "-4".to_string()];
    let mut command = ssh_base_command(ssh_options, host);
    command
        .arg(remote_shell_command(remote_shell, &argv).ok()?)
        .stdin(Stdio::null());
    let label = format!("Tailscale discovery on {host}");
    let (stdout, _stderr) = capture_ssh_preflight_output(&mut command, &label).ok()?;
    let mut child = command.spawn().ok()?;
    let status = wait_child_timeout(&mut child, BOND_TAILNET_PROBE_TIMEOUT, &label).ok()?;
    if !status.success() {
        return None;
    }
    let stdout = read_ssh_preflight_output(stdout, &label).ok()?;
    parse_tailscale_ip_line(&String::from_utf8_lossy(&stdout))
}

/// An SSH reverse forward for a donor whose UDP path is unavailable
/// (br-asupersync-atp-channel-bonding-z01bbr.4.2).
///
/// The SSH client runs on the receiver. `-R` opens the donor-side loopback
/// listener and returns its TCP traffic to the receiver's local control port.
/// Both initial symbols and repairs use the explicitly negotiated v4 stream.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BondPullSshTunnel {
    /// Loopback port on the donor the forward listens on.
    local_port: u16,
    /// Receiver control endpoint the forward targets.
    receiver_endpoint: SocketAddr,
    /// Complete diagnostic spelling of the requested reverse forward.
    forward_arg: String,
    /// Value passed as the separate argument following `-R`.
    forward_spec: String,
    /// The address the donor dials once the forward is live.
    donor_dial: SocketAddr,
}

/// Build a remote loopback forward; a port collision is an SSH startup error.
fn bond_pull_ssh_tunnel_plan(receiver_endpoint: SocketAddr, local_port: u16) -> BondPullSshTunnel {
    let donor_dial = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        local_port,
    );
    // Bracket IPv6 hosts: an `ssh -R` forward spec is colon-delimited, so a bare
    // v6 address (`2001:db8::1`) is ambiguous to ssh — it needs `[2001:db8::1]`.
    let target_host = match receiver_endpoint.ip() {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let forward_spec = format!(
        "127.0.0.1:{local_port}:{target_host}:{}",
        receiver_endpoint.port()
    );
    let forward_arg = format!("-R {forward_spec}");
    BondPullSshTunnel {
        local_port,
        receiver_endpoint,
        forward_arg,
        forward_spec,
        donor_dial,
    }
}

/// OpenSSH takes the first `-o` value. Establish ownership and forwarding
/// requirements before operator options, including in unauthenticated lab
/// mode, which has no secret-stdin preflight to guard the child lifecycle.
fn bond_pull_ssh_session_options(options: &[String]) -> Vec<String> {
    let mut owned = vec![
        "-o".to_string(),
        "ForkAfterAuthentication=no".to_string(),
        "-o".to_string(),
        "StdinNull=no".to_string(),
        "-o".to_string(),
        "SessionType=default".to_string(),
    ];
    owned.extend_from_slice(options);
    owned
}

fn bond_pull_ssh_forward_options(options: &[String], tunnel: &BondPullSshTunnel) -> Vec<String> {
    let mut forwarded = vec![
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=no".to_string(),
        "-R".to_string(),
        tunnel.forward_spec.clone(),
    ];
    forwarded.extend_from_slice(options);
    forwarded
}

/// One donor leg launched by `bond-pull`.
struct BondPullDonorLeg {
    host: String,
    child: Child,
    stdout: CapturedChildPipe,
    stderr: CapturedChildPipe,
    /// The transport family + dial endpoint this leg was launched with.
    choice: DonorPathChoice,
    /// The forwarding plan passed to SSH, retained for the final receipt.
    tunnel: Option<BondPullSshTunnel>,
    path_probes: Vec<serde_json::Value>,
}

fn terminate_bond_pull_legs(legs: &mut [BondPullDonorLeg]) {
    for leg in legs {
        terminate_and_reap(&mut leg.child);
        let _ = leg.stdout.finish();
        let _ = leg.stderr.finish();
    }
}

/// Automatic selection happens before the first donor enrolls. Even if every
/// direct TCP path is blocked, the receiver must stay available for the final
/// SSH choice. Keep this initial owner budget separate from transfer stalls.
fn bond_pull_preflight_timeout(args: &BondPullArgs, donors: u32) -> Option<Duration> {
    if !matches!(
        args.transport,
        BondDialPreference::Auto | BondDialPreference::Tailscale
    ) {
        return None;
    }
    let candidate = SSH_CONFIG_INSPECTION_TIMEOUT
        .saturating_add(BOND_PROBE_SSH_STARTUP_ALLOWANCE)
        .saturating_add(Duration::from_millis(args.udp_probe_timeout_ms));
    let donor = candidate
        .saturating_mul(2)
        .saturating_add(BOND_TAILNET_PROBE_TIMEOUT)
        .saturating_add(SSH_CONFIG_INSPECTION_TIMEOUT);
    Some(Duration::from_secs(args.accept_timeout_secs).saturating_add(donor.saturating_mul(donors)))
}

/// Select the first usable reference donor in the supplied order. The
/// successful descriptor pins the identity for every later enrollment.
fn bond_pull_reference<S, D>(
    hosts: &[String],
    minimum: u32,
    mut shell: impl FnMut(&str) -> Result<S, String>,
    mut descriptor: impl FnMut(&str, &S) -> Result<D, String>,
    skipped: &mut Vec<serde_json::Value>,
) -> Result<(D, String, Vec<(String, S)>), String> {
    let mut reference = None;
    let mut ready = Vec::new();
    for host in hosts {
        let result = shell(host).and_then(|shell| {
            if reference.is_none() {
                reference = Some((descriptor(host, &shell)?, host.clone()));
            }
            Ok(shell)
        });
        match result {
            Ok(shell) => ready.push((host.clone(), shell)),
            Err(error) => {
                record_bond_pull_skip(skipped, host, "reference_preflight", &error);
                if hosts.len() - skipped.len() < minimum as usize {
                    return Err(format!(
                        "insufficient usable donors for minimum {minimum}: {error}"
                    ));
                }
            }
        }
    }
    let (descriptor, host) = reference.ok_or_else(|| "no usable descriptor donor".to_string())?;
    Ok((descriptor, host, ready))
}

fn record_bond_pull_skip(
    outcomes: &mut Vec<serde_json::Value>,
    host: &str,
    stage: &str,
    error: &str,
) {
    stderrln!("atp: bond-pull skipping donor {host} during {stage}: {error}");
    outcomes.push(serde_json::json!({
        "host": host, "stage": stage, "exit_ok": false, "error": error,
    }));
}

fn launch_bond_pull_donor(
    args: &BondPullArgs,
    spec: &DonorSpec,
    bound: SocketAddr,
    key: Option<&AuthKey>,
) -> Result<BondPullDonorLeg, String> {
    let host = &spec.host;
    let tunnel = (spec.choice.transport == BondTransport::Ssh).then(|| {
        bond_pull_ssh_tunnel_plan(
            bond_pull_local_endpoint(bound),
            args.ssh_forward_port.unwrap_or(bound.port()),
        )
    });
    if let Some(tunnel) = &tunnel {
        eprintln!(
            "atp: bond-pull donor {host} using SSH reverse forward `{}`; \
             donor dials {} and carries symbols and repairs over the control stream",
            tunnel.forward_arg, tunnel.donor_dial
        );
    }
    let dial = tunnel
        .as_ref()
        .map_or(spec.choice.dial, |tunnel| tunnel.donor_dial);
    let argv = bond_pull_donor_argv(args, dial, tunnel.is_some());
    let ssh_options = tunnel.as_ref().map_or_else(
        || args.ssh_options.clone(),
        |tunnel| bond_pull_ssh_forward_options(&args.ssh_options, tunnel),
    );
    let mut command = ssh_base_command(&ssh_options, host);
    let remote_command =
        configure_remote_command(&mut command, &ssh_options, spec.shell, &argv, key)?;
    preflight_ssh_secret_stdin(&ssh_options, host, &remote_command, key)?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn ssh donor {host}: {error}"))?;
    write_remote_secret_stdin(&mut child, key, &format!("SSH donor bootstrap on {host}"))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        terminate_and_reap(&mut child);
        return Err(format!("ssh pipes unavailable for donor {host}"));
    };
    let stdout = capture_child_pipe(stdout, key.map(auth_key_hex_secret));
    let stderr = capture_child_pipe(stderr, key.map(auth_key_hex_secret));
    eprintln!(
        "atp: bond-pull launched donor {host} -> {dial} ({})",
        bond_transport_label(spec.choice.transport)
    );
    Ok(BondPullDonorLeg {
        host: host.clone(),
        child,
        stdout,
        stderr,
        choice: DonorPathChoice {
            dial,
            ..spec.choice
        },
        tunnel,
        path_probes: spec.path_probes.clone(),
    })
}

/// Orchestrate a bonded pull (z01bbr Phase F, the headline UX): fetch the
/// agreed descriptor from the first available authorized donor, start the bonded receiver
/// IN-PROCESS, then SSH-launch one `bond-donate` leg per donor host dialing
/// the explicit control address, and wait for the fail-closed commit.
fn run_bond_pull(mut args: BondPullArgs) -> Result<(), String> {
    args.bwlimit_bps = normalize_bwlimit_bps(args.bwlimit_bps)?;
    validate_receiver_sparse_platform(args.sparse_files)?;
    if args.transport != BondDialPreference::Ip {
        // Validate before shell/descriptor probes too: lab mode must not turn
        // an explicit or fallback forward into a detached/replacement session.
        validate_ssh_secret_stdin_options(&args.ssh_options)?;
        args.ssh_options = bond_pull_ssh_session_options(&args.ssh_options);
    } else if args.ssh_forward_port.is_some() {
        return Err("--ssh-forward-port requires --transport auto, tailscale, or ssh".to_string());
    }
    if matches!(
        args.transport,
        BondDialPreference::Auto | BondDialPreference::Tailscale
    ) && (args.udp_probe_timeout_ms == 0
        || args.udp_probe_timeout_ms > 10_000
        || Duration::from_millis(args.udp_probe_timeout_ms)
            > Duration::from_secs(args.accept_timeout_secs))
    {
        return Err(
            "--udp-probe-timeout-ms must be 1..=10000 and not exceed --accept-timeout-secs"
                .to_string(),
        );
    }
    let receive_options = rq_receive_options(args.allow_special_files, args.sparse_files);
    let donors: Vec<String> = args
        .donors
        .iter()
        .map(|host| host.trim().to_string())
        .filter(|host| !host.is_empty())
        .collect();
    if donors.is_empty() {
        return Err("--donors must name at least one SSH host".to_string());
    }
    let expected_donors = u32::try_from(donors.len())
        .map_err(|_| format!("--donors names too many hosts: {}", donors.len()))?;
    let minimum = bond_minimum_donors(expected_donors, args.min_donors)?;
    // Fail fast on an unusable control posture before any remote work. The IP
    // is also the explicit direct UDP advertisement; the receiver fills in its
    // actually-bound UDP fanout ports during enrollment. A distinct bind IP is
    // valid operator authority for a routed or NAT-mapped advertised address.
    let direct_control_hint = bond_pull_direct_endpoint(&args, args.listen.port())?;
    let udp_bind_ip = args
        .udp_bind
        .clone()
        .unwrap_or_else(|| args.listen.ip().to_string());
    let udp_bind_addr: IpAddr = udp_bind_ip
        .parse()
        .map_err(|error| format!("invalid UDP bind ip '{udp_bind_ip}': {error}"))?;
    let local_tailnet = if args.transport == BondDialPreference::Ssh {
        None
    } else {
        detect_local_tailnet().filter(|identity| {
            let tailnet_ip = IpAddr::V4(identity.ipv4);
            let control_accepts_tailnet = args.listen.ip() == tailnet_ip
                || (args.listen.ip().is_unspecified() && args.listen.ip().is_ipv4());
            let udp_accepts_tailnet = udp_bind_addr == tailnet_ip
                || (udp_bind_addr.is_unspecified() && udp_bind_addr.is_ipv4());
            control_accepts_tailnet && udp_accepts_tailnet
        })
    };
    let mut receiver_udp_advertise = vec![direct_control_hint.map_or_else(
        || bond_pull_local_endpoint(SocketAddr::new(udp_bind_addr, 0)).ip(),
        |endpoint| endpoint.ip(),
    )];
    if let Some(identity) = &local_tailnet {
        let tailnet_ip = IpAddr::V4(identity.ipv4);
        if !receiver_udp_advertise.contains(&tailnet_ip) {
            receiver_udp_advertise.push(tailnet_ip);
        }
    }

    // RQ symbol auth mirrors the `atp send` SSH bootstrap: use the configured
    // key or generate a per-transfer one, then deliver it to every donor over
    // protected SSH stdin rather than a process argument.
    let explicit_key = args.rq_auth_key_hex.take().map(SecretString::from_string);
    let rq_auth = if args.rq_auth_key_stdin {
        let stdin = std::io::stdin();
        resolve_rq_auth_choice_with_stdin(
            explicit_key,
            args.rq_allow_unauthenticated_lab,
            true,
            &mut stdin.lock(),
        )?
    } else {
        resolve_rq_auth_choice_owned(explicit_key, args.rq_allow_unauthenticated_lab, true)?
    };
    let symbol_size = resolved_symbol_size(args.symbol_size, false);
    let config = rq_config_base(
        args.max_bytes,
        symbol_size,
        DEFAULT_UDP_FANOUT,
        args.max_block_size.effective(symbol_size)?,
        args.repair_overhead,
        0.0,
        DEFAULT_ROUND_TAIL_DRAIN_MS,
    )?;
    let mut config = config_with_rq_auth(config, &rq_auth);
    config.accept_timeout = recv_accept_timeout(args.accept_timeout_secs)?;
    let chosen_fanout = config.udp_fanout.max(1);

    let mut donor_outcomes = Vec::new();
    let reference = bond_pull_reference(
        &donors,
        minimum,
        |host| resolve_remote_shell(args.remote_shell, &args.ssh_options, host),
        |host, shell| {
            eprintln!("atp: bond-pull fetching descriptor from {host}");
            bond_pull_fetch_descriptor(&args, host, &rq_auth, *shell)
        },
        &mut donor_outcomes,
    );
    let (descriptor, descriptor_host, candidates) = match reference {
        Ok(reference) => reference,
        Err(error) => {
            // Only this preflight precedes both receiver creation and donor
            // startup. A controller can safely retry these pinned requests.
            if let Some(expected) = &args.expect_file_sha256 {
                let failed_hosts: Vec<_> = donor_outcomes
                    .iter()
                    .filter_map(|outcome| outcome["host"].as_str())
                    .collect();
                print_json(&serde_json::json!({
                    "event": "atp_bond_pull_preflight_failed",
                    "phase": "reference_preflight",
                    "receiver_started": false,
                    "source": args.source,
                    "donor_hosts": donors,
                    "failed_donor_hosts": failed_hosts,
                    "expected_file_sha256": expected,
                }));
            }
            return Err(error);
        }
    };
    // Already unavailable hosts never occupy wire assignment slots.
    let expected_donors = candidates.len() as u32;
    enforce_transfer_size("bond-pull source", descriptor.total_bytes, args.max_bytes)?;

    // Start the bonded receiver in-process and wait for its bound control
    // address before any donor is launched.
    let (ready_tx, ready_rx) = mpsc::channel::<(SocketAddr, Cx)>();
    let start = Instant::now();
    let preflight_timeout = bond_pull_preflight_timeout(&args, expected_donors);
    let receiver_thread = {
        let descriptor = descriptor.clone();
        let dest = args.dest.clone();
        let listen = args.listen;
        let udp_bind_ip = udp_bind_ip.clone();
        let receiver_udp_advertise = receiver_udp_advertise.clone();
        let config = config.clone();
        let peer_id = args.peer_id.clone();
        let workers = args.workers;
        thread::spawn(
            move || -> Result<transport_rq::BondedReceiveReport, String> {
                let runtime = build_runtime(workers)?;
                runtime.block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("bond pull receiver cx");
                    bond_recv_serve(
                        &cx,
                        &descriptor,
                        &dest,
                        listen,
                        &udp_bind_ip,
                        &receiver_udp_advertise,
                        minimum..=expected_donors,
                        config,
                        receive_options,
                        &peer_id,
                        Some(ready_tx),
                        preflight_timeout,
                    )
                    .await
                }))
            },
        )
    };
    let (bound, receiver_cx) = match ready_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(bound) => bound,
        Err(_) => {
            // A late bind must see that its owner stopped waiting, instead of
            // entering enrollment for donors that will never be launched.
            drop(ready_rx);
            let error = match receiver_thread.join() {
                Ok(Ok(_)) => "bonded receiver exited before binding".to_string(),
                Ok(Err(error)) => error,
                Err(_) => "bonded receiver thread panicked before binding".to_string(),
            };
            return Err(format!("bond-pull receiver failed to start: {error}"));
        }
    };
    let control = match bond_pull_control_endpoint(&args, bound.port()) {
        Ok(control) => control,
        Err(error) => {
            receiver_cx.cancel_with_reason(asupersync::types::CancelReason::user(
                "bonded control endpoint unavailable",
            ));
            let _ = receiver_thread.join();
            return Err(error);
        }
    };

    // Receiver dial endpoints. The receiver binds UDP on 0.0.0.0 by default, so
    // it can receive on its direct control IP or on its tailnet IP; advertise
    // both so each donor can pick the endpoint it can actually reach.
    let endpoints = ReceiverEndpoints {
        direct: direct_control_hint.map(|_| control),
        tailnet: local_tailnet.map(|identity| SocketAddr::new(identity.ipv4.into(), bound.port())),
    };

    // Probe every donor before launching any actual transfer leg. Probe-only
    // handshakes never consume enrollment slots, and the receiver refuses them
    // after enrollment starts so they cannot drain another donor's symbols.
    let mut donor_specs: Vec<DonorSpec> = Vec::with_capacity(donors.len());
    let key = rq_auth_key(Some(&rq_auth));
    'donor: for (host, remote_shell) in &candidates {
        let remote_shell = *remote_shell;
        let automatic = matches!(
            args.transport,
            BondDialPreference::Auto | BondDialPreference::Tailscale
        );
        let donor_on_tailnet = automatic
            && endpoints.tailnet.is_some()
            && probe_donor_tailnet_ipv4(host, &args.ssh_options, remote_shell).is_some();
        let mut path_probes = Vec::new();
        let choice = if automatic {
            let mut selected = None;
            for candidate in bond_pull_probe_candidates(&endpoints, donor_on_tailnet) {
                let report = match bond_pull_probe_donor(
                    &args,
                    host,
                    remote_shell,
                    &descriptor.transfer_id,
                    candidate.dial,
                    key,
                ) {
                    Ok(report) => report,
                    Err(error) if donors.len() - donor_outcomes.len() > minimum as usize => {
                        record_bond_pull_skip(&mut donor_outcomes, host, "path_probe", &error);
                        continue 'donor;
                    }
                    Err(error) => {
                        receiver_cx.cancel_with_reason(asupersync::types::CancelReason::user(
                            "bonded path probe failed",
                        ));
                        let _ = receiver_thread.join();
                        return Err(error);
                    }
                };
                stderrln!(
                    "atp: bond-pull donor {host} probe {} {}: UDP reachable={} confirmed={}/{} reason={}",
                    bond_transport_label(candidate.transport),
                    candidate.dial,
                    report.udp_reachable,
                    report.confirmed_endpoints,
                    report.receiver_endpoints.len(),
                    report.reason.as_deref().unwrap_or("all ports confirmed"),
                );
                path_probes.push(serde_json::json!({
                    "transport": bond_transport_label(candidate.transport),
                    "control_addr": candidate.dial,
                    "result": report,
                }));
                if report.udp_reachable {
                    selected = Some(candidate);
                    break;
                }
            }
            selected.unwrap_or_else(|| DonorPathChoice {
                transport: BondTransport::Ssh,
                dial: bond_pull_local_endpoint(bound),
            })
        } else if args.transport == BondDialPreference::Ssh {
            DonorPathChoice {
                transport: BondTransport::Ssh,
                dial: bond_pull_local_endpoint(bound),
            }
        } else {
            let Some(choice) = select_donor_path(args.transport.into(), &endpoints, false) else {
                receiver_cx.cancel_with_reason(asupersync::types::CancelReason::user(
                    "bonded donor path unavailable",
                ));
                let _ = receiver_thread.join();
                return Err(format!("no usable direct dial transport for donor {host}"));
            };
            choice
        };
        eprintln!(
            "atp: bond-pull donor {host} selected {}",
            bond_transport_label(choice.transport)
        );
        donor_specs.push(DonorSpec {
            host: host.clone(),
            shell: remote_shell,
            choice,
            path_probes,
        });
    }

    // Launch one bond-donate leg per donor host, each dialing its own selected
    // endpoint (per-donor, not a single shared control address).
    let mut legs: Vec<BondPullDonorLeg> = Vec::with_capacity(donor_specs.len());
    let mut spawn_error: Option<String> = None;
    for spec in &donor_specs {
        let launch = launch_bond_pull_donor(&args, spec, bound, key);
        match launch {
            Ok(leg) => legs.push(leg),
            Err(error) => {
                record_bond_pull_skip(&mut donor_outcomes, &spec.host, "launch", &error);
                if donors.len() - donor_outcomes.len() < minimum as usize {
                    spawn_error = Some(error);
                    break;
                }
            }
        }
    }
    if let Some(error) = spawn_error {
        receiver_cx.cancel_with_reason(asupersync::types::CancelReason::user(
            "bonded donor launch failed",
        ));
        terminate_bond_pull_legs(&mut legs);
        let _ = receiver_thread.join();
        return Err(error);
    }
    drop(rq_auth);

    // The receiver owns donor liveness and repair reassignment: a donor may
    // exit after enrollment while survivors still commit the transfer. A
    // failed SSH forward instead expires the bounded enrollment wait.
    let receive_result = match receiver_thread.join() {
        Ok(result) => result,
        Err(_) => {
            terminate_bond_pull_legs(&mut legs);
            return Err("bonded receiver thread panicked".to_string());
        }
    };
    if receive_result.is_err() {
        for leg in &mut legs {
            let _ = leg.child.kill();
        }
    }

    // Collect per-donor outcomes (donors exit right after the commit receipt).
    donor_outcomes.reserve(legs.len());
    for leg in &mut legs {
        let status = wait_child_timeout(
            &mut leg.child,
            Duration::from_secs(60),
            &format!("bond-donate leg on {}", leg.host),
        );
        let stdout = leg.stdout.finish();
        let stderr = leg.stderr.finish();
        let report = stdout
            .lines()
            .find_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok());
        let (exit_ok, exit_detail) = match &status {
            Ok(status) => (status.success(), status.to_string()),
            Err(error) => (false, error.clone()),
        };
        let mut donor_json = serde_json::json!({
            "host": leg.host,
            "transport": bond_transport_label(leg.choice.transport),
            "dial": leg.choice.dial.to_string(),
            "exit_ok": exit_ok,
            "exit_status": exit_detail,
            "report": report,
            "stderr_tail": last_log_lines(&stderr, 5),
            "path_probes": leg.path_probes,
        });
        if let Some(tunnel) = &leg.tunnel {
            donor_json["ssh_tunnel"] = serde_json::json!({
                "local_port": tunnel.local_port,
                "receiver_endpoint": tunnel.receiver_endpoint.to_string(),
                "forward_arg": tunnel.forward_arg,
                "donor_dial": tunnel.donor_dial.to_string(),
                "live_forward_wired": true,
                "symbol_transport": "control-stream",
            });
        }
        donor_outcomes.push(donor_json);
    }

    let elapsed = start.elapsed();
    match receive_result {
        Ok(report) => {
            print_atp_metrics_line(
                "bond-pull",
                Transport::Rq,
                report.bytes_received,
                None,
                Some(report.symbols_accepted),
                report.feedback_rounds,
                None,
                chosen_fanout,
                Some(elapsed),
            );
            let mut result = serde_json::json!({
                "event": "atp_bond_pull", "transport": "rq",
                "control_advertise": control.to_string(),
                "transport_preference": args.transport.as_str(),
                "donor_hosts": donors, "minimum_donors": minimum, "descriptor_host": descriptor_host,
                "receiver": bond_recv_json(&report, chosen_fanout, Some(elapsed)),
                "donors": donor_outcomes,
            });
            if report.committed
                && let Some(expected) = &args.expect_file_sha256
            {
                result["verified_file_sha256"] = serde_json::json!(expected);
            }
            print_json(&result);
            Ok(())
        }
        Err(error) => {
            print_json(&serde_json::json!({
                "event": "atp_bond_pull", "transport": "rq",
                "control_advertise": control.to_string(),
                "transport_preference": args.transport.as_str(),
                "donor_hosts": donors, "minimum_donors": minimum, "descriptor_host": descriptor_host,
                "error": error,
                "donors": donor_outcomes,
            }));
            Err(format!("bond-pull receive failed: {error}"))
        }
    }
}

/// Derive the shared bonded-transfer descriptor from the donor's local source
/// bytes.
///
/// The bonding invariant (z01bbr Phase A) is that every donor and the receiver
/// agree on the exact same object so a `(sbn, esi)` pair names the same bytes
/// everywhere. This derivation is a pure function of the source bytes plus the
/// agreed `(symbol_size, max_block_size)` params: [`plan_transfer_filtered`] makes the
/// same deterministic sorted walk + streaming SHA-256 pass a real send commits
/// (byte-identical trees at different absolute roots and on different operating
/// systems produce identical plans),
/// the merkle root is the flat object-graph root over those digests, and the
/// transfer id is the rq derivation
/// ([`asupersync::net::atp::channel_bonding::transfer_id_hex`]).
/// E-15 small-file packing and large-object splitting are deliberately NOT
/// applied: descriptor entries are the logical files themselves — exactly what
/// `donate_path`'s donor byte proof re-hashes from disk — and how a donor
/// materialises entry bytes is a donor-local concern that must not change the
/// agreed `(sbn, esi)` → bytes map.
async fn derive_bond_transfer_descriptor(
    cx: &Cx,
    source: &Path,
    config: &RqConfig,
    max_bytes: u64,
    auth_key_id: Option<String>,
) -> Result<BondTransferDescriptor, String> {
    // Single source of truth for "local bytes -> bonded descriptor": the
    // library helper preserves the `MetadataPolicy::portable()` capture and the
    // exact plan/merkle/transfer-id derivation this CLI used to inline. The CLI
    // owns only the String error surface for its human-facing diagnostics.
    asupersync::net::atp::bonding::derive_bonded_descriptor(
        cx,
        source,
        config.symbol_size,
        config.max_block_size as u64,
        max_bytes,
        auth_key_id,
    )
    .await
    .map_err(|error| error.to_string())
}

/// Derive the non-secret shared-key identifier carried in the bonded
/// descriptor and assignment.
///
/// Every donor must derive the same id from the same key material regardless
/// of whether the key arrived via protected stdin, `--rq-auth-key-hex`, or the
/// environment, so the id is a truncated SHA-256 fingerprint of the raw key
/// bytes — never the key itself (descriptors and assignments may be logged or
/// serialized for coordination).
#[cfg(test)]
fn bond_auth_key_id(
    explicit_key_hex: Option<&str>,
    allow_unauthenticated_lab: bool,
) -> Result<Option<String>, String> {
    let auth = resolve_rq_auth_choice(explicit_key_hex, allow_unauthenticated_lab, false)?;
    Ok(bond_auth_key_id_for_choice(&auth))
}

fn bond_auth_key_id_for_choice(auth: &RqAuthChoice) -> Option<String> {
    match auth {
        RqAuthChoice::UnauthenticatedLab => None,
        RqAuthChoice::Key(key) => {
            let digest: [u8; 32] = Sha256::digest(key.as_bytes()).into();
            Some(format!("rq-auth-sha256:{}", hex::encode(&digest[..8])))
        }
    }
}

/// Resolve the root directory whose relative entry paths back the descriptor.
///
/// The source walk keys a single-file source by its file name, so the donor
/// byte proof must resolve entries against the file's parent directory; a
/// directory source is its own root.
fn bond_source_root(source: &Path) -> Result<PathBuf, String> {
    if source.is_dir() {
        return Ok(source.to_path_buf());
    }
    source.parent().map(Path::to_path_buf).ok_or_else(|| {
        format!(
            "bond-donate source {} has no parent directory",
            source.display()
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransportAttempt {
    transport: Transport,
    status: TransportAttemptStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransportAttemptStatus {
    Failed(String),
    Selected,
}

impl TransportAttemptStatus {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Failed(_) => "failed",
            Self::Selected => "selected",
        }
    }
}

fn transport_attempts_json(attempts: &[TransportAttempt]) -> Vec<serde_json::Value> {
    attempts
        .iter()
        .map(|attempt| match &attempt.status {
            TransportAttemptStatus::Failed(error) => serde_json::json!({
                "transport": attempt.transport.cli_arg(),
                "status": attempt.status.as_str(),
                "error": error,
            }),
            TransportAttemptStatus::Selected => serde_json::json!({
                "transport": attempt.transport.cli_arg(),
                "status": attempt.status.as_str(),
            }),
        })
        .collect()
}

fn add_auto_selection_metadata(
    mut report: serde_json::Value,
    attempts: &[TransportAttempt],
) -> serde_json::Value {
    if let Some(object) = report.as_object_mut() {
        let selected_transport = object
            .get("transport")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(null));
        object.insert(
            "requested_transport".to_string(),
            serde_json::json!(Transport::Auto.cli_arg()),
        );
        object.insert("selected_transport".to_string(), selected_transport);
        object.insert(
            "transport_attempts".to_string(),
            serde_json::json!(transport_attempts_json(attempts)),
        );
    }
    report
}

fn auto_transport_exhausted_error(attempts: &[TransportAttempt]) -> String {
    let details = attempts
        .iter()
        .filter_map(|attempt| match &attempt.status {
            TransportAttemptStatus::Failed(error) => {
                Some(format!("{}: {error}", attempt.transport.cli_arg()))
            }
            TransportAttemptStatus::Selected => None,
        })
        .collect::<Vec<_>>()
        .join("; ");
    let order = attempts
        .iter()
        .map(|attempt| attempt.transport.cli_arg())
        .collect::<Vec<_>>()
        .join(" -> ");
    format!("atp --transport auto exhausted permitted fallback order ({order}): {details}")
}

fn run_send_to_addrs(
    args: SendArgs,
    addresses: &[SocketAddr],
    _use_direct_delta_probe: bool,
    rq_config_override: Option<RqConfig>,
    quic_auth_override: Option<RqAuthChoice>,
) -> Result<(), String> {
    if args.allow_unauthenticated_delta_sidecar {
        return Err(
            "--allow-unauthenticated-delta-sidecar was removed; RQ delta negotiation is authenticated on the existing control stream"
                .to_string(),
        );
    }
    // Direct and SSH-bootstrapped sends both reach here with their data-path
    // addresses, so the plaintext policy is enforced once for both.
    validate_plaintext_tcp(args.transport, addresses, args.allow_plaintext, "to")?;
    let runtime = build_runtime(args.workers)?;
    let report = if args.transport == Transport::Auto {
        run_send_auto_to_addrs(
            &runtime,
            &args,
            addresses,
            rq_config_override.as_ref(),
            quic_auth_override.as_ref(),
        )?
    } else {
        try_address_candidates(args.transport, addresses, |address| {
            send_to_addr_with_transport(
                &runtime,
                &args,
                args.transport,
                address,
                rq_config_override.as_ref(),
                quic_auth_override.as_ref(),
            )
        })
        .map_err(|failure| failure.message)?
    };
    print_json(&report);
    mirror::report_error(&report).map_or(Ok(()), Err)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SendTransportFailure {
    message: String,
    address_fallback_eligible: bool,
    transport_fallback_eligible: bool,
}

impl SendTransportFailure {
    fn fatal(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            address_fallback_eligible: false,
            transport_fallback_eligible: false,
        }
    }

    fn address_fallback(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            address_fallback_eligible: true,
            transport_fallback_eligible: false,
        }
    }

    fn pre_transfer_fallback(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            address_fallback_eligible: true,
            transport_fallback_eligible: true,
        }
    }

    fn transport_fallback(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            address_fallback_eligible: false,
            transport_fallback_eligible: true,
        }
    }
}

impl From<String> for SendTransportFailure {
    fn from(message: String) -> Self {
        Self::fatal(message)
    }
}

fn authentication_rejection(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("authentication")
        || message.contains("certificate")
        || message.contains("server identity")
        || message.contains("trust anchor")
        || message.contains("unknown ca")
        || message.contains("issuer")
}

fn connect_only_io_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
    )
}

fn classify_tcp_send_failure(error: TransportError) -> SendTransportFailure {
    let address_fallback_eligible = match &error {
        TransportError::Io(error) => connect_only_io_error(error),
        TransportError::HandshakeRejected(_) => true,
        TransportError::Timeout { operation, .. } => matches!(
            *operation,
            "connect" | "send handshake" | "receive handshake ack"
        ),
        _ => false,
    };
    if address_fallback_eligible {
        SendTransportFailure::address_fallback(error.to_string())
    } else {
        SendTransportFailure::fatal(error.to_string())
    }
}

fn classify_rq_send_failure(error: RqError) -> SendTransportFailure {
    match &error {
        RqError::HandshakeRejected(message) if authentication_rejection(message) => {
            SendTransportFailure::fatal(error.to_string())
        }
        RqError::HandshakeRejected(_) => {
            SendTransportFailure::pre_transfer_fallback(error.to_string())
        }
        _ => SendTransportFailure::fatal(error.to_string()),
    }
}

#[cfg(feature = "tls")]
fn classify_quic_send_failure(
    error: asupersync::net::atp::transport_quic::QuicTransportError,
) -> SendTransportFailure {
    use asupersync::net::atp::transport_quic::QuicTransportError;

    match &error {
        QuicTransportError::HandshakeRejected(message) if authentication_rejection(message) => {
            SendTransportFailure::fatal(error.to_string())
        }
        QuicTransportError::HandshakeRejected(_)
        | QuicTransportError::Timeout {
            operation: "quic client handshake" | "receive sender handshake ack",
            ..
        } => SendTransportFailure::pre_transfer_fallback(error.to_string()),
        // Native TLS errors are intentionally flattened into this stable prefix
        // by the transport. They include certificate, hostname, transcript, and
        // packet-authentication failures, none of which may trigger a different
        // address or weaker-transport retry.
        QuicTransportError::Quic(message) if message.starts_with("quic handshake: ") => {
            SendTransportFailure::fatal(error.to_string())
        }
        QuicTransportError::NotImplemented { .. } => {
            SendTransportFailure::transport_fallback(error.to_string())
        }
        _ => SendTransportFailure::fatal(error.to_string()),
    }
}

fn try_address_candidates<T>(
    transport: Transport,
    addresses: &[SocketAddr],
    mut attempt: impl FnMut(SocketAddr) -> Result<T, SendTransportFailure>,
) -> Result<T, SendTransportFailure> {
    if addresses.is_empty() {
        return Err(SendTransportFailure::fatal(
            "send target has no resolved addresses",
        ));
    }

    let mut failed_addresses = Vec::new();
    for (index, address) in addresses.iter().copied().enumerate() {
        match attempt(address) {
            Ok(value) => return Ok(value),
            Err(mut failure) => {
                if !failure.address_fallback_eligible {
                    if !failed_addresses.is_empty() {
                        failure.message = format!(
                            "{} (earlier resolved-address failures: {})",
                            failure.message,
                            failed_addresses.join("; ")
                        );
                    }
                    return Err(failure);
                }

                failed_addresses.push(format!("{address}: {}", failure.message));
                if index + 1 < addresses.len() {
                    stderrln!(
                        "[atp] address selection: {} unavailable at {address} before transfer: {}; trying {}",
                        transport.cli_arg(),
                        failure.message,
                        addresses[index + 1]
                    );
                    continue;
                }
                if failed_addresses.len() > 1 {
                    failure.message = format!(
                        "all resolved addresses failed before transfer: {}",
                        failed_addresses.join("; ")
                    );
                }
                return Err(failure);
            }
        }
    }

    Err(SendTransportFailure::fatal(
        "send target has no resolved addresses",
    ))
}

fn run_send_auto_to_addrs(
    runtime: &asupersync::runtime::Runtime,
    args: &SendArgs,
    addresses: &[SocketAddr],
    rq_config_override: Option<&RqConfig>,
    quic_auth_override: Option<&RqAuthChoice>,
) -> Result<serde_json::Value, String> {
    let order = auto_send_order(args, rq_config_override.is_some());
    try_auto_transports(order, |transport| {
        try_address_candidates(transport, addresses, |address| {
            send_to_addr_with_transport(
                runtime,
                args,
                transport,
                address,
                rq_config_override,
                quic_auth_override,
            )
        })
    })
}

/// Compute the permitted legs from caller-supplied configuration before SSH
/// optionally generates a fresh key for a QUIC delta proof.
fn auto_send_order(args: &SendArgs, rq_preconfigured: bool) -> &'static [Transport] {
    Transport::auto_fallback_order(
        cli_content_delta_enabled(args.no_delta),
        args.allow_plaintext_fallback,
        rq_preconfigured
            || args.rq_auth_key_stdin
            || args.rq_allow_unauthenticated_lab
            || configured_rq_auth_key(args.rq_auth_key_hex.as_deref()).is_some(),
    )
}

fn try_auto_transports(
    order: &[Transport],
    mut attempt: impl FnMut(Transport) -> Result<serde_json::Value, SendTransportFailure>,
) -> Result<serde_json::Value, String> {
    let mut attempts = Vec::new();
    for &transport in order {
        eprintln!("[atp] transport selection: trying {}", transport.cli_arg());
        match attempt(transport) {
            Ok(report) => {
                eprintln!(
                    "[atp] transport selection: selected {}",
                    transport.cli_arg()
                );
                attempts.push(TransportAttempt {
                    transport,
                    status: TransportAttemptStatus::Selected,
                });
                return Ok(add_auto_selection_metadata(report, &attempts));
            }
            Err(SendTransportFailure {
                message,
                transport_fallback_eligible,
                ..
            }) => {
                if !transport_fallback_eligible {
                    return Err(format!(
                        "atp --transport auto aborted after non-fallback-safe {} failure: {message}",
                        transport.cli_arg()
                    ));
                }
                stderrln!(
                    "[atp] transport selection: {} unavailable before transfer: {message}",
                    transport.cli_arg()
                );
                attempts.push(TransportAttempt {
                    transport,
                    status: TransportAttemptStatus::Failed(message),
                });
            }
        }
    }
    Err(auto_transport_exhausted_error(&attempts))
}

fn print_tcp_send_progress(start: Instant, done: u64, total: u64) {
    let mut progress = TransferProgress::new(total, 0);
    progress.record_bytes(done);
    let snap = progress.snapshot(start.elapsed());
    let eta = snap
        .eta
        .map_or_else(String::new, |e| format!("  eta {e:.1?}"));
    eprintln!(
        "[atp] progress transport=tcp pct={:>3.0} bytes={done}/{total} \
         throughput_bytes_per_sec={:.0}{eta} fanout=1",
        snap.fraction * 100.0,
        snap.rate_bytes_per_sec,
    );
}

fn send_to_addr_with_transport(
    runtime: &asupersync::runtime::Runtime,
    args: &SendArgs,
    transport: Transport,
    addr: SocketAddr,
    rq_config_override: Option<&RqConfig>,
    quic_auth_override: Option<&RqAuthChoice>,
) -> Result<serde_json::Value, SendTransportFailure> {
    validate_rq_control_options(
        transport,
        args.rq_authenticated_control,
        args.rq_delta_chunks,
        args.rq_cdc_delta,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
    )?;
    validate_quic_delta_chunks_options(
        transport,
        args.quic_delta_chunks,
        args.quic_cdc_delta,
        args.quic_tree_delta,
        args.quic_resume,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
        args.compress,
    )?;
    let bwlimit_bps = normalize_bwlimit_bps(args.bwlimit_bps)?;

    let source = args.source.clone();
    let peer_id = args.peer_id.clone();
    let filter = send_filter(args);
    let mirror_request = args.mirror.request();
    match transport {
        Transport::Auto => Err(SendTransportFailure::fatal(
            "internal error: auto is a selector, not a concrete transport",
        )),
        Transport::Tcp => {
            let cfg = tcp_config(args.max_bytes, !args.no_delta);
            let options = SendOptions::new()
                .with_compression(args.compress.mode())
                .with_bandwidth_limit(bwlimit_bps);
            print_compression_offer(args.compress);
            // Monotonic progress + ETA on stderr (stdout stays the JSON report).
            let start = std::time::Instant::now();
            let (report, mirrored) = runtime
                .block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("sender cx");
                    let progress = move |done, total| print_tcp_send_progress(start, done, total);
                    if let Some(request) = mirror_request {
                        transport_tcp::send_path_mirrored(
                            &cx, addr, &source, cfg, &peer_id, options, request, progress,
                        )
                        .await
                        .map(|sent| (sent.report, Some(sent.mirror)))
                    } else {
                        transport_tcp::send_path_with_options(
                            &cx, addr, &source, cfg, &peer_id, &filter, options, progress,
                        )
                        .await
                        .map(|report| (report, None))
                    }
                }))
                .map_err(|error| {
                    let answered = matches!(error, TransportError::HandshakeRejected(_));
                    let failure = classify_tcp_send_failure(error);
                    mirror::after_refusal(failure, mirror_request, answered)
                })?;
            let elapsed = start.elapsed();
            print_atp_metrics_line(
                "send",
                Transport::Tcp,
                report.bytes_sent,
                Some(report.symbols_sent),
                Some(report.receipt.symbols_accepted),
                report.feedback_rounds,
                Some(report.receipt.decode_micros),
                1,
                Some(elapsed),
            );
            let mut json = tcp_send_json(&report, Some(elapsed));
            mirror::finish_send_report(&mut json, mirrored.as_ref());
            Ok(json)
        }
        Transport::Rq => {
            // rq has no codec path. `--transport rq --compress` is refused up
            // front; under `--transport auto` the candidate is skipped, so the
            // requested compression is never dropped silently.
            if args.compress != Compress::Off {
                return Err(rq_compression_unavailable(args.compress));
            }
            let cfg = match rq_config_override {
                Some(config) => config.clone(),
                None => rq_send_config(args)?,
            };
            let chosen_fanout = cfg.udp_fanout.max(1);
            let options = rq_cli_send_options(args).with_bandwidth_limit(bwlimit_bps);
            let start = Instant::now();
            let (report, mirrored) = runtime
                .block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("sender cx");
                    if let Some(request) = mirror_request {
                        transport_rq::send_path_mirrored(
                            &cx, addr, &source, cfg, &peer_id, options, request,
                        )
                        .await
                        .map(|sent| (sent.report, Some(sent.mirror)))
                    } else {
                        transport_rq::send_path_with_options_filtered(
                            &cx, addr, &source, cfg, &peer_id, options, &filter,
                        )
                        .await
                        .map(|report| (report, None))
                    }
                }))
                .map_err(|error| {
                    let answered = matches!(error, RqError::HandshakeRejected(_));
                    let failure = classify_rq_send_failure(error);
                    mirror::after_refusal(failure, mirror_request, answered)
                })?;
            let elapsed = start.elapsed();
            print_atp_metrics_line(
                "send",
                Transport::Rq,
                report.bytes_sent,
                Some(report.symbols_sent),
                Some(report.receipt.symbols_accepted),
                report.feedback_rounds,
                None,
                chosen_fanout,
                Some(elapsed),
            );
            print_rq_udp_send_acceleration_line(&report.udp_send_acceleration);
            let mut json = rq_send_json(&report, chosen_fanout, Some(elapsed));
            mirror::finish_send_report(&mut json, mirrored.as_ref());
            Ok(json)
        }
        Transport::Quic => {
            #[cfg(feature = "tls")]
            {
                use asupersync::net::atp::transport_quic::{
                    QuicTransportError, send_path_mirrored,
                    send_path_with_options_and_limiter_report_filtered,
                };

                let cfg = quic_config_send(args, quic_auth_override)?;
                let chosen_fanout = cfg.datagram_fanout.max(1);
                let options = quic_cli_send_options(args);
                print_compression_offer(args.compress);
                let start = Instant::now();
                let (outcome, mirrored) = runtime
                    .block_on(runtime.handle().spawn(async move {
                        let cx = Cx::current().expect("sender cx");
                        if let Some(request) = mirror_request {
                            send_path_mirrored(&cx, addr, &source, cfg, &peer_id, options, request)
                                .await
                                .map(|sent| (sent.report, Some(sent.mirror)))
                        } else {
                            send_path_with_options_and_limiter_report_filtered(
                                &cx, addr, &source, cfg, &peer_id, options, &filter,
                            )
                            .await
                            .map(|outcome| (outcome, None))
                        }
                    }))
                    .map_err(|error| {
                        let answered = matches!(error, QuicTransportError::HandshakeRejected(_));
                        let failure = classify_quic_send_failure(error);
                        mirror::after_refusal(failure, mirror_request, answered)
                    })?;
                let elapsed = start.elapsed();
                let report = &outcome.report;
                print_atp_metrics_line(
                    "send",
                    Transport::Quic,
                    report.bytes_sent,
                    Some(report.symbols_sent),
                    Some(report.receipt.symbols_accepted),
                    report.feedback_rounds,
                    Some(report.receipt.decode_micros),
                    chosen_fanout,
                    Some(elapsed),
                );
                print_quic_limiter_line(&outcome.limiter, Some(elapsed));
                let mut json =
                    quic_send_json(report, &outcome.limiter, chosen_fanout, Some(elapsed));
                mirror::finish_send_report(&mut json, mirrored.as_ref());
                Ok(json)
            }
            #[cfg(not(feature = "tls"))]
            {
                Err(SendTransportFailure::fatal(
                    "this atp binary was built without TLS — rebuild with --features atp-cli,tls-ring (or --features atp-cli,tls) for host CLI QUIC/TLS",
                ))
            }
        }
    }
}

#[derive(Debug)]
struct RemoteTarget {
    ssh_host: String,
    remote_path: String,
}

impl RemoteTarget {
    fn parse(target: &str) -> Option<Self> {
        let (ssh_host, remote_path) = split_remote_target(target)?;
        if ssh_host.trim().is_empty() || remote_path.trim().is_empty() {
            return None;
        }
        let looks_like_remote_path = target.contains('@')
            || remote_path.starts_with('/')
            || remote_path.starts_with("./")
            || remote_path.starts_with("../")
            || remote_path.starts_with('~')
            || looks_like_windows_shell_path(remote_path);
        if !looks_like_remote_path {
            return None;
        }
        Some(Self {
            ssh_host: ssh_host.to_string(),
            remote_path: remote_path.to_string(),
        })
    }
}

fn split_remote_target(target: &str) -> Option<(&str, &str)> {
    if let Some(open) = target.rfind('[') {
        let bracketed_host = open == 0 || target.as_bytes().get(open - 1) == Some(&b'@');
        if bracketed_host {
            let close = open + 1 + target[open + 1..].find(']')?;
            if target.as_bytes().get(close + 1) == Some(&b':') {
                return Some((&target[..=close], &target[close + 2..]));
            }
        }
    }
    target.split_once(':')
}

fn looks_like_windows_shell_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    value.contains('\\')
        || value.starts_with("//")
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn validate_posix_ssh_path(label: &str, path: &str) -> Result<(), String> {
    if looks_like_windows_shell_path(path) {
        return Err(format!(
            "SSH bootstrap uses POSIX shell commands and cannot use Windows-style {label} path \
             {path:?}; start `atp recv` directly on Windows and send to its listener address"
        ));
    }
    Ok(())
}

fn validate_posix_ssh_bootstrap(args: &SendArgs, remote: &RemoteTarget) -> Result<(), String> {
    validate_posix_ssh_path("remote destination", &remote.remote_path)?;
    validate_posix_ssh_path("remote atp executable", &args.remote_atp)?;
    for (label, path) in [
        ("remote server certificate", args.server_cert.as_deref()),
        ("remote server key", args.server_key.as_deref()),
    ] {
        if let Some(path) = path {
            let path = path.to_string_lossy();
            validate_posix_ssh_path(label, &path)?;
        }
    }
    Ok(())
}

fn validate_ssh_bootstrap(
    shell: RemoteShell,
    args: &SendArgs,
    remote: &RemoteTarget,
) -> Result<(), String> {
    if shell == RemoteShell::Posix {
        validate_posix_ssh_bootstrap(args, remote)?;
    }
    Ok(())
}

fn run_send_via_ssh(
    mut args: SendArgs,
    remote: &RemoteTarget,
    prepared_auth: Option<RqAuthChoice>,
) -> Result<(), String> {
    if args.allow_unauthenticated_delta_sidecar {
        return Err(
            "--allow-unauthenticated-delta-sidecar was removed; RQ delta negotiation is authenticated on the existing control stream"
                .to_string(),
        );
    }
    // The permanent cache is authenticated with this key on every invocation.
    // A fresh bootstrap key works once and then strands the journal on retry.
    let prepared_auth = if (args.quic_resume || args.resume) && prepared_auth.is_none() {
        let key = args
            .rq_auth_key_hex
            .take()
            .map(SecretString::from_string)
            .or_else(|| configured_rq_auth_key(None))
            .ok_or_else(|| {
                let option = if args.resume {
                    "--resume"
                } else {
                    "--quic-resume"
                };
                format!(
                    "{option} over SSH requires the same shared key on every attempt: \
                 use --rq-auth-key-stdin, set {RQ_AUTH_ENV}, or pass --rq-auth-key-hex"
                )
            })?;
        Some(RqAuthChoice::Key(auth_key_from_configured_hex(
            key.as_str(),
        )?))
    } else {
        prepared_auth
    };
    let remote_shell =
        resolve_remote_shell(args.remote_shell, &args.ssh_options, &remote.ssh_host)?;
    validate_ssh_bootstrap(remote_shell, &args, remote)?;
    if args.no_tailscale && args.prefer == PathPreference::Tailscale {
        return Err("--no-tailscale conflicts with --prefer tailscale".to_string());
    }
    validate_requested_bwlimit_transport(args.transport, args.bwlimit_bps)?;
    let requested = args.transport;
    let auto_order = if requested == Transport::Auto {
        auto_send_order(&args, prepared_auth.is_some())
    } else {
        &[]
    };
    let uses_quic = matches!(requested, Transport::Auto | Transport::Quic);
    if uses_quic && (args.server_cert.is_none() || args.server_key.is_none()) {
        return Err(format!(
            "SSH bootstrap with --transport {} requires --server-cert and --server-key \
             (paths on the remote host to the receiver's PEM certificate chain and private key)",
            requested.cli_arg(),
        ));
    }
    if uses_quic && args.server_name.is_none() {
        args.server_name = Some(default_quic_server_name_for_ssh(remote));
    }
    // The explicit auto downgrade grant authorizes the TCP receiver's bind
    // as well as the sender's dial. Direct TCP retains its separate opt-in.
    args.allow_plaintext |= requested == Transport::Auto && args.allow_plaintext_fallback;
    let needs_key = requested == Transport::Rq
        || (uses_quic && cli_quic_delta_enabled(args.no_delta))
        || (requested == Transport::Auto && auto_order.contains(&Transport::Rq));
    let transfer_auth = match prepared_auth {
        None if needs_key => Some(resolve_rq_auth_choice_owned(
            args.rq_auth_key_hex.take().map(SecretString::from_string),
            args.rq_allow_unauthenticated_lab,
            true,
        )?),
        other => other,
    };

    let data_host = choose_data_host(&args, remote, remote_shell);
    let delta_package = if args.transport != Transport::Rq
        || !args.allow_unauthenticated_delta_sidecar
        || !cli_content_delta_enabled(args.no_delta)
    {
        None
    } else {
        prepare_delta_ssh_send(&args, remote, remote_shell)?
    };
    let mut delta_package_guard = None;
    if let Some(delta) = delta_package {
        match delta {
            DeltaPreparedSend::Package {
                package_root,
                plan,
                package_payload_bytes,
                subdelta_chunks,
            } => {
                eprintln!(
                    "[atp] delta planner: sending {} chunk(s), {} logical byte(s), {} package byte(s), {} sub-delta chunk(s), shared {} chunk(s)",
                    plan.missing_chunks.len(),
                    plan.missing_bytes,
                    package_payload_bytes,
                    subdelta_chunks,
                    plan.shared_chunks
                );
                delta_package_guard = Some(DeltaPackageRootGuard::new(package_root.clone())?);
                args.source = package_root;
            }
        }
    }
    let data_target = socket_target(&data_host, args.remote_listen.port());
    let addresses = resolve(&data_target)?;
    let runtime = build_runtime(args.workers)?;
    let mut receiver_error = None;
    let mut attempt = |transport| {
        args.transport = transport;
        validate_plaintext_tcp(transport, &addresses, args.allow_plaintext, "to")?;
        if transport == Transport::Rq && args.compress != Compress::Off {
            return Err(rq_compression_unavailable(args.compress));
        }
        let auth = transfer_auth
            .as_ref()
            .filter(|_| transport != Transport::Tcp);
        let rq_config = auth
            .filter(|_| transport == Transport::Rq)
            .map(|key| rq_send_config_with_auth(&args, key))
            .transpose()?;
        let (report, error) = try_address_candidates(transport, &addresses, |mut address| {
            // Each address/transport gets its own one-shot receiver. DNS and
            // path selection are pinned; only the announced port may change.
            let mut child = spawn_remote_receiver(&args, remote, auth, remote_shell)?;
            let redaction = rq_auth_key(auth).map(auth_key_hex_secret);
            let (port, stderr) = wait_for_remote_ready(
                &mut child,
                Duration::from_secs(args.ssh_ready_timeout_secs.max(1)),
                redaction,
                transport,
                args.remote_listen.port(),
            )?;
            let another_address = addresses.last() != Some(&address);
            address.set_port(port);
            let result = send_to_addr_with_transport(
                &runtime,
                &args,
                transport,
                address,
                rq_config.as_ref(),
                auth,
            );
            let may_retry = another_address
                || (requested == Transport::Auto && auto_order.last() != Some(&transport));
            finish_ssh_send_attempt(&mut child, &stderr, result, may_retry)
        })?;
        receiver_error = error;
        Ok(report)
    };
    let mut report = if requested == Transport::Auto {
        try_auto_transports(auto_order, attempt)?
    } else {
        attempt(requested).map_err(|failure| failure.message)?
    };
    let cleanup_error = delta_package_guard.and_then(|mut guard| guard.cleanup().err());
    if let Some(error) = &receiver_error {
        report["ssh_receiver_error"] = serde_json::json!(error);
    }
    if let Some(error) = &cleanup_error {
        report["sender_cleanup_error"] = serde_json::json!(error);
    }
    let error = receiver_error
        .or(cleanup_error)
        .or_else(|| mirror::report_error(&report));
    if let Some(error) = &error {
        report["error"] = serde_json::json!(error);
    }
    print_json(&report);
    error.map_or(Ok(()), Err)
}

fn rq_compression_unavailable(compress: Compress) -> SendTransportFailure {
    SendTransportFailure::transport_fallback(format!(
        "rq skipped: --compress {} needs tcp or quic",
        compress.cli_arg()
    ))
}

fn finish_ssh_send_attempt(
    child: &mut Child,
    stderr: &mpsc::Receiver<String>,
    result: Result<serde_json::Value, SendTransportFailure>,
    may_retry: bool,
) -> Result<(serde_json::Value, Option<String>), SendTransportFailure> {
    match result {
        Ok(report) => {
            // The sender already owns a verified receipt. A later SSH exit
            // can fail the command, but cannot erase that report or trigger a retry.
            let error = match wait_child_timeout(
                child,
                Duration::from_secs(60),
                "remote atp receiver",
            ) {
                Ok(status) if status.success() => None,
                Ok(status) => Some(format!(
                    "remote atp receiver exited with {status} after local send completion; stderr: {}",
                    completed_remote_stderr(stderr),
                )),
                Err(error) => Some(format!("after local send completion: {error}")),
            };
            Ok((report, error))
        }
        Err(failure)
            if may_retry
                && (failure.address_fallback_eligible || failure.transport_fallback_eligible) =>
        {
            // Killing the local SSH process cannot confirm remote termination.
            // Wait out the one-shot receiver's accept deadline. Retry only if
            // both ends independently report a pre-transfer failure.
            let timeout = Duration::from_secs(DEFAULT_RECV_ACCEPT_TIMEOUT_SECS + 5);
            let status = wait_child_timeout(child, timeout, "remote atp receiver before retry")
                .map_err(|error| {
                    SendTransportFailure::fatal(format!("{}; {error}", failure.message))
                })?;
            let log = completed_remote_stderr(stderr);
            if status.code() == Some(1) && ssh_receiver_failed_before_transfer(&log) {
                Err(failure)
            } else {
                Err(SendTransportFailure::fatal(format!(
                    "{}; cannot confirm a pre-transfer remote failure (exit {status}); stderr: {}",
                    failure.message, log,
                )))
            }
        }
        Err(failure) => {
            terminate_and_reap(child);
            Err(failure)
        }
    }
}

fn ssh_receiver_failed_before_transfer(log: &str) -> bool {
    // These are existing recv --once terminal diagnostics, including on older
    // peers. PowerShell may decorate native stderr. Unknown diagnostics, TLS
    // refusal, lost SSH, and post-publication failures cannot authorize a retry.
    let Some(message) = log.lines().rev().find_map(|line| {
        let (prefix, message) = line.trim_start().split_once("atp failed: ")?;
        (prefix.is_empty() || prefix.ends_with(" : ") || prefix.ends_with('>')).then_some(message)
    }) else {
        return false;
    };
    !authentication_rejection(message)
        && (message.starts_with(
            "[ASUP-E804] transport timeout during quic server accept handshake after ",
        ) || message
            .starts_with("[ASUP-E804] transport timeout during receive sender handshake after ")
            || message.starts_with("[ASUP-E802] handshake rejected by peer: ")
            || message.starts_with("io error: accept timed out after "))
}

#[derive(Debug)]
enum DeltaPreparedSend {
    Package {
        package_root: PathBuf,
        plan: DeltaResyncPlan,
        package_payload_bytes: u64,
        subdelta_chunks: usize,
    },
}

#[derive(Debug)]
struct DeltaPackageRootGuard {
    root: Option<PathBuf>,
}

impl DeltaPackageRootGuard {
    fn new(root: PathBuf) -> Result<Self, String> {
        let name = root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("delta package root has no UTF-8 name: {}", root.display()))?;
        if !name.starts_with(DELTA_PACKAGE_PREFIX) {
            return Err(format!(
                "refusing to own non-package temporary path: {}",
                root.display()
            ));
        }
        Ok(Self { root: Some(root) })
    }

    fn cleanup(&mut self) -> Result<(), String> {
        let Some(root) = self.root.take() else {
            return Ok(());
        };
        match remove_delta_path_if_exists(&root, "remove sender delta package") {
            Ok(()) => Ok(()),
            Err(error) => {
                self.root = Some(root);
                Err(error)
            }
        }
    }
}

impl Drop for DeltaPackageRootGuard {
    fn drop(&mut self) {
        if let Some(root) = self.root.take() {
            let _ = remove_delta_path_if_exists(&root, "remove sender delta package");
        }
    }
}

#[derive(Debug)]
struct DeltaSourceSnapshot {
    manifest: PersistentChunkManifest,
    chunks_by_content: BTreeMap<String, Vec<u8>>,
    object_sha256_hex: String,
    logical_file_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaCliState {
    schema: String,
    manifest_hex: String,
    object_sha256_hex: String,
    chunk_count: usize,
    logical_file_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chunk_signatures: Vec<DeltaChunkSignatureState>,
}

impl DeltaCliState {
    fn manifest(&self) -> Result<PersistentChunkManifest, String> {
        if self.schema != DELTA_STATE_SCHEMA {
            return Err(format!("unsupported delta state schema: {}", self.schema));
        }
        let bytes = hex::decode(&self.manifest_hex)
            .map_err(|err| format!("decode delta state manifest hex: {err}"))?;
        PersistentChunkManifest::from_canonical_bytes(&bytes)
            .map_err(|err| format!("decode delta state manifest: {err}"))
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaChunkSignatureState {
    content_id_hex: String,
    size_bytes: u64,
    signature: SubBlockSignature,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaSubchunkSignatureRequest {
    schema: String,
    chunks: Vec<DeltaSubchunkSignatureRequestChunk>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaSubchunkSignatureRequestChunk {
    content_id_hex: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaSubchunkSignatureResponse {
    schema: String,
    signatures: Vec<DeltaChunkSignatureState>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaPackageMetadata {
    schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_manifest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_manifest_b64: Option<String>,
    object_sha256_hex: String,
    #[serde(default)]
    missing_chunks: Vec<DeltaPackageChunkMetadata>,
    #[serde(default)]
    subdelta_chunks: Vec<DeltaPackageSubdeltaMetadata>,
    #[serde(default)]
    repeated_chunks: Vec<DeltaPackageRepeatedChunkMetadata>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaPackageChunkMetadata {
    content_id_hex: String,
    size_bytes: u64,
    file_name: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaPackageSubdeltaMetadata {
    target_content_id_hex: String,
    target_sha256_hex: String,
    target_size_bytes: u64,
    base_content_id_hex: String,
    base_size_bytes: u64,
    ops_file_name: String,
    ops_wire_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeltaPackageRepeatedChunkMetadata {
    target_content_id_hex: String,
    target_size_bytes: u64,
}

#[derive(Debug)]
struct DeltaPackageBuild {
    whole_chunks: Vec<DeltaWholeChunkPackage>,
    subdelta_chunks: Vec<DeltaSubdeltaPackage>,
    repeated_chunks: Vec<DeltaRepeatedChunkPackage>,
    payload_bytes: u64,
}

#[derive(Debug)]
struct DeltaWholeChunkPackage {
    chunk: CasChunkRef,
    payload: Vec<u8>,
}

#[derive(Debug)]
struct DeltaSubdeltaPackage {
    target_chunk: CasChunkRef,
    target_sha256_hex: String,
    base_chunk: CasChunkRef,
    encoded_ops: Vec<u8>,
    ops_wire_bytes: u64,
}

#[derive(Debug)]
struct DeltaRepeatedChunkPackage {
    chunk: CasChunkRef,
}

#[derive(Debug)]
struct DeltaPackageWrite {
    package_root: PathBuf,
    package_payload_bytes: u64,
    subdelta_chunks: usize,
}

#[derive(Debug)]
struct DeltaTreeFile {
    rel_path: String,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct DeltaSnapshotBudget {
    max_bytes: u64,
    logical_bytes: u64,
}

impl DeltaSnapshotBudget {
    fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            logical_bytes: 0,
        }
    }

    fn read_file(&mut self, path: &Path) -> Result<Vec<u8>, DeltaSnapshotFailure> {
        ensure_delta_path_chain(path, "read delta snapshot file")
            .map_err(DeltaSnapshotFailure::fatal)?;
        let remaining = self.max_bytes.saturating_sub(self.logical_bytes);
        let host_limit = usize::try_from(remaining).unwrap_or(usize::MAX.saturating_sub(1));
        let mut file = fs::File::open(path).map_err(|err| {
            DeltaSnapshotFailure::fatal(format!("open delta snapshot {}: {err}", path.display()))
        })?;
        let bytes = read_file_limited_before_deadline(
            &mut file,
            host_limit,
            None,
            &format!("read delta snapshot {}", path.display()),
        )
        .map_err(DeltaSnapshotFailure::fatal)?;
        let len = u64::try_from(bytes.len()).map_err(|_| {
            DeltaSnapshotFailure::fatal("delta snapshot file length exceeds u64::MAX")
        })?;
        self.logical_bytes = self.logical_bytes.checked_add(len).ok_or_else(|| {
            DeltaSnapshotFailure::fatal("delta snapshot logical size exceeds u64::MAX")
        })?;
        if self.logical_bytes > self.max_bytes {
            return Err(DeltaSnapshotFailure::fatal(format!(
                "delta snapshot logical size {} exceeds --max-bytes {}",
                self.logical_bytes, self.max_bytes
            )));
        }
        Ok(bytes)
    }
}

#[derive(Debug)]
enum DeltaSnapshotFailure {
    UnsupportedCapability(String),
    Fatal(String),
}

impl DeltaSnapshotFailure {
    fn unsupported(message: impl Into<String>) -> Self {
        Self::UnsupportedCapability(message.into())
    }

    fn fatal(message: impl Into<String>) -> Self {
        Self::Fatal(message.into())
    }
}

impl std::fmt::Display for DeltaSnapshotFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedCapability(message) | Self::Fatal(message) => {
                formatter.write_str(message)
            }
        }
    }
}

fn delta_link_or_reparse_prefix(path: &Path, operation: &str) -> Result<Option<PathBuf>, String> {
    let mut ancestors = path
        .ancestors()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .collect::<Vec<_>>();
    ancestors.reverse();
    for ancestor in ancestors {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                if path_is_link_or_reparse_sync(ancestor).map_err(|err| {
                    format!(
                        "inspect path prefix {} before {operation}: {err}",
                        ancestor.display()
                    )
                })? {
                    return Ok(Some(ancestor.to_path_buf()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "inspect path prefix {} before {operation}: {err}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(None)
}

fn ensure_delta_path_chain(path: &Path, operation: &str) -> Result<(), String> {
    if let Some(prefix) = delta_link_or_reparse_prefix(path, operation)? {
        return Err(format!(
            "refusing to {operation} through symlink or reparse-point prefix {}",
            prefix.display()
        ));
    }
    Ok(())
}

fn delta_path_metadata(path: &Path, operation: &str) -> Result<Option<fs::Metadata>, String> {
    ensure_delta_path_chain(path, operation)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "inspect delta path {} before {operation}: {err}",
            path.display()
        )),
    }
}

fn require_delta_directory(path: &Path, operation: &str) -> Result<(), String> {
    let metadata = delta_path_metadata(path, operation)?
        .ok_or_else(|| format!("delta directory does not exist: {}", path.display()))?;
    if !metadata.is_dir() {
        return Err(format!("delta path is not a directory: {}", path.display()));
    }
    Ok(())
}

fn create_delta_dir(path: &Path, operation: &str) -> Result<(), String> {
    ensure_delta_path_chain(path, operation)?;
    fs::create_dir(path).map_err(|err| format!("{operation} {}: {err}", path.display()))?;
    require_delta_directory(path, operation)
}

fn create_delta_dir_all(path: &Path, operation: &str) -> Result<(), String> {
    ensure_delta_path_chain(path, operation)?;
    fs::create_dir_all(path).map_err(|err| format!("{operation} {}: {err}", path.display()))?;
    require_delta_directory(path, operation)
}

fn create_delta_file(path: &Path, operation: &str) -> Result<fs::File, String> {
    if let Some(metadata) = delta_path_metadata(path, operation)?
        && !metadata.is_file()
    {
        return Err(format!(
            "refusing to replace non-file delta path {}",
            path.display()
        ));
    }
    fs::File::create(path).map_err(|err| format!("{operation} {}: {err}", path.display()))
}

fn write_delta_file(
    file: &mut fs::File,
    path: &Path,
    bytes: &[u8],
    operation: &str,
) -> Result<(), String> {
    ensure_delta_path_chain(path, operation)?;
    file.write_all(bytes)
        .map_err(|err| format!("{operation} {}: {err}", path.display()))
}

fn read_delta_file_bounded_before(
    path: &Path,
    max_bytes: usize,
    deadline: Option<Instant>,
    operation: &str,
) -> Result<Vec<u8>, String> {
    let metadata = delta_path_metadata(path, operation)?
        .ok_or_else(|| format!("delta file does not exist: {}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "delta path is not a regular file: {}",
            path.display()
        ));
    }
    let mut file = fs::File::open(path)
        .map_err(|err| format!("open delta file {} for {operation}: {err}", path.display()))?;
    read_file_limited_before_deadline(&mut file, max_bytes, deadline, operation)
        .map_err(|err| format!("{}: {err}", path.display()))
}

fn read_delta_file_exact_before(
    path: &Path,
    declared_bytes: u64,
    hard_cap: usize,
    deadline: Option<Instant>,
    operation: &str,
) -> Result<Vec<u8>, String> {
    let expected = usize::try_from(declared_bytes)
        .map_err(|_| format!("{operation} declared size exceeds usize::MAX"))?;
    if expected > hard_cap {
        return Err(format!(
            "{operation} declared size {expected} exceeds {hard_cap} byte limit"
        ));
    }
    let bytes = read_delta_file_bounded_before(path, expected, deadline, operation)?;
    if bytes.len() != expected {
        return Err(format!(
            "{operation} size mismatch: expected {expected}, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn rename_delta_path(from: &Path, to: &Path, operation: &str) -> Result<(), String> {
    if delta_path_metadata(from, operation)?.is_none() {
        return Err(format!(
            "delta rename source does not exist: {}",
            from.display()
        ));
    }
    if delta_path_metadata(to, operation)?.is_some() {
        return Err(format!(
            "delta rename destination already exists: {}",
            to.display()
        ));
    }
    fs::rename(from, to)
        .map_err(|err| format!("{operation} {} to {}: {err}", from.display(), to.display()))
}

fn remove_delta_path_if_exists(path: &Path, operation: &str) -> Result<(), String> {
    let Some(metadata) = delta_path_metadata(path, operation)? else {
        return Ok(());
    };
    if metadata.is_dir() {
        fs::remove_dir_all(path).map_err(|err| format!("{operation} {}: {err}", path.display()))
    } else {
        fs::remove_file(path).map_err(|err| format!("{operation} {}: {err}", path.display()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaInternalName {
    State,
    Package,
}

fn delta_internal_name(name: &str) -> Option<DeltaInternalName> {
    let key = portable_path_collision_key(name);
    let state_key = portable_path_collision_key(DELTA_STATE_DIR);
    let package_key = portable_path_collision_key(DELTA_PACKAGE_PREFIX);
    if key == state_key {
        Some(DeltaInternalName::State)
    } else if key.starts_with(&package_key) {
        Some(DeltaInternalName::Package)
    } else {
        None
    }
}

fn cli_delta_policy_is_content_only(policy: &MetadataPolicy) -> bool {
    !policy.preserve_unix_permissions
        && !policy.preserve_windows_attributes
        && !policy.preserve_extended_attributes
        && !policy.preserve_symlinks
        && !policy.preserve_timestamps
        && !policy.record_platform_metadata
}

fn cli_content_delta_enabled(no_delta: bool) -> bool {
    !no_delta && cli_delta_policy_is_content_only(&selected_cli_metadata_policy())
}

fn cli_quic_delta_enabled(no_delta: bool) -> bool {
    !no_delta
}

#[cfg(test)]
fn validate_user_transfer_namespace(source: &Path) -> Result<(), String> {
    validate_user_transfer_namespace_filtered(source, &FilterSet::new())
}

fn validate_user_transfer_namespace_filtered(
    source: &Path,
    filter: &FilterSet,
) -> Result<(), String> {
    validate_user_transfer_namespace_entry(source, "", filter)
}

fn validate_user_transfer_namespace_entry(
    path: &Path,
    rel_path: &str,
    filter: &FilterSet,
) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("inspect source namespace {}: {err}", path.display()))?;
    let is_directory = metadata.is_dir()
        && !path_is_link_or_reparse_sync(path)
            .map_err(|err| format!("inspect source namespace {}: {err}", path.display()))?;
    let is_root = rel_path.is_empty();
    let filter_path = if is_root {
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("transfer")
    } else {
        rel_path
    };
    if (!is_root || !is_directory) && !filter.is_included(filter_path, is_directory) {
        if is_root {
            return Err(format!(
                "source file is excluded by selection rules: {}",
                path.display()
            ));
        }
        return Ok(());
    }

    if let Some(name) = path.file_name().and_then(|name| name.to_str())
        && delta_internal_name(name).is_some()
    {
        return Err(format!(
            "source contains reserved ATP delta namespace path: {}",
            path.display()
        ));
    }
    if !is_directory {
        return Ok(());
    }

    let entries = fs::read_dir(path)
        .map_err(|err| format!("read source namespace {}: {err}", path.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("read source namespace entry {}: {err}", path.display()))?;
        let name = entry.file_name();
        // Match the same lossy spelling as source discovery before its strict
        // Unicode/portable-name validation. An excluded node is never opened.
        let name = name.to_string_lossy();
        let child_rel = if rel_path.is_empty() {
            name.to_string()
        } else {
            format!("{rel_path}/{name}")
        };
        validate_user_transfer_namespace_entry(&entry.path(), &child_rel, filter)?;
    }
    Ok(())
}

fn validate_canonical_hex_hash(value: &str, label: &str) -> Result<(), String> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(format!(
            "{label} must be exactly 64 lowercase hexadecimal characters"
        ))
    }
}

fn canonical_delta_chunk_file_name(content_id_hex: &str) -> Result<String, String> {
    validate_canonical_hex_hash(content_id_hex, "delta chunk content id")?;
    Ok(format!("{content_id_hex}.chunk"))
}

fn canonical_delta_ops_file_name(
    target_content_id_hex: &str,
    base_content_id_hex: &str,
) -> Result<String, String> {
    validate_canonical_hex_hash(target_content_id_hex, "delta ops target content id")?;
    validate_canonical_hex_hash(base_content_id_hex, "delta ops base content id")?;
    Ok(format!(
        "{target_content_id_hex}-from-{}.subdelta.ops",
        &base_content_id_hex[..16]
    ))
}

fn require_canonical_delta_file_name(
    actual: &str,
    expected: &str,
    label: &str,
) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "noncanonical {label} filename {actual:?}; expected {expected:?}"
        ));
    }
    validate_portable_relative_path(actual)
        .map_err(|_| format!("unsafe {label} filename: {actual:?}"))
}

fn validate_subdelta_output_size(ops: &[SubDeltaOp], expected_bytes: u64) -> Result<(), String> {
    if expected_bytes > u64::try_from(DELTA_MAX_CHUNK_BYTES).unwrap_or(u64::MAX) {
        return Err(format!(
            "delta sub-delta target size {expected_bytes} exceeds {} byte limit",
            DELTA_MAX_CHUNK_BYTES
        ));
    }
    let output_bytes = ops.iter().try_fold(0u64, |total, op| {
        let len = match op {
            SubDeltaOp::Copy { len, .. } => u64::from(*len),
            SubDeltaOp::Literal(bytes) => u64::try_from(bytes.len())
                .map_err(|_| "delta sub-delta literal length exceeds u64::MAX".to_string())?,
        };
        total
            .checked_add(len)
            .ok_or_else(|| "delta sub-delta output length overflow".to_string())
    })?;
    if output_bytes != expected_bytes {
        return Err(format!(
            "delta sub-delta output size mismatch: expected {expected_bytes}, ops produce {output_bytes}"
        ));
    }
    Ok(())
}

fn validate_subdelta_op_count_before_decode(bytes: &[u8]) -> Result<(), String> {
    let header_len = DELTA_SUBDELTA_OPS_MAGIC
        .len()
        .checked_add(8)
        .ok_or_else(|| "delta sub-delta header length overflow".to_string())?;
    let header = bytes
        .get(..header_len)
        .ok_or_else(|| "delta sub-delta op stream is truncated".to_string())?;
    if !header.starts_with(DELTA_SUBDELTA_OPS_MAGIC) {
        return Err("delta sub-delta op stream has invalid magic".to_string());
    }
    let count_bytes: [u8; 8] = header[DELTA_SUBDELTA_OPS_MAGIC.len()..]
        .try_into()
        .map_err(|_| "delta sub-delta op count is truncated".to_string())?;
    let op_count = usize::try_from(u64::from_be_bytes(count_bytes))
        .map_err(|_| "delta sub-delta op count exceeds usize::MAX".to_string())?;
    let max_op_count = bytes.len().saturating_sub(header_len) / DELTA_MIN_SUBDELTA_OP_BYTES;
    if op_count > max_op_count {
        return Err(format!(
            "delta sub-delta op count {op_count} exceeds the {max_op_count} entries possible in the remaining body"
        ));
    }
    Ok(())
}

fn prepare_delta_ssh_send(
    args: &SendArgs,
    remote: &RemoteTarget,
    remote_shell: RemoteShell,
) -> Result<Option<DeltaPreparedSend>, String> {
    let receiver_state = match fetch_remote_delta_state(args, remote, remote_shell) {
        Ok(Some(state)) => state,
        Ok(None) => {
            eprintln!("[atp] delta planner: no receiver state; using full-object transfer");
            return Ok(None);
        }
        Err(err) => {
            stderrln!(
                "[atp] delta planner: receiver state unavailable ({err}); using full-object transfer"
            );
            return Ok(None);
        }
    };
    prepare_delta_send_from_state(args, receiver_state, None)
}

// Retained only so the legacy sidecar decoder remains covered by regression
// tests while every production entry point rejects the removed opt-in flag.
#[allow(dead_code)]
fn prepare_direct_delta_send(
    args: &SendArgs,
    addr: SocketAddr,
) -> Result<Option<DeltaPreparedSend>, String> {
    if args.transport != Transport::Rq || !cli_content_delta_enabled(args.no_delta) {
        return Ok(None);
    }
    if !args.allow_unauthenticated_delta_sidecar {
        if !args.no_delta && args.transport == Transport::Rq {
            eprintln!(
                "[atp] delta planner: direct plaintext sidecar disabled; using full-object \
                 transfer (trusted labs may opt in with \
                 --allow-unauthenticated-delta-sidecar)"
            );
        }
        return Ok(None);
    }
    if args.no_delta || args.transport != Transport::Rq {
        return Ok(None);
    }

    let Some(state_addr) = delta_state_addr(addr) else {
        eprintln!(
            "[atp] delta planner: no receiver state sidecar port; using full-object transfer"
        );
        return Ok(None);
    };
    let receiver_state = match fetch_direct_delta_state(state_addr) {
        Ok(Some(state)) => state,
        Ok(None) => {
            eprintln!(
                "[atp] delta planner: receiver state sidecar {state_addr} returned no state; using full-object transfer"
            );
            return Ok(None);
        }
        Err(err) => {
            stderrln!(
                "[atp] delta planner: receiver state sidecar {state_addr} unavailable ({err}); using full-object transfer"
            );
            return Ok(None);
        }
    };
    prepare_delta_send_from_state(args, receiver_state, Some(state_addr))
}

fn prepare_delta_send_from_state(
    args: &SendArgs,
    receiver_state: DeltaCliState,
    lazy_signature_addr: Option<SocketAddr>,
) -> Result<Option<DeltaPreparedSend>, String> {
    if !cli_content_delta_enabled(args.no_delta) {
        eprintln!("[atp] delta planner: metadata-preserving policy requires full-object transfer");
        return Ok(None);
    }
    let receiver_manifest = match receiver_state.manifest() {
        Ok(manifest) => manifest,
        Err(err) => {
            stderrln!(
                "[atp] delta planner: receiver state unreadable ({err}); using full-object transfer"
            );
            return Ok(None);
        }
    };
    let snapshot = match build_delta_source_snapshot(&args.source, args.max_bytes) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            eprintln!(
                "[atp] delta planner: source is not delta-packable ({err}); using full-object transfer"
            );
            return Ok(None);
        }
    };

    let receiver_coverage = ReceiverCasCoverage::from_manifest(&receiver_manifest);
    let plan = plan_incremental_resync_with_receiver_coverage(
        &snapshot.manifest,
        Some(&receiver_manifest),
        &receiver_coverage,
    );
    if cached_delta_match_requires_live_transfer(plan.mode) {
        eprintln!(
            "[atp] delta planner: cached receiver state matches, but no live receiver commit receipt was obtained; using full-object transfer"
        );
        return Ok(None);
    }
    match plan.mode {
        DeltaResyncMode::AlreadyInSync => unreachable!("handled above"),
        DeltaResyncMode::DeltaChunks => {
            let receiver_signatures = receiver_subchunk_signatures_for_plan(
                &plan,
                &receiver_manifest,
                &receiver_state,
                lazy_signature_addr,
            )?;
            let package =
                create_delta_package(&snapshot, &plan, &receiver_manifest, &receiver_signatures)?;
            Ok(Some(DeltaPreparedSend::Package {
                package_root: package.package_root,
                plan,
                package_payload_bytes: package.package_payload_bytes,
                subdelta_chunks: package.subdelta_chunks,
            }))
        }
        DeltaResyncMode::FullObjectFallback => {
            if plan.fallback_reason == Some(asupersync::atp::delta::DeltaResyncFallbackReason::DeltaNotSmallerThanFullObject) {
                let receiver_signatures = receiver_subchunk_signatures_for_plan(
                    &plan,
                    &receiver_manifest,
                    &receiver_state,
                    lazy_signature_addr,
                )?;
                let package_build =
                    build_delta_package(&snapshot, &plan, &receiver_manifest, &receiver_signatures)?;
                if package_build.payload_bytes < snapshot.manifest.total_size_bytes {
                    let mut subdelta_plan = plan.clone();
                    subdelta_plan.mode = DeltaResyncMode::DeltaChunks;
                    subdelta_plan.fallback_reason = None;
                    let package = write_delta_package(&snapshot, &package_build)?;
                    return Ok(Some(DeltaPreparedSend::Package {
                        package_root: package.package_root,
                        plan: subdelta_plan,
                        package_payload_bytes: package.package_payload_bytes,
                        subdelta_chunks: package.subdelta_chunks,
                    }));
                }
            }
            eprintln!(
                "[atp] delta planner: full-object fallback ({:?}); missing {} of {} bytes",
                plan.fallback_reason, plan.missing_bytes, snapshot.manifest.total_size_bytes,
            );
            Ok(None)
        }
    }
}

fn cached_delta_match_requires_live_transfer(mode: DeltaResyncMode) -> bool {
    mode == DeltaResyncMode::AlreadyInSync
}

fn fetch_remote_delta_state(
    args: &SendArgs,
    remote: &RemoteTarget,
    remote_shell: RemoteShell,
) -> Result<Option<DeltaCliState>, String> {
    let argv = [
        args.remote_atp.clone(),
        "__delta-state-export".to_string(),
        remote.remote_path.clone(),
    ];
    let mut command = ssh_command(args, &remote.ssh_host);
    command
        .arg(remote_shell_command(remote_shell, &argv)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|err| format!("fetch remote delta state via ssh: {err}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "fetch remote delta state stdout pipe unavailable".to_string())?;
    let body = match read_utf8_body_limited(&mut stdout, DELTA_MAX_METADATA_BYTES) {
        Ok(body) => body,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("fetch remote delta state via ssh: {err}"));
        }
    };
    let status = child
        .wait()
        .map_err(|err| format!("wait for remote delta state via ssh: {err}"))?;
    if !status.success() {
        return Ok(None);
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(trimmed)
        .map(Some)
        .map_err(|err| format!("parse remote delta state: {err}"))
}

fn read_utf8_body_limited(reader: &mut impl Read, max_bytes: usize) -> std::io::Result<String> {
    let read_limit = max_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "body limit overflow")
    })?;
    let mut bytes = Vec::with_capacity(read_limit.min(8 * 1024));
    reader
        .take(u64::try_from(read_limit).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("JSON body exceeds {max_bytes} byte limit"),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    max_bytes: usize,
    deadline: Option<Instant>,
    deadline_operation: &'static str,
}

impl BoundedJsonWriter {
    fn new(max_bytes: usize) -> Self {
        Self::before(max_bytes, None, "encode JSON body")
    }

    fn before(
        max_bytes: usize,
        deadline: Option<Instant>,
        deadline_operation: &'static str,
    ) -> Self {
        Self {
            bytes: Vec::with_capacity(max_bytes.min(8 * 1024)),
            max_bytes,
            deadline,
            deadline_operation,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "{} exceeded the connection deadline",
                    self.deadline_operation
                ),
            ));
        }
        let next_len = self.bytes.len().checked_add(buf.len()).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "JSON body length overflow")
        })?;
        if next_len > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("JSON body exceeds {} byte limit", self.max_bytes),
            ));
        }
        self.bytes.extend_from_slice(buf);
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "{} exceeded the connection deadline",
                    self.deadline_operation
                ),
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "{} exceeded the connection deadline",
                    self.deadline_operation
                ),
            ));
        }
        Ok(())
    }
}

fn encode_json_body_limited<T: serde::Serialize>(
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut writer = BoundedJsonWriter::new(max_bytes);
    serde_json::to_writer(&mut writer, value).map_err(|err| format!("encode JSON body: {err}"))?;
    Ok(writer.into_inner())
}

fn encode_json_body_limited_before<T: serde::Serialize>(
    value: &T,
    max_bytes: usize,
    deadline: Instant,
    operation: &'static str,
) -> Result<Vec<u8>, String> {
    let mut writer = BoundedJsonWriter::before(max_bytes, Some(deadline), operation);
    serde_json::to_writer(&mut writer, value).map_err(|err| format!("encode JSON body: {err}"))?;
    Ok(writer.into_inner())
}

struct DeadlineSliceReader<'a> {
    remaining: &'a [u8],
    deadline: Instant,
    operation: &'static str,
}

impl Read for DeadlineSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("{} exceeded the connection deadline", self.operation),
            ));
        }
        let count = buf.len().min(self.remaining.len());
        buf[..count].copy_from_slice(&self.remaining[..count]);
        self.remaining = &self.remaining[count..];
        Ok(count)
    }
}

fn decode_json_body_before_deadline<T: for<'de> serde::Deserialize<'de>>(
    bytes: &[u8],
    deadline: Instant,
    operation: &'static str,
) -> Result<T, String> {
    let reader = BufReader::with_capacity(
        8 * 1024,
        DeadlineSliceReader {
            remaining: bytes,
            deadline,
            operation,
        },
    );
    let value = serde_json::from_reader(reader)
        .map_err(|err| format!("{operation} before deadline: {err}"))?;
    check_delta_sidecar_deadline(Some(deadline), operation)?;
    Ok(value)
}

fn check_delta_sidecar_deadline(deadline: Option<Instant>, operation: &str) -> Result<(), String> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(format!("{operation} exceeded the connection deadline"))
    } else {
        Ok(())
    }
}

fn fetch_direct_delta_state(state_addr: SocketAddr) -> Result<Option<DeltaCliState>, String> {
    let mut stream = connect_direct_delta_state_sidecar(state_addr)?;
    let deadline =
        Instant::now() + Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECTION_DEADLINE_MS);
    let body =
        read_utf8_body_before_deadline(&mut stream, DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES, deadline)
            .map_err(|err| format!("read state: {err}"))?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    decode_json_body_before_deadline(
        trimmed.as_bytes(),
        deadline,
        "parse direct receiver delta state",
    )
    .map(Some)
}

fn fetch_direct_subchunk_signatures(
    state_addr: SocketAddr,
    chunks: &[CasChunkRef],
) -> Result<Vec<DeltaChunkSignatureState>, String> {
    if chunks.is_empty() {
        return Ok(Vec::new());
    }

    let request = DeltaSubchunkSignatureRequest {
        schema: DELTA_SUBCHUNK_SIGNATURE_REQUEST_SCHEMA.to_string(),
        chunks: chunks
            .iter()
            .map(|chunk| DeltaSubchunkSignatureRequestChunk {
                content_id_hex: chunk.content_id.to_hex(),
                size_bytes: chunk.size_bytes,
            })
            .collect(),
    };
    let request_body = encode_json_body_limited(&request, DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES)
        .map_err(|err| format!("write subchunk signature request: {err}"))?;
    let mut stream = connect_direct_delta_state_sidecar(state_addr)?;
    let deadline =
        Instant::now() + Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECTION_DEADLINE_MS);
    write_all_tcp_before_deadline(&mut stream, &request_body, deadline)
        .map_err(|err| format!("write subchunk signature request: {err}"))?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|err| format!("shutdown subchunk signature request: {err}"))?;

    let body =
        read_utf8_body_before_deadline(&mut stream, DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES, deadline)
            .map_err(|err| format!("read subchunk signature response: {err}"))?;
    let response: DeltaSubchunkSignatureResponse = decode_json_body_before_deadline(
        body.trim().as_bytes(),
        deadline,
        "parse subchunk signature response",
    )?;
    if response.schema != DELTA_SUBCHUNK_SIGNATURE_RESPONSE_SCHEMA {
        return Err(format!(
            "unsupported subchunk signature response schema: {}",
            response.schema
        ));
    }
    Ok(response.signatures)
}

fn connect_direct_delta_state_sidecar(
    state_addr: SocketAddr,
) -> Result<std::net::TcpStream, String> {
    let attempt_timeout = Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECT_ATTEMPT_MS);
    let retry_sleep = Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECT_RETRY_SLEEP_MS);
    let deadline = Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECT_DEADLINE_MS);
    let start = Instant::now();
    loop {
        match std::net::TcpStream::connect_timeout(&state_addr, attempt_timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) if retryable_delta_state_connect_error(&err) && start.elapsed() < deadline => {
                thread::sleep(retry_sleep);
            }
            Err(err) => {
                return Err(format!(
                    "connect to receiver delta sidecar {state_addr} after {}ms: {err}",
                    start.elapsed().as_millis()
                ));
            }
        }
    }
}

fn retryable_delta_state_connect_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::AddrNotAvailable
    )
}

fn create_delta_package(
    snapshot: &DeltaSourceSnapshot,
    plan: &DeltaResyncPlan,
    receiver_manifest: &PersistentChunkManifest,
    receiver_signatures: &[ReceiverSubchunkSignature],
) -> Result<DeltaPackageWrite, String> {
    let package = build_delta_package(snapshot, plan, receiver_manifest, receiver_signatures)?;
    write_delta_package(snapshot, &package)
}

fn build_delta_package(
    snapshot: &DeltaSourceSnapshot,
    plan: &DeltaResyncPlan,
    receiver_manifest: &PersistentChunkManifest,
    receiver_signatures: &[ReceiverSubchunkSignature],
) -> Result<DeltaPackageBuild, String> {
    let sender_store = delta_store_from_snapshot(snapshot)?;
    let send_plan =
        build_delta_resync_send_plan(plan, &sender_store, receiver_manifest, receiver_signatures)
            .map_err(|err| format!("build delta send plan: {err}"))?;

    let mut whole_chunks = Vec::new();
    let mut subdelta_chunks = Vec::new();
    let mut repeated_chunks = Vec::new();

    for item in send_plan.items {
        match item {
            DeltaResyncSendItem::WholeChunk { chunk, payload } => {
                whole_chunks.push(DeltaWholeChunkPackage { chunk, payload });
            }
            DeltaResyncSendItem::SubchunkOps {
                target_chunk,
                base_chunk,
                target_sha256,
                encoded_ops,
            } => {
                let ops_wire_bytes = u64::try_from(encoded_ops.len())
                    .map_err(|_| "sub-delta op stream exceeds u64::MAX".to_string())?;
                subdelta_chunks.push(DeltaSubdeltaPackage {
                    target_chunk,
                    target_sha256_hex: hex::encode(target_sha256),
                    base_chunk,
                    encoded_ops,
                    ops_wire_bytes,
                });
            }
            DeltaResyncSendItem::RepeatedChunk { chunk, .. } => {
                repeated_chunks.push(DeltaRepeatedChunkPackage { chunk });
            }
        }
    }

    Ok(DeltaPackageBuild {
        whole_chunks,
        subdelta_chunks,
        repeated_chunks,
        payload_bytes: send_plan.payload_bytes,
    })
}

fn receiver_subchunk_signatures_for_plan(
    plan: &DeltaResyncPlan,
    receiver_manifest: &PersistentChunkManifest,
    receiver_state: &DeltaCliState,
    lazy_signature_addr: Option<SocketAddr>,
) -> Result<Vec<ReceiverSubchunkSignature>, String> {
    let candidates = receiver_subchunk_signature_candidates(plan, receiver_manifest)?;
    let mut signatures =
        receiver_subchunk_signatures_from_states(&candidates, &receiver_state.chunk_signatures);
    let mut signed_keys = signatures
        .iter()
        .map(|entry| (entry.chunk.content_id.to_hex(), entry.chunk.size_bytes))
        .collect::<std::collections::BTreeSet<_>>();
    let missing_candidates = candidates
        .iter()
        .filter(|chunk| !signed_keys.contains(&(chunk.content_id.to_hex(), chunk.size_bytes)))
        .cloned()
        .collect::<Vec<_>>();

    if let Some(addr) = lazy_signature_addr.filter(|_| !missing_candidates.is_empty()) {
        match fetch_direct_subchunk_signatures(addr, &missing_candidates) {
            Ok(lazy_states) => {
                for signature in
                    receiver_subchunk_signatures_from_states(&missing_candidates, &lazy_states)
                {
                    let key = (
                        signature.chunk.content_id.to_hex(),
                        signature.chunk.size_bytes,
                    );
                    if signed_keys.insert(key) {
                        signatures.push(signature);
                    }
                }
            }
            Err(err) => {
                stderrln!(
                    "[atp] delta planner: lazy receiver subchunk signatures unavailable ({err}); using whole changed chunks where needed"
                );
            }
        }
    }

    Ok(signatures)
}

fn receiver_subchunk_signature_candidates(
    plan: &DeltaResyncPlan,
    receiver_manifest: &PersistentChunkManifest,
) -> Result<Vec<CasChunkRef>, String> {
    let mut candidates = BTreeMap::<(String, u64), CasChunkRef>::new();
    for target in &plan.missing_chunks {
        let target_index = usize::try_from(target.index)
            .map_err(|_| "delta target chunk index exceeds usize::MAX".to_string())?;
        let same_index_base = receiver_manifest.chunks.get(target_index);
        for base in receiver_manifest.chunks.iter().filter(|base| {
            delta_chunk_ranges_overlap(target, base)
                || same_index_base
                    .is_some_and(|same_index| delta_chunk_refs_match(same_index, base))
        }) {
            if base.content_id == target.content_id {
                continue;
            }
            candidates
                .entry((base.content_id.to_hex(), base.size_bytes))
                .or_insert_with(|| base.clone());
        }
    }
    Ok(candidates.into_values().collect())
}

fn delta_chunk_ranges_overlap(left: &CasChunkRef, right: &CasChunkRef) -> bool {
    let left_end = left.byte_offset.saturating_add(left.size_bytes);
    let right_end = right.byte_offset.saturating_add(right.size_bytes);
    left.byte_offset < right_end && right.byte_offset < left_end
}

fn delta_chunk_refs_match(left: &CasChunkRef, right: &CasChunkRef) -> bool {
    left.content_id == right.content_id && left.size_bytes == right.size_bytes
}

fn receiver_subchunk_signatures_from_states(
    candidates: &[CasChunkRef],
    states: &[DeltaChunkSignatureState],
) -> Vec<ReceiverSubchunkSignature> {
    let states_by_key = states
        .iter()
        .filter(|entry| {
            entry
                .signature
                .has_canonical_shape(entry.size_bytes, delta_subchunk::DEFAULT_SUBBLOCK_BYTES)
        })
        .map(|entry| ((entry.content_id_hex.as_str(), entry.size_bytes), entry))
        .collect::<BTreeMap<_, _>>();
    candidates
        .iter()
        .filter_map(|chunk| {
            let content_id_hex = chunk.content_id.to_hex();
            states_by_key
                .get(&(content_id_hex.as_str(), chunk.size_bytes))
                .map(|entry| ReceiverSubchunkSignature {
                    chunk: chunk.clone(),
                    signature: entry.signature.clone(),
                })
        })
        .collect()
}

fn delta_store_from_snapshot(snapshot: &DeltaSourceSnapshot) -> Result<DeltaChunkStore, String> {
    let mut store = DeltaChunkStore::new();
    for chunk in &snapshot.manifest.chunks {
        let content_id_hex = chunk.content_id.to_hex();
        let payload = snapshot
            .chunks_by_content
            .get(&content_id_hex)
            .ok_or_else(|| format!("source CAS missing planned chunk {content_id_hex}"))?;
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| "delta chunk payload length exceeds u64::MAX".to_string())?;
        if payload_len != chunk.size_bytes || ContentId::from_bytes(payload) != chunk.content_id {
            return Err(format!(
                "source CAS payload does not match planned chunk {content_id_hex}"
            ));
        }
        store
            .insert(payload)
            .map_err(|err| format!("insert sender delta chunk: {err}"))?;
    }
    Ok(store)
}

fn write_delta_package(
    snapshot: &DeltaSourceSnapshot,
    package: &DeltaPackageBuild,
) -> Result<DeltaPackageWrite, String> {
    let package_root = create_unique_delta_package_root(&snapshot.object_sha256_hex)?;
    let chunk_dir = package_root.join(DELTA_CHUNK_DIR);
    create_delta_dir(&chunk_dir, "create delta package chunk directory")?;
    let subchunk_dir = package_root.join(DELTA_SUBCHUNK_DIR);
    if !package.subdelta_chunks.is_empty() {
        create_delta_dir(&subchunk_dir, "create delta package subchunk directory")?;
    }

    let mut missing_chunks = Vec::with_capacity(package.whole_chunks.len());
    for whole in &package.whole_chunks {
        let chunk = &whole.chunk;
        let content_id_hex = chunk.content_id.to_hex();
        let file_name = canonical_delta_chunk_file_name(&content_id_hex)?;
        let path = chunk_dir.join(&file_name);
        let mut file = create_delta_file(&path, "create delta package chunk")?;
        write_delta_file(
            &mut file,
            &path,
            &whole.payload,
            "write delta package chunk",
        )?;
        missing_chunks.push(DeltaPackageChunkMetadata {
            content_id_hex,
            size_bytes: chunk.size_bytes,
            file_name,
        });
    }

    let mut subdelta_chunks = Vec::with_capacity(package.subdelta_chunks.len());
    for subdelta in &package.subdelta_chunks {
        let target_content_id_hex = subdelta.target_chunk.content_id.to_hex();
        let base_content_id_hex = subdelta.base_chunk.content_id.to_hex();
        let file_name =
            canonical_delta_ops_file_name(&target_content_id_hex, &base_content_id_hex)?;
        let path = subchunk_dir.join(&file_name);
        let mut file = create_delta_file(&path, "create delta subchunk ops")?;
        write_delta_file(
            &mut file,
            &path,
            &subdelta.encoded_ops,
            "write delta subchunk ops",
        )?;
        subdelta_chunks.push(DeltaPackageSubdeltaMetadata {
            target_content_id_hex,
            target_sha256_hex: subdelta.target_sha256_hex.clone(),
            target_size_bytes: subdelta.target_chunk.size_bytes,
            base_content_id_hex,
            base_size_bytes: subdelta.base_chunk.size_bytes,
            ops_file_name: file_name,
            ops_wire_bytes: subdelta.ops_wire_bytes,
        });
    }

    let repeated_chunks = package
        .repeated_chunks
        .iter()
        .map(|repeated| DeltaPackageRepeatedChunkMetadata {
            target_content_id_hex: repeated.chunk.content_id.to_hex(),
            target_size_bytes: repeated.chunk.size_bytes,
        })
        .collect();

    let target_manifest_bytes = snapshot.manifest.to_canonical_bytes();
    let (target_manifest_hex, target_manifest_b64) =
        encode_delta_package_target_manifest(&target_manifest_bytes);
    let metadata = DeltaPackageMetadata {
        schema: DELTA_PACKAGE_SCHEMA.to_string(),
        target_manifest_hex,
        target_manifest_b64,
        object_sha256_hex: snapshot.object_sha256_hex.clone(),
        missing_chunks,
        subdelta_chunks,
        repeated_chunks,
    };
    let manifest_path = package_root.join(DELTA_PACKAGE_FILE);
    let mut file = create_delta_file(&manifest_path, "create delta package manifest")?;
    ensure_delta_path_chain(&manifest_path, "write delta package manifest")?;
    serde_json::to_writer(&mut file, &metadata).map_err(|err| {
        format!(
            "write delta package manifest {}: {err}",
            manifest_path.display()
        )
    })?;
    write_delta_file(
        &mut file,
        &manifest_path,
        b"\n",
        "finish delta package manifest",
    )?;

    Ok(DeltaPackageWrite {
        package_root,
        package_payload_bytes: package.payload_bytes,
        subdelta_chunks: package.subdelta_chunks.len(),
    })
}

fn encode_delta_package_target_manifest(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let manifest_hex = hex::encode(bytes);
    let manifest_b64 = STANDARD.encode(bytes);
    if manifest_b64.len() < manifest_hex.len() {
        (None, Some(manifest_b64))
    } else {
        (Some(manifest_hex), None)
    }
}

fn decode_delta_package_target_manifest(
    metadata: &DeltaPackageMetadata,
) -> Result<PersistentChunkManifest, String> {
    let target_manifest_bytes = match (
        metadata.target_manifest_hex.as_deref(),
        metadata.target_manifest_b64.as_deref(),
    ) {
        (None, Some(encoded)) => STANDARD
            .decode(encoded)
            .map_err(|err| format!("decode delta package target manifest base64: {err}"))?,
        (Some(encoded), None) => hex::decode(encoded)
            .map_err(|err| format!("decode delta package target manifest: {err}"))?,
        (None, None) => return Err("delta package target manifest is missing".to_string()),
        (Some(_), Some(_)) => {
            return Err(
                "delta package target manifest must use exactly one canonical encoding".to_string(),
            );
        }
    };
    PersistentChunkManifest::from_canonical_bytes(&target_manifest_bytes)
        .map_err(|err| format!("decode delta package target manifest: {err}"))
}

fn create_unique_delta_package_root(object_sha256_hex: &str) -> Result<PathBuf, String> {
    let short = object_sha256_hex.get(..16).unwrap_or(object_sha256_hex);
    for attempt in 0..32u32 {
        let nonce = unique_micros();
        let path = env::temp_dir().join(format!("{DELTA_PACKAGE_PREFIX}{short}-{nonce}-{attempt}"));
        ensure_delta_path_chain(&path, "create delta package root")?;
        match fs::create_dir(&path) {
            Ok(()) => {
                require_delta_directory(&path, "create delta package root")?;
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "create delta package root {}: {err}",
                    path.display()
                ));
            }
        }
    }
    Err("could not allocate a unique delta package directory".to_string())
}

fn create_unique_delta_staging_root(
    state_dir: &Path,
    object_sha256_hex: &str,
) -> Result<PathBuf, String> {
    create_delta_dir_all(state_dir, "create delta state directory")?;
    for attempt in 0..32u32 {
        let path = state_dir.join(format!(
            "staging-{object_sha256_hex}-{}-{attempt}",
            unique_micros()
        ));
        ensure_delta_path_chain(&path, "create delta staging root")?;
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "create delta staging root {}: {err}",
                    path.display()
                ));
            }
        }
    }
    Err("could not allocate a unique delta staging directory".to_string())
}

fn build_delta_source_snapshot(
    source: &Path,
    max_bytes: u64,
) -> Result<DeltaSourceSnapshot, String> {
    let files = collect_delta_tree_files(source, max_bytes).map_err(|error| error.to_string())?;
    build_delta_snapshot_from_files(files, max_bytes)
}

fn build_delta_dest_snapshot(
    dest: &Path,
    max_bytes: u64,
) -> Result<DeltaSourceSnapshot, DeltaSnapshotFailure> {
    let files = collect_delta_dest_tree_files(dest, max_bytes)?;
    build_delta_snapshot_from_files(files, max_bytes).map_err(DeltaSnapshotFailure::fatal)
}

fn build_delta_snapshot_from_files(
    files: Vec<DeltaTreeFile>,
    max_bytes: u64,
) -> Result<DeltaSourceSnapshot, String> {
    let logical_file_bytes = files.iter().try_fold(0u64, |total, file| {
        let len = u64::try_from(file.bytes.len())
            .map_err(|_| "delta source file length exceeds u64::MAX".to_string())?;
        total
            .checked_add(len)
            .ok_or_else(|| "delta source logical size exceeds u64::MAX".to_string())
    })?;
    if logical_file_bytes > max_bytes {
        return Err(format!(
            "delta source logical size {logical_file_bytes} exceeds --max-bytes {max_bytes}"
        ));
    }
    let object_bytes = encode_delta_tree_object(&files)?;
    let encoded_bytes = u64::try_from(object_bytes.len())
        .map_err(|_| "encoded delta object size exceeds u64::MAX".to_string())?;
    if encoded_bytes > max_bytes {
        return Err(format!(
            "encoded delta object size {encoded_bytes} exceeds --max-bytes {max_bytes}"
        ));
    }
    let object_sha256_hex = hex::encode(Sha256::digest(&object_bytes));
    let chunk_payloads = split_delta_tree_object_chunks(&object_bytes)?;

    let mut store = DeltaChunkStore::new();
    let ingest = store
        .ingest_ordered_chunks(chunk_payloads.iter().map(Vec::as_slice))
        .map_err(|err| format!("ingest delta source chunks: {err}"))?;
    let manifest = PersistentChunkManifest::new(
        format!("cli-tree:{object_sha256_hex}"),
        ingest.chunks.clone(),
    )
    .map_err(|err| format!("build delta source manifest: {err}"))?;

    let mut chunks_by_content = BTreeMap::new();
    for (chunk, payload) in ingest.chunks.iter().zip(chunk_payloads) {
        chunks_by_content.insert(chunk.content_id.to_hex(), payload);
    }

    Ok(DeltaSourceSnapshot {
        manifest,
        chunks_by_content,
        object_sha256_hex,
        logical_file_bytes,
    })
}

fn split_delta_tree_object_chunks(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let mut chunks = Vec::new();
    let mut rolling = DeltaTreeRollingGear::new();
    let mut chunk_start = 0usize;

    for (index, &byte) in bytes.iter().enumerate() {
        rolling.update(byte);
        let end = index + 1;
        let chunk_len = end - chunk_start;

        if chunk_len < DELTA_TREE_OBJECT_MIN_CHUNK_BYTES {
            continue;
        }

        let should_cut = chunk_len >= DELTA_TREE_OBJECT_MAX_CHUNK_BYTES
            || (rolling.hash() & DELTA_TREE_OBJECT_BOUNDARY_MASK) == 0;

        if should_cut {
            chunks.push(bytes[chunk_start..end].to_vec());
            chunk_start = end;
        }
    }

    if chunk_start < bytes.len() {
        if !chunks.is_empty()
            && bytes.len() - chunk_start < DELTA_TREE_OBJECT_MIN_CHUNK_BYTES
            && chunks.last().is_some_and(|previous| {
                previous.len() + bytes.len() - chunk_start <= DELTA_TREE_OBJECT_MAX_CHUNK_BYTES
            })
        {
            let tail = &bytes[chunk_start..];
            if let Some(previous) = chunks.last_mut() {
                previous.extend_from_slice(tail);
            } else {
                chunks.push(tail.to_vec());
            }
        } else {
            chunks.push(bytes[chunk_start..].to_vec());
        }
    }

    Ok(chunks)
}

/// FastCDC-style gear hash: `hash = (hash << 1) + T[byte]`. No explicit
/// window or eviction — the shift ages old bytes out of any fixed bit range
/// naturally, and the ADD's carry propagation mixes across bit positions
/// (matching `net::atp::chunk::dedupe::RollingHash`). The previous
/// rotate-XOR variant with an explicit 64-byte window was GF(2)-linear and
/// rotation-periodic, so 64-periodic or low-entropy input collapsed its hash
/// orbit and boundaries stopped firing entirely (br-asupersync-iz269u).
struct DeltaTreeRollingGear {
    hash: u64,
}

impl DeltaTreeRollingGear {
    fn new() -> Self {
        Self { hash: 0 }
    }

    fn update(&mut self, byte: u8) {
        self.hash = (self.hash << 1).wrapping_add(delta_tree_gear_value(byte));
    }

    fn hash(&self) -> u64 {
        self.hash
    }
}

const fn delta_tree_gear_value(byte: u8) -> u64 {
    delta_tree_splitmix64((byte as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

const fn delta_tree_splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = value;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

fn delta_snapshot_metadata(
    path: &Path,
    operation: &str,
) -> Result<fs::Metadata, DeltaSnapshotFailure> {
    match delta_link_or_reparse_prefix(path, operation) {
        Ok(Some(prefix)) => Err(DeltaSnapshotFailure::unsupported(format!(
            "{operation} is unsupported through symlink or reparse-point prefix {}",
            prefix.display()
        ))),
        Ok(None) => fs::symlink_metadata(path).map_err(|err| {
            DeltaSnapshotFailure::fatal(format!(
                "read metadata {} for {operation}: {err}",
                path.display()
            ))
        }),
        Err(error) => Err(DeltaSnapshotFailure::fatal(error)),
    }
}

fn collect_delta_dest_tree_files(
    dest: &Path,
    max_bytes: u64,
) -> Result<Vec<DeltaTreeFile>, DeltaSnapshotFailure> {
    let metadata = delta_snapshot_metadata(dest, "snapshot delta destination")?;
    if !metadata.is_dir() {
        return Err(DeltaSnapshotFailure::unsupported(format!(
            "delta destination is not a directory: {}",
            dest.display()
        )));
    }

    let mut files = Vec::new();
    let mut budget = DeltaSnapshotBudget::new(max_bytes);
    ensure_delta_path_chain(dest, "read delta destination directory")
        .map_err(DeltaSnapshotFailure::fatal)?;
    let mut entries = fs::read_dir(dest)
        .map_err(|err| {
            DeltaSnapshotFailure::fatal(format!("read directory {}: {err}", dest.display()))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            DeltaSnapshotFailure::fatal(format!("read directory entry {}: {err}", dest.display()))
        })?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let name = entry.file_name().into_string().map_err(|_| {
            DeltaSnapshotFailure::unsupported(format!(
                "non-UTF-8 path under {} is not delta-packable",
                dest.display()
            ))
        })?;
        let path = entry.path();
        let metadata = delta_snapshot_metadata(&path, "snapshot delta destination entry")?;
        if let Some(kind) = delta_internal_name(&name) {
            let canonical = match kind {
                DeltaInternalName::State => name == DELTA_STATE_DIR,
                DeltaInternalName::Package => name.starts_with(DELTA_PACKAGE_PREFIX),
            };
            if !canonical {
                return Err(DeltaSnapshotFailure::fatal(format!(
                    "noncanonical reserved delta path under {}: {name:?}",
                    dest.display()
                )));
            }
            if !metadata.is_dir() {
                return Err(DeltaSnapshotFailure::fatal(format!(
                    "reserved delta path is not a directory: {}",
                    path.display()
                )));
            }
            continue;
        }
        validate_delta_rel_path(&name).map_err(DeltaSnapshotFailure::fatal)?;
        if metadata.is_dir() {
            collect_delta_dir(&path, &name, &mut files, &mut budget)?;
        } else if metadata.is_file() {
            let bytes = budget.read_file(&path)?;
            files.push(DeltaTreeFile {
                rel_path: name,
                bytes,
            });
        } else {
            return Err(DeltaSnapshotFailure::unsupported(format!(
                "unsupported metadata in delta destination: {}",
                path.display()
            )));
        }
    }

    if files.is_empty() {
        return Err(DeltaSnapshotFailure::unsupported(
            "empty directory trees use full-object transfer",
        ));
    }
    Ok(files)
}

fn collect_delta_tree_files(
    source: &Path,
    max_bytes: u64,
) -> Result<Vec<DeltaTreeFile>, DeltaSnapshotFailure> {
    let metadata = delta_snapshot_metadata(source, "snapshot delta source")?;
    let root_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            DeltaSnapshotFailure::unsupported(format!(
                "delta source has no UTF-8 file name: {}",
                source.display()
            ))
        })?;
    validate_delta_rel_path(root_name).map_err(DeltaSnapshotFailure::fatal)?;

    let mut files = Vec::new();
    let mut budget = DeltaSnapshotBudget::new(max_bytes);
    if metadata.is_file() {
        let bytes = budget.read_file(source)?;
        files.push(DeltaTreeFile {
            rel_path: root_name.to_string(),
            bytes,
        });
        return Ok(files);
    }
    if metadata.is_dir() {
        collect_delta_dir(source, root_name, &mut files, &mut budget)?;
        if files.is_empty() {
            return Err(DeltaSnapshotFailure::unsupported(
                "empty directory trees use full-object transfer",
            ));
        }
        return Ok(files);
    }

    Err(DeltaSnapshotFailure::unsupported(format!(
        "unsupported source type for transparent delta: {}",
        source.display()
    )))
}

fn collect_delta_dir(
    dir: &Path,
    rel_prefix: &str,
    files: &mut Vec<DeltaTreeFile>,
    budget: &mut DeltaSnapshotBudget,
) -> Result<(), DeltaSnapshotFailure> {
    delta_snapshot_metadata(dir, "read delta directory")?;
    let mut entries = fs::read_dir(dir)
        .map_err(|err| {
            DeltaSnapshotFailure::fatal(format!("read directory {}: {err}", dir.display()))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            DeltaSnapshotFailure::fatal(format!("read directory entry {}: {err}", dir.display()))
        })?;
    entries.sort_by_key(|entry| entry.file_name());
    if entries.is_empty() {
        return Err(DeltaSnapshotFailure::unsupported(format!(
            "empty directory {} requires full-object transfer",
            dir.display()
        )));
    }

    for entry in entries {
        let name = entry.file_name().into_string().map_err(|_| {
            DeltaSnapshotFailure::unsupported(format!(
                "non-UTF-8 path under {} is not delta-packable",
                dir.display()
            ))
        })?;
        let rel_path = format!("{rel_prefix}/{name}");
        validate_delta_rel_path(&rel_path).map_err(DeltaSnapshotFailure::fatal)?;
        let path = entry.path();
        let metadata = delta_snapshot_metadata(&path, "snapshot delta tree entry")?;
        if metadata.is_dir() {
            collect_delta_dir(&path, &rel_path, files, budget)?;
        } else if metadata.is_file() {
            let bytes = budget.read_file(&path)?;
            files.push(DeltaTreeFile { rel_path, bytes });
        } else {
            return Err(DeltaSnapshotFailure::unsupported(format!(
                "unsupported source type for transparent delta: {}",
                path.display()
            )));
        }
    }

    Ok(())
}

fn encode_delta_tree_object(files: &[DeltaTreeFile]) -> Result<Vec<u8>, String> {
    validate_distinct_delta_paths(files.iter().map(|file| file.rel_path.as_str()))?;
    let mut out = Vec::new();
    let mut payloads = BTreeMap::<([u8; 32], u64), &[u8]>::new();

    out.extend_from_slice(DELTA_TREE_OBJECT_MAGIC);
    put_u64(&mut out, files.len() as u64);
    for file in files {
        let payload_len = u64::try_from(file.bytes.len())
            .map_err(|_| "delta file length exceeds u64::MAX".to_string())?;
        let payload_sha256 = sha256_array(&file.bytes);
        put_len_prefixed(&mut out, file.rel_path.as_bytes())?;
        put_u64(&mut out, payload_len);
        out.extend_from_slice(&payload_sha256);
        payloads
            .entry((payload_sha256, payload_len))
            .or_insert_with(|| file.bytes.as_slice());
    }

    put_u64(&mut out, payloads.len() as u64);
    for ((payload_sha256, payload_len), payload) in payloads {
        out.extend_from_slice(&payload_sha256);
        put_u64(&mut out, payload_len);
        out.extend_from_slice(payload);
    }
    Ok(out)
}

fn sha256_array(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| "delta length-prefixed field exceeds u32::MAX".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn validate_delta_rel_path(rel_path: &str) -> Result<(), String> {
    if validate_portable_relative_path(rel_path).is_err()
        || rel_path
            .split('/')
            .any(|component| delta_internal_name(component).is_some())
    {
        return Err(format!("unsafe delta relative path: {rel_path}"));
    }
    Ok(())
}

fn validate_distinct_delta_paths<'a>(
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    validate_portable_path_set(paths)
        .map_err(|error| format!("unsafe or colliding delta path set: {error}"))
}

fn unique_micros() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
}

fn handle_post_receive_delta(dest: &Path, enabled: bool, max_bytes: u64) -> Result<(), String> {
    if !enabled {
        return Ok(());
    }
    let applied = apply_delta_packages(dest, max_bytes)?;
    finish_delta_refresh(applied, refresh_delta_state(dest, max_bytes))
}

fn finish_delta_refresh(
    applied: usize,
    refresh: Result<DeltaCliState, DeltaSnapshotFailure>,
) -> Result<(), String> {
    match refresh {
        Ok(_) => Ok(()),
        Err(DeltaSnapshotFailure::UnsupportedCapability(reason)) if applied == 0 => {
            eprintln!(
                "[atp] delta refresh skipped ({reason}); future sends will use full-object transfer"
            );
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

fn apply_delta_packages(dest: &Path, max_bytes: u64) -> Result<usize, String> {
    let Some(metadata) = delta_path_metadata(dest, "scan delta packages")? else {
        return Ok(0);
    };
    if !metadata.is_dir() {
        return Ok(0);
    }
    ensure_delta_path_chain(dest, "read delta package directory")?;
    let mut packages = fs::read_dir(dest)
        .map_err(|err| format!("read destination {}: {err}", dest.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("read destination entry {}: {err}", dest.display()))?;
    packages.sort_by_key(|entry| entry.file_name());

    let mut applied = 0usize;
    for entry in packages {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("non-UTF-8 path under {}", dest.display()))?;
        let path = entry.path();
        let Some(internal) = delta_internal_name(&name) else {
            continue;
        };
        match internal {
            DeltaInternalName::State => {
                if name != DELTA_STATE_DIR {
                    return Err(format!(
                        "noncanonical reserved delta state path under {}: {name:?}",
                        dest.display()
                    ));
                }
                continue;
            }
            DeltaInternalName::Package if !name.starts_with(DELTA_PACKAGE_PREFIX) => {
                return Err(format!(
                    "noncanonical reserved delta package path under {}: {name:?}",
                    dest.display()
                ));
            }
            DeltaInternalName::Package => {}
        }
        let package_metadata = delta_path_metadata(&path, "inspect delta package root")?
            .ok_or_else(|| format!("delta package disappeared: {}", path.display()))?;
        if !package_metadata.is_dir() {
            return Err(format!(
                "reserved delta package path is not a directory: {}",
                path.display()
            ));
        }
        let receipt = path.join(".applied");
        match delta_path_metadata(&receipt, "inspect delta package receipt")? {
            Some(metadata) if metadata.is_file() => {
                remove_delta_path_if_exists(&path, "remove applied delta package")?;
            }
            Some(_) => {
                return Err(format!(
                    "delta package receipt is not a regular file: {}",
                    receipt.display()
                ));
            }
            None => {
                apply_delta_package(dest, &path, max_bytes)?;
                let mut file = create_delta_file(&receipt, "create delta package receipt")?;
                let receipt_body = unique_micros().to_string();
                write_delta_file(
                    &mut file,
                    &receipt,
                    receipt_body.as_bytes(),
                    "write delta package receipt",
                )?;
                applied += 1;
                remove_delta_path_if_exists(&path, "remove applied delta package")?;
            }
        }
    }
    Ok(applied)
}

fn apply_delta_package(dest: &Path, package_root: &Path, max_bytes: u64) -> Result<(), String> {
    require_delta_directory(dest, "apply delta package")?;
    require_delta_directory(package_root, "apply delta package")?;
    let metadata_path = package_root.join(DELTA_PACKAGE_FILE);
    let metadata_bytes = read_delta_file_bounded_before(
        &metadata_path,
        DELTA_MAX_METADATA_BYTES,
        None,
        "read delta package metadata",
    )?;
    let metadata: DeltaPackageMetadata = serde_json::from_slice(&metadata_bytes)
        .map_err(|err| format!("parse delta package {}: {err}", metadata_path.display()))?;
    if metadata.schema != DELTA_PACKAGE_SCHEMA {
        return Err(format!(
            "unsupported delta package schema {} in {}",
            metadata.schema,
            metadata_path.display()
        ));
    }

    let target_manifest = decode_delta_package_target_manifest(&metadata)?;
    enforce_transfer_size(
        "delta target encoded object",
        target_manifest.total_size_bytes,
        max_bytes,
    )?;
    validate_canonical_hex_hash(&metadata.object_sha256_hex, "delta package object sha256")?;

    let mut package_paths = Vec::new();
    let mut carried_targets = BTreeMap::<String, &'static str>::new();
    for chunk in &metadata.missing_chunks {
        let expected = canonical_delta_chunk_file_name(&chunk.content_id_hex)?;
        require_canonical_delta_file_name(&chunk.file_name, &expected, "delta chunk")?;
        if !target_manifest.chunks.iter().any(|target| {
            target.content_id.to_hex() == chunk.content_id_hex
                && target.size_bytes == chunk.size_bytes
        }) {
            return Err(format!(
                "delta package chunk {}:{} is absent from the target manifest",
                chunk.content_id_hex, chunk.size_bytes
            ));
        }
        if let Some(existing) = carried_targets.insert(chunk.content_id_hex.clone(), "whole chunk")
        {
            return Err(format!(
                "delta package carries target {} more than once ({existing} and whole chunk)",
                chunk.content_id_hex
            ));
        }
        package_paths.push(format!("{DELTA_CHUNK_DIR}/{expected}"));
    }
    for subdelta in &metadata.subdelta_chunks {
        validate_canonical_hex_hash(
            &subdelta.target_sha256_hex,
            "delta package sub-delta target sha256",
        )?;
        let expected = canonical_delta_ops_file_name(
            &subdelta.target_content_id_hex,
            &subdelta.base_content_id_hex,
        )?;
        require_canonical_delta_file_name(
            &subdelta.ops_file_name,
            &expected,
            "delta sub-delta ops",
        )?;
        if let Some(existing) =
            carried_targets.insert(subdelta.target_content_id_hex.clone(), "sub-delta")
        {
            return Err(format!(
                "delta package carries target {} more than once ({existing} and sub-delta)",
                subdelta.target_content_id_hex
            ));
        }
        package_paths.push(format!("{DELTA_SUBCHUNK_DIR}/{expected}"));
    }
    validate_distinct_delta_paths(package_paths.iter().map(String::as_str))?;

    let receiver_state = read_local_delta_state(dest)?.ok_or_else(|| {
        "delta package received but receiver has no prior delta state".to_string()
    })?;
    let receiver_manifest = receiver_state.manifest()?;
    enforce_transfer_size(
        "delta receiver base object",
        receiver_manifest.total_size_bytes,
        max_bytes,
    )?;
    let mut store = load_delta_store_from_state(dest, &receiver_manifest)?;

    let chunk_dir = package_root.join(DELTA_CHUNK_DIR);
    if !metadata.missing_chunks.is_empty() {
        require_delta_directory(&chunk_dir, "read delta package chunks")?;
    }
    for chunk in &metadata.missing_chunks {
        let path = chunk_dir.join(&chunk.file_name);
        let bytes = read_delta_file_exact_before(
            &path,
            chunk.size_bytes,
            DELTA_MAX_CHUNK_BYTES,
            None,
            "read delta package chunk",
        )?;
        let content_id = ContentId::from_bytes(&bytes);
        if content_id.to_hex() != chunk.content_id_hex {
            return Err(format!(
                "delta package chunk {} content id mismatch",
                path.display()
            ));
        }
        store
            .insert(&bytes)
            .map_err(|err| format!("insert delta package chunk: {err}"))?;
    }

    let subchunk_dir = package_root.join(DELTA_SUBCHUNK_DIR);
    if !metadata.subdelta_chunks.is_empty() {
        require_delta_directory(&subchunk_dir, "read delta package sub-delta ops")?;
    }
    for subdelta in &metadata.subdelta_chunks {
        let target_sha256 = decode_sha256_hex(
            &subdelta.target_sha256_hex,
            "delta package sub-delta target sha256",
        )?;
        let target_chunk = target_manifest
            .chunks
            .iter()
            .find(|chunk| chunk.content_id.to_hex() == subdelta.target_content_id_hex)
            .ok_or_else(|| {
                format!(
                    "delta package sub-delta target {} not present in target manifest",
                    subdelta.target_content_id_hex
                )
            })?;
        if target_chunk.size_bytes != subdelta.target_size_bytes {
            return Err(format!(
                "delta package sub-delta target {} size mismatch: expected {}, metadata {}",
                subdelta.target_content_id_hex, target_chunk.size_bytes, subdelta.target_size_bytes
            ));
        }
        let base_chunk = receiver_manifest
            .chunks
            .iter()
            .find(|chunk| chunk.content_id.to_hex() == subdelta.base_content_id_hex)
            .ok_or_else(|| {
                format!(
                    "delta package sub-delta base {} not present in receiver manifest",
                    subdelta.base_content_id_hex
                )
            })?;
        if base_chunk.size_bytes != subdelta.base_size_bytes {
            return Err(format!(
                "delta package sub-delta base {} size mismatch: expected {}, metadata {}",
                subdelta.base_content_id_hex, base_chunk.size_bytes, subdelta.base_size_bytes
            ));
        }
        let old_bytes = store.get(&base_chunk.content_id).ok_or_else(|| {
            format!(
                "receiver state missing base chunk {}",
                subdelta.base_content_id_hex
            )
        })?;
        let ops_path = subchunk_dir.join(&subdelta.ops_file_name);
        let encoded_ops = read_delta_file_exact_before(
            &ops_path,
            subdelta.ops_wire_bytes,
            DELTA_MAX_SUBDELTA_OPS_BYTES,
            None,
            "read delta package sub-delta ops",
        )?;
        validate_subdelta_op_count_before_decode(&encoded_ops)?;
        let ops = decode_subdelta_ops(&encoded_ops)
            .map_err(|err| format!("parse delta package sub-delta ops: {err}"))?;
        validate_subdelta_output_size(&ops, target_chunk.size_bytes)?;
        let rebuilt = delta_subchunk::reconstruct_verified(old_bytes, &ops, &target_sha256)
            .map_err(|err| format!("reconstruct delta package sub-delta: {err}"))?;
        let rebuilt_len = u64::try_from(rebuilt.len())
            .map_err(|_| "delta package reconstructed chunk length exceeds u64::MAX".to_string())?;
        if rebuilt_len != target_chunk.size_bytes {
            return Err(format!(
                "delta package reconstructed chunk {} size mismatch: expected {}, got {}",
                subdelta.target_content_id_hex, target_chunk.size_bytes, rebuilt_len
            ));
        }
        store
            .insert(&rebuilt)
            .map_err(|err| format!("insert delta package reconstructed chunk: {err}"))?;
    }

    for repeated in &metadata.repeated_chunks {
        validate_canonical_hex_hash(
            &repeated.target_content_id_hex,
            "delta package repeated target content id",
        )?;
        let target_chunk = target_manifest
            .chunks
            .iter()
            .find(|chunk| chunk.content_id.to_hex() == repeated.target_content_id_hex)
            .ok_or_else(|| {
                format!(
                    "delta package repeated target {} not present in target manifest",
                    repeated.target_content_id_hex
                )
            })?;
        if target_chunk.size_bytes != repeated.target_size_bytes {
            return Err(format!(
                "delta package repeated target {} size mismatch: expected {}, metadata {}",
                repeated.target_content_id_hex, target_chunk.size_bytes, repeated.target_size_bytes
            ));
        }
        if store.get(&target_chunk.content_id).is_none() {
            return Err(format!(
                "delta package repeated target {} missing carried payload",
                repeated.target_content_id_hex
            ));
        }
    }

    target_manifest
        .verify_store_coverage(&store)
        .map_err(|err| format!("delta package target coverage failed: {err}"))?;
    let object_bytes = reconstruct_delta_object_bytes(&target_manifest, &store, max_bytes)?;
    let object_sha256_hex = hex::encode(Sha256::digest(&object_bytes));
    if object_sha256_hex != metadata.object_sha256_hex {
        return Err(format!(
            "delta package object sha256 mismatch: expected {}, got {}",
            metadata.object_sha256_hex, object_sha256_hex
        ));
    }
    let files = decode_delta_tree_object(&object_bytes, max_bytes)?;
    commit_delta_tree_files(dest, &files, &object_sha256_hex, max_bytes)
}

fn refresh_delta_state(dest: &Path, max_bytes: u64) -> Result<DeltaCliState, DeltaSnapshotFailure> {
    let snapshot = build_delta_dest_snapshot(dest, max_bytes)?;
    let state_dir = dest.join(DELTA_STATE_DIR);
    let chunk_dir = state_dir.join(DELTA_CHUNK_DIR);
    create_delta_dir_all(&chunk_dir, "create delta state directory")
        .map_err(DeltaSnapshotFailure::fatal)?;

    for (content_id_hex, payload) in &snapshot.chunks_by_content {
        let file_name =
            canonical_delta_chunk_file_name(content_id_hex).map_err(DeltaSnapshotFailure::fatal)?;
        let path = chunk_dir.join(file_name);
        if delta_path_metadata(&path, "inspect delta state chunk")
            .map_err(DeltaSnapshotFailure::fatal)?
            .is_some()
        {
            let declared_bytes = u64::try_from(payload.len()).map_err(|_| {
                DeltaSnapshotFailure::fatal("delta state chunk size exceeds u64::MAX")
            })?;
            let existing = read_delta_file_exact_before(
                &path,
                declared_bytes,
                DELTA_MAX_CHUNK_BYTES,
                None,
                "read existing delta state chunk",
            )
            .map_err(DeltaSnapshotFailure::fatal)?;
            if existing.as_slice() != payload.as_slice()
                || ContentId::from_bytes(&existing).to_hex() != *content_id_hex
            {
                return Err(DeltaSnapshotFailure::fatal(format!(
                    "existing delta state chunk does not match {}",
                    path.display()
                )));
            }
        } else {
            let mut file = create_delta_file(&path, "create delta state chunk")
                .map_err(DeltaSnapshotFailure::fatal)?;
            write_delta_file(&mut file, &path, payload, "write delta state chunk")
                .map_err(DeltaSnapshotFailure::fatal)?;
        }
    }

    let state = delta_cli_state_from_snapshot(&snapshot).map_err(DeltaSnapshotFailure::fatal)?;
    let path = state_dir.join(DELTA_STATE_FILE);
    let mut file =
        create_delta_file(&path, "create delta state").map_err(DeltaSnapshotFailure::fatal)?;
    ensure_delta_path_chain(&path, "write delta state").map_err(DeltaSnapshotFailure::fatal)?;
    serde_json::to_writer_pretty(&mut file, &state).map_err(|err| {
        DeltaSnapshotFailure::fatal(format!("write delta state {}: {err}", path.display()))
    })?;
    write_delta_file(&mut file, &path, b"\n", "finish delta state")
        .map_err(DeltaSnapshotFailure::fatal)?;
    Ok(state)
}

fn delta_cli_state_from_snapshot(snapshot: &DeltaSourceSnapshot) -> Result<DeltaCliState, String> {
    for chunk in &snapshot.manifest.chunks {
        let content_id_hex = chunk.content_id.to_hex();
        let payload = snapshot
            .chunks_by_content
            .get(&content_id_hex)
            .ok_or_else(|| format!("delta state source missing chunk {content_id_hex}"))?;
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| "delta state chunk payload length exceeds u64::MAX".to_string())?;
        if payload_len != chunk.size_bytes || ContentId::from_bytes(payload) != chunk.content_id {
            return Err(format!(
                "delta state source chunk {content_id_hex} does not match manifest"
            ));
        }
    }

    Ok(DeltaCliState {
        schema: DELTA_STATE_SCHEMA.to_string(),
        manifest_hex: hex::encode(snapshot.manifest.to_canonical_bytes()),
        object_sha256_hex: snapshot.object_sha256_hex.clone(),
        chunk_count: snapshot.chunks_by_content.len(),
        logical_file_bytes: snapshot.logical_file_bytes,
        chunk_signatures: Vec::new(),
    })
}

fn read_file_limited_before_deadline(
    file: &mut fs::File,
    max_bytes: usize,
    deadline: Option<Instant>,
    operation: &str,
) -> Result<Vec<u8>, String> {
    let read_limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| format!("{operation} byte limit overflow"))?;
    let metadata_len = file
        .metadata()
        .map_err(|err| format!("inspect file before {operation}: {err}"))?
        .len();
    if metadata_len > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(format!("{operation} exceeds {max_bytes} byte limit"));
    }

    let mut bytes = Vec::with_capacity(read_limit.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        check_delta_sidecar_deadline(deadline, operation)?;
        let remaining = read_limit.saturating_sub(bytes.len());
        if remaining == 0 {
            return Err(format!("{operation} exceeds {max_bytes} byte limit"));
        }
        let chunk_limit = remaining.min(chunk.len());
        let count = file
            .read(&mut chunk[..chunk_limit])
            .map_err(|err| format!("{operation}: {err}"))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() > max_bytes {
            return Err(format!("{operation} exceeds {max_bytes} byte limit"));
        }
    }
    check_delta_sidecar_deadline(deadline, operation)?;
    Ok(bytes)
}

fn read_local_delta_state_before(
    dest: &Path,
    deadline: Option<Instant>,
) -> Result<Option<DeltaCliState>, String> {
    let path = dest.join(DELTA_STATE_DIR).join(DELTA_STATE_FILE);
    if delta_path_metadata(&path, "inspect delta state")?.is_none() {
        return Ok(None);
    }
    let bytes = read_delta_file_bounded_before(
        &path,
        DELTA_MAX_METADATA_BYTES,
        deadline,
        "read delta state",
    )?;
    let state = if let Some(deadline) = deadline {
        decode_json_body_before_deadline(&bytes, deadline, "parse delta state")
    } else {
        serde_json::from_slice(&bytes).map_err(|err| format!("parse delta state: {err}"))
    }
    .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(Some(state))
}

fn read_local_delta_state(dest: &Path) -> Result<Option<DeltaCliState>, String> {
    read_local_delta_state_before(dest, None)
}

fn export_delta_state(dest: &Path) -> Result<(), String> {
    let Some(state) = read_local_delta_state(dest)? else {
        return Ok(());
    };
    let body = encode_json_body_limited(&state, DELTA_MAX_METADATA_BYTES)?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&body)
        .map_err(|err| format!("write delta state export: {err}"))?;
    stdout
        .write_all(b"\n")
        .map_err(|err| format!("finish delta state export: {err}"))
}

fn delta_state_addr(base: SocketAddr) -> Option<SocketAddr> {
    let port = base.port().checked_add(1)?;
    Some(SocketAddr::new(base.ip(), port))
}

#[allow(dead_code)]
struct DeltaStateServerGuard {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for DeltaStateServerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[allow(dead_code)]
fn spawn_delta_state_server(
    dest: PathBuf,
    listen: SocketAddr,
    enabled: bool,
) -> Option<DeltaStateServerGuard> {
    if !enabled || listen.port() == 0 {
        return None;
    }
    let state_addr = delta_state_addr(listen)?;
    let listener = match std::net::TcpListener::bind(state_addr) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("atp: delta state sidecar disabled on {state_addr}: bind failed: {err}");
            return None;
        }
    };
    if let Err(err) = listener.set_nonblocking(true) {
        eprintln!("atp: delta state sidecar disabled on {state_addr}: nonblocking failed: {err}");
        return None;
    }

    eprintln!("atp: delta state sidecar listening on {state_addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_for_thread.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _peer)) => serve_delta_state_connection(stream, &dest),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    eprintln!("atp: delta state sidecar accept failed: {err}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    Some(DeltaStateServerGuard {
        stop,
        handle: Some(handle),
    })
}

fn serve_delta_state_connection(mut stream: std::net::TcpStream, dest: &Path) {
    let deadline =
        Instant::now() + Duration::from_millis(DIRECT_DELTA_SIDECAR_CONNECTION_DEADLINE_MS);
    match read_delta_state_sidecar_request(&mut stream, deadline) {
        Ok(Some(body)) => {
            if let Err(err) =
                serve_delta_subchunk_signature_request(&mut stream, dest, &body, deadline)
            {
                stderrln!("atp: delta state sidecar signature request failed: {err}");
            }
            return;
        }
        Ok(None) => {}
        Err(err) => {
            stderrln!("atp: delta state sidecar request read failed: {err}");
            return;
        }
    }

    match read_local_delta_state_before(dest, Some(deadline)) {
        Ok(Some(state)) => {
            let body = match encode_json_body_limited_before(
                &state,
                DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES,
                deadline,
                "encode delta state response",
            ) {
                Ok(body) => body,
                Err(err) => {
                    eprintln!("atp: delta state sidecar response rejected: {err}");
                    return;
                }
            };
            if let Err(err) = write_all_tcp_before_deadline(&mut stream, &body, deadline) {
                eprintln!("atp: delta state sidecar finish failed: {err}");
            }
        }
        Ok(None) => {}
        Err(err) => eprintln!("atp: delta state sidecar could not read state: {err}"),
    }
}

fn read_delta_state_sidecar_request(
    stream: &mut std::net::TcpStream,
    deadline: Instant,
) -> std::io::Result<Option<String>> {
    let first_byte_timeout = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default()
        .min(Duration::from_millis(
            DIRECT_DELTA_SIDECAR_FIRST_BYTE_TIMEOUT_MS,
        ));
    if first_byte_timeout.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "delta sidecar connection deadline elapsed",
        ));
    }
    stream.set_read_timeout(Some(first_byte_timeout))?;

    let mut bytes = Vec::with_capacity(8 * 1024);
    let mut chunk = [0u8; 8 * 1024];
    match stream.read(&mut chunk) {
        Ok(0) => return Ok(None),
        Ok(read) => bytes.extend_from_slice(&chunk[..read]),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    }

    loop {
        if bytes.len() > DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "JSON body exceeds {} byte limit",
                    DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES
                ),
            ));
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "delta sidecar request exceeded the absolute connection deadline",
                )
            })?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => bytes.extend_from_slice(&chunk[..read]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "delta sidecar request exceeded the absolute connection deadline",
                ));
            }
            Err(err) => return Err(err),
        }
    }

    if bytes.len() > DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "JSON body exceeds {} byte limit",
                DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES
            ),
        ));
    }
    let body = String::from_utf8(bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn read_utf8_body_before_deadline(
    stream: &mut std::net::TcpStream,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<String> {
    stream.set_nonblocking(true)?;
    let read_limit = max_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "body limit overflow")
    })?;
    let mut bytes = Vec::with_capacity(read_limit.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "delta sidecar read exceeded the absolute connection deadline",
            ));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                let remaining = read_limit.saturating_sub(bytes.len());
                bytes.extend_from_slice(&chunk[..count.min(remaining)]);
                if bytes.len() > max_bytes || count > remaining {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("JSON body exceeds {max_bytes} byte limit"),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or_default();
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(err) => return Err(err),
        }
    }
    String::from_utf8(bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

fn write_all_tcp_before_deadline(
    stream: &mut std::net::TcpStream,
    bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut written = 0;
    while written < bytes.len() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "delta sidecar response exceeded the absolute connection deadline",
            ));
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "delta sidecar response socket accepted zero bytes",
                ));
            }
            Ok(count) => written += count,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or_default();
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn serve_delta_subchunk_signature_request(
    stream: &mut std::net::TcpStream,
    dest: &Path,
    body: &str,
    deadline: Instant,
) -> Result<(), String> {
    let request: DeltaSubchunkSignatureRequest = decode_json_body_before_deadline(
        body.as_bytes(),
        deadline,
        "parse subchunk signature request",
    )?;
    let response = build_delta_subchunk_signature_response_before(dest, request, Some(deadline))?;
    let response_body = encode_json_body_limited_before(
        &response,
        DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES,
        deadline,
        "encode subchunk signature response",
    )
    .map_err(|err| format!("write subchunk signature response: {err}"))?;
    write_all_tcp_before_deadline(stream, &response_body, deadline)
        .map_err(|err| format!("finish subchunk signature response: {err}"))
}

#[cfg(test)]
fn build_delta_subchunk_signature_response(
    dest: &Path,
    request: DeltaSubchunkSignatureRequest,
) -> Result<DeltaSubchunkSignatureResponse, String> {
    build_delta_subchunk_signature_response_before(dest, request, None)
}

fn build_delta_subchunk_signature_response_before(
    dest: &Path,
    request: DeltaSubchunkSignatureRequest,
    deadline: Option<Instant>,
) -> Result<DeltaSubchunkSignatureResponse, String> {
    if request.schema != DELTA_SUBCHUNK_SIGNATURE_REQUEST_SCHEMA {
        return Err(format!(
            "unsupported subchunk signature request schema: {}",
            request.schema
        ));
    }
    if request.chunks.len() > DIRECT_DELTA_SIDECAR_MAX_REQUEST_CHUNKS {
        return Err(format!(
            "subchunk signature request has {} chunks; maximum is {}",
            request.chunks.len(),
            DIRECT_DELTA_SIDECAR_MAX_REQUEST_CHUNKS
        ));
    }
    check_delta_sidecar_deadline(deadline, "load delta state")?;
    let receiver_state = read_local_delta_state_before(dest, deadline)?.ok_or_else(|| {
        "subchunk signature request received but receiver has no delta state".to_string()
    })?;
    check_delta_sidecar_deadline(deadline, "decode delta state manifest")?;
    let receiver_manifest = receiver_state.manifest()?;
    check_delta_sidecar_deadline(deadline, "decode delta state manifest")?;
    let mut manifest_by_key = BTreeMap::new();
    for (index, chunk) in receiver_manifest.chunks.iter().enumerate() {
        if index % 1024 == 0 {
            check_delta_sidecar_deadline(deadline, "index delta state manifest")?;
        }
        manifest_by_key.insert((chunk.content_id.to_hex(), chunk.size_bytes), chunk);
    }
    check_delta_sidecar_deadline(deadline, "index delta state manifest")?;

    let mut signatures = Vec::new();
    let mut seen = BTreeSet::<(String, u64)>::new();
    let mut signature_blocks = 0usize;
    let mut signature_json_bytes = 0usize;
    for requested in request.chunks {
        check_delta_sidecar_deadline(deadline, "build subchunk signature response")?;
        validate_canonical_hex_hash(
            &requested.content_id_hex,
            "subchunk signature request content id",
        )?;
        let key = (requested.content_id_hex, requested.size_bytes);
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(chunk) = manifest_by_key.get(&key).copied() else {
            continue;
        };
        let block_size = u64::try_from(delta_subchunk::DEFAULT_SUBBLOCK_BYTES)
            .map_err(|_| "delta subchunk block size exceeds u64::MAX".to_string())?;
        let signature_block_count = usize::try_from(chunk.size_bytes / block_size)
            .map_err(|_| "subchunk signature block count exceeds usize::MAX".to_string())?;
        charge_delta_signature_blocks(
            &mut signature_blocks,
            signature_block_count,
            DIRECT_DELTA_SIDECAR_MAX_SIGNATURE_BLOCKS,
        )?;
        let payload = read_delta_state_chunk_before(dest, chunk, deadline)?;
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| "delta state chunk payload length exceeds u64::MAX".to_string())?;
        if payload_len != chunk.size_bytes || ContentId::from_bytes(&payload) != chunk.content_id {
            return Err(format!(
                "delta state source chunk {} does not match manifest",
                key.0
            ));
        }
        let state = DeltaChunkSignatureState {
            content_id_hex: key.0,
            size_bytes: key.1,
            signature: delta_subchunk::signature(&payload, delta_subchunk::DEFAULT_SUBBLOCK_BYTES),
        };
        let encoded_state = if let Some(deadline) = deadline {
            encode_json_body_limited_before(
                &state,
                DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES,
                deadline,
                "encode subchunk signature entry",
            )?
        } else {
            encode_json_body_limited(&state, DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES)?
        };
        signature_json_bytes = signature_json_bytes
            .checked_add(encoded_state.len())
            .and_then(|bytes| bytes.checked_add(usize::from(!signatures.is_empty())))
            .ok_or_else(|| "subchunk signature response size overflow".to_string())?;
        if signature_json_bytes
            > DIRECT_DELTA_SIDECAR_MAX_JSON_BYTES
                .saturating_sub(DIRECT_DELTA_SIDECAR_RESPONSE_OVERHEAD_BYTES)
        {
            return Err("subchunk signature response exceeds JSON work budget".to_string());
        }
        signatures.push(state);
    }

    Ok(DeltaSubchunkSignatureResponse {
        schema: DELTA_SUBCHUNK_SIGNATURE_RESPONSE_SCHEMA.to_string(),
        signatures,
    })
}

fn charge_delta_signature_blocks(
    used: &mut usize,
    additional: usize,
    limit: usize,
) -> Result<(), String> {
    let next = used
        .checked_add(additional)
        .ok_or_else(|| "subchunk signature block budget overflow".to_string())?;
    if next > limit {
        return Err(format!(
            "subchunk signature response exceeds {limit} block work limit"
        ));
    }
    *used = next;
    Ok(())
}

fn read_delta_state_chunk_before(
    dest: &Path,
    chunk: &CasChunkRef,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    let content_id_hex = chunk.content_id.to_hex();
    let path = dest
        .join(DELTA_STATE_DIR)
        .join(DELTA_CHUNK_DIR)
        .join(format!("{content_id_hex}.chunk"));
    let expected_len = usize::try_from(chunk.size_bytes)
        .map_err(|_| format!("delta state chunk {} exceeds usize::MAX", path.display()))?;
    if expected_len > DELTA_TREE_OBJECT_MAX_CHUNK_BYTES {
        return Err(format!(
            "delta state chunk {} exceeds {} byte chunk limit",
            path.display(),
            DELTA_TREE_OBJECT_MAX_CHUNK_BYTES
        ));
    }
    let bytes = read_delta_file_exact_before(
        &path,
        chunk.size_bytes,
        DELTA_MAX_CHUNK_BYTES,
        deadline,
        "read delta state chunk",
    )?;
    if ContentId::from_bytes(&bytes) != chunk.content_id {
        return Err(format!(
            "delta state chunk {} does not match manifest",
            path.display()
        ));
    }
    check_delta_sidecar_deadline(deadline, "verify delta state chunk")?;
    Ok(bytes)
}

fn load_delta_store_from_state(
    dest: &Path,
    manifest: &PersistentChunkManifest,
) -> Result<DeltaChunkStore, String> {
    let chunk_dir = dest.join(DELTA_STATE_DIR).join(DELTA_CHUNK_DIR);
    let mut store = DeltaChunkStore::new();
    let mut loaded = BTreeSet::<String>::new();
    for chunk in &manifest.chunks {
        let content_id_hex = chunk.content_id.to_hex();
        if !loaded.insert(content_id_hex.clone()) {
            continue;
        }
        let path = chunk_dir.join(format!("{content_id_hex}.chunk"));
        let bytes = read_delta_file_exact_before(
            &path,
            chunk.size_bytes,
            DELTA_MAX_CHUNK_BYTES,
            None,
            "read delta state chunk",
        )?;
        if ContentId::from_bytes(&bytes) != chunk.content_id {
            return Err(format!(
                "delta state chunk {} does not match manifest",
                path.display()
            ));
        }
        store
            .insert(&bytes)
            .map_err(|err| format!("insert delta state chunk: {err}"))?;
    }
    Ok(store)
}

fn reconstruct_delta_object_bytes(
    manifest: &PersistentChunkManifest,
    store: &DeltaChunkStore,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    if manifest.total_size_bytes > max_bytes {
        return Err(format!(
            "delta object size {} exceeds {} byte limit",
            manifest.total_size_bytes, max_bytes
        ));
    }
    let capacity = usize::try_from(manifest.total_size_bytes)
        .map_err(|_| "delta object exceeds addressable memory on this host".to_string())?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|err| format!("reserve delta object buffer: {err}"))?;
    for chunk in &manifest.chunks {
        let payload = store.get(&chunk.content_id).ok_or_else(|| {
            format!(
                "delta store missing target chunk {}",
                chunk.content_id.to_hex()
            )
        })?;
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| "delta chunk length exceeds u64::MAX".to_string())?;
        if payload_len != chunk.size_bytes || ContentId::from_bytes(payload) != chunk.content_id {
            return Err(format!(
                "delta store chunk {} failed final verification",
                chunk.content_id.to_hex()
            ));
        }
        bytes.extend_from_slice(payload);
    }
    Ok(bytes)
}

fn decode_delta_tree_object(bytes: &[u8], max_bytes: u64) -> Result<Vec<DeltaTreeFile>, String> {
    let encoded_bytes = u64::try_from(bytes.len())
        .map_err(|_| "encoded delta object size exceeds u64::MAX".to_string())?;
    if encoded_bytes > max_bytes {
        return Err(format!(
            "encoded delta object size {encoded_bytes} exceeds {max_bytes} byte limit"
        ));
    }
    let mut reader = DeltaObjectReader::new(bytes);
    reader.expect_magic(DELTA_TREE_OBJECT_MAGIC)?;
    let file_count = reader.read_u64()?;
    let file_count = usize::try_from(file_count)
        .map_err(|_| "delta object file count exceeds usize::MAX".to_string())?;
    if file_count == 0 {
        return Err("empty directory delta objects must use full-object transfer".to_string());
    }
    if file_count > DELTA_MAX_FILE_COUNT {
        return Err(format!(
            "delta object file count {file_count} exceeds {DELTA_MAX_FILE_COUNT} file limit"
        ));
    }
    let entry_bytes = reader
        .remaining_len()
        .checked_sub(8)
        .ok_or_else(|| "delta object is missing its payload count".to_string())?;
    let max_file_count = entry_bytes / DELTA_MIN_FILE_ENTRY_BYTES;
    if file_count > max_file_count {
        return Err(format!(
            "delta object file count {file_count} exceeds the {max_file_count} entries possible in the remaining body"
        ));
    }
    let mut entries = Vec::new();
    entries
        .try_reserve(file_count)
        .map_err(|err| format!("reserve delta object file entries: {err}"))?;
    let mut logical_file_bytes = 0u64;
    for _ in 0..file_count {
        let rel_path = reader.read_string()?;
        validate_delta_rel_path(&rel_path)?;
        let len = reader.read_u64()?;
        logical_file_bytes = logical_file_bytes
            .checked_add(len)
            .ok_or_else(|| "delta object logical file size overflow".to_string())?;
        if logical_file_bytes > max_bytes {
            return Err(format!(
                "delta object logical file size {logical_file_bytes} exceeds {max_bytes} byte limit"
            ));
        }
        let payload_sha256 = reader.read_sha256()?;
        entries.push((rel_path, len, payload_sha256));
    }
    validate_distinct_delta_paths(entries.iter().map(|(path, _, _)| path.as_str()))?;

    let payload_count = reader.read_u64()?;
    let payload_count = usize::try_from(payload_count)
        .map_err(|_| "delta object payload count exceeds usize::MAX".to_string())?;
    let max_payload_count = reader.remaining_len() / DELTA_MIN_PAYLOAD_ENTRY_BYTES;
    if payload_count > file_count || payload_count > max_payload_count {
        return Err(format!(
            "delta object payload count {payload_count} exceeds canonical body bounds"
        ));
    }
    let mut payloads = BTreeMap::<([u8; 32], u64), Vec<u8>>::new();
    for _ in 0..payload_count {
        let payload_sha256 = reader.read_sha256()?;
        let payload_len = reader.read_u64()?;
        let len = usize::try_from(payload_len)
            .map_err(|_| "delta object payload length exceeds usize::MAX".to_string())?;
        let payload_bytes = reader.read_exact(len)?;
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(len)
            .map_err(|err| format!("reserve delta object payload: {err}"))?;
        payload.extend_from_slice(payload_bytes);
        let observed_sha256 = sha256_array(&payload);
        if observed_sha256 != payload_sha256 {
            return Err("delta object payload sha256 mismatch".to_string());
        }
        if payloads
            .insert((payload_sha256, payload_len), payload)
            .is_some()
        {
            return Err("delta object contains duplicate payload entry".to_string());
        }
    }

    let mut files = Vec::new();
    files
        .try_reserve(file_count)
        .map_err(|err| format!("reserve decoded delta files: {err}"))?;
    for (rel_path, len, payload_sha256) in entries {
        let payload = payloads.get(&(payload_sha256, len)).ok_or_else(|| {
            format!(
                "delta object missing payload {}:{} for {rel_path}",
                hex::encode(payload_sha256),
                len
            )
        })?;
        let mut file_bytes = Vec::new();
        file_bytes
            .try_reserve_exact(payload.len())
            .map_err(|err| format!("reserve decoded delta file {rel_path}: {err}"))?;
        file_bytes.extend_from_slice(payload);
        files.push(DeltaTreeFile {
            rel_path,
            bytes: file_bytes,
        });
    }
    reader.expect_eof()?;
    Ok(files)
}

fn commit_delta_tree_files(
    dest: &Path,
    files: &[DeltaTreeFile],
    object_sha256_hex: &str,
    max_bytes: u64,
) -> Result<(), String> {
    require_delta_directory(dest, "commit delta tree")?;
    validate_canonical_hex_hash(object_sha256_hex, "delta object sha256")?;
    let root_name = delta_tree_root_name(files)?;
    let final_target = dest.join(&root_name);
    if delta_path_metadata(&final_target, "inspect final delta target")?.is_some()
        && build_delta_source_snapshot(&final_target, max_bytes)
            .is_ok_and(|snapshot| snapshot.object_sha256_hex == object_sha256_hex)
    {
        return Ok(());
    }
    let state_dir = dest.join(DELTA_STATE_DIR);
    let staging_root = create_unique_delta_staging_root(&state_dir, object_sha256_hex)?;
    if let Err(error) = write_delta_files_under(&staging_root, files) {
        let _ = remove_delta_path_if_exists(&staging_root, "clean failed delta staging root");
        return Err(error);
    }

    let staged_target = staging_root.join(&root_name);
    let backup = if delta_path_metadata(&final_target, "inspect final delta target")?.is_some() {
        let backup_dir = state_dir.join("backups");
        create_delta_dir_all(&backup_dir, "create delta backup directory")?;
        let backup = (0..32u32)
            .map(|attempt| {
                backup_dir.join(format!(
                    "{}-{}-{attempt}",
                    sanitize_backup_name(&root_name),
                    unique_micros()
                ))
            })
            .find_map(|candidate| {
                match delta_path_metadata(&candidate, "allocate delta backup path") {
                    Ok(None) => Some(Ok(candidate)),
                    Ok(Some(_)) => None,
                    Err(error) => Some(Err(error)),
                }
            })
            .transpose()?
            .ok_or_else(|| "could not allocate a unique delta backup path".to_string())?;
        rename_delta_path(
            &final_target,
            &backup,
            "move existing delta target to backup",
        )?;
        Some(backup)
    } else {
        None
    };

    match rename_delta_path(&staged_target, &final_target, "commit staged delta target") {
        Ok(()) => {
            let mut cleanup_errors = Vec::new();
            if let Some(backup) = backup.as_ref() {
                if let Err(error) =
                    remove_delta_path_if_exists(backup, "remove committed delta backup")
                {
                    cleanup_errors.push(error);
                }
            }
            if let Err(error) =
                remove_delta_path_if_exists(&staging_root, "remove committed delta staging root")
            {
                cleanup_errors.push(error);
            }
            if cleanup_errors.is_empty() {
                Ok(())
            } else {
                Err(cleanup_errors.join("; "))
            }
        }
        Err(commit_error) => {
            if let Some(backup) = backup.as_ref() {
                if let Err(rollback_error) =
                    rename_delta_path(backup, &final_target, "restore delta target backup")
                {
                    return Err(format!(
                        "{commit_error}; rollback also failed: {rollback_error}"
                    ));
                }
            }
            let _ = remove_delta_path_if_exists(&staging_root, "clean failed delta staging root");
            Err(commit_error)
        }
    }
}

fn write_delta_files_under(root: &Path, files: &[DeltaTreeFile]) -> Result<(), String> {
    validate_distinct_delta_paths(files.iter().map(|file| file.rel_path.as_str()))?;
    for file in files {
        let rel = safe_delta_path(&file.rel_path)?;
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            create_delta_dir_all(parent, "create delta output directory")?;
        }
        let mut output = create_delta_file(&path, "create delta output file")?;
        write_delta_file(&mut output, &path, &file.bytes, "write delta output file")?;
    }
    Ok(())
}

fn delta_tree_root_name(files: &[DeltaTreeFile]) -> Result<String, String> {
    let mut root: Option<&str> = None;
    for file in files {
        let candidate = file
            .rel_path
            .split('/')
            .next()
            .ok_or_else(|| format!("unsafe delta relative path: {}", file.rel_path))?;
        match root {
            Some(existing) if existing != candidate => {
                return Err(format!(
                    "delta object spans multiple top-level roots: {existing} and {candidate}"
                ));
            }
            None => root = Some(candidate),
            _ => {}
        }
    }
    root.map(ToOwned::to_owned)
        .ok_or_else(|| "delta object contains no files".to_string())
}

fn safe_delta_path(rel_path: &str) -> Result<PathBuf, String> {
    validate_delta_rel_path(rel_path)?;
    let mut path = PathBuf::new();
    for component in rel_path.split('/') {
        path.push(component);
    }
    Ok(path)
}

fn sanitize_backup_name(root_name: &str) -> String {
    root_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn validate_hex_hash(value: &str) -> Result<(), String> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("expected 64-character hex hash, got {value:?}"))
    }
}

fn decode_sha256_hex(value: &str, label: &str) -> Result<[u8; 32], String> {
    validate_hex_hash(value)?;
    let bytes = hex::decode(value).map_err(|err| format!("decode {label}: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} did not decode to 32 bytes"))
}

struct DeltaObjectReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> DeltaObjectReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn expect_magic(&mut self, magic: &[u8]) -> Result<(), String> {
        let observed = self.read_exact(magic.len())?;
        if observed == magic {
            Ok(())
        } else {
            Err("delta object has invalid magic".to_string())
        }
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()?;
        let len = usize::try_from(len)
            .map_err(|_| "delta object string length exceeds usize::MAX".to_string())?;
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| "delta object string is not valid UTF-8".to_string())
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| "delta object ended mid-u32".to_string())?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let bytes: [u8; 8] = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| "delta object ended mid-u64".to_string())?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_sha256(&mut self) -> Result<[u8; 32], String> {
        self.read_exact(32)?
            .try_into()
            .map_err(|_| "delta object ended mid-sha256".to_string())
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .cursor
            .checked_add(len)
            .ok_or_else(|| "delta object cursor overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.cursor..end)
            .ok_or_else(|| "delta object is truncated".to_string())?;
        self.cursor = end;
        Ok(slice)
    }

    fn remaining_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.cursor)
    }

    fn expect_eof(&self) -> Result<(), String> {
        if self.cursor == self.bytes.len() {
            Ok(())
        } else {
            Err("delta object has trailing bytes".to_string())
        }
    }
}

fn choose_data_host(args: &SendArgs, remote: &RemoteTarget, remote_shell: RemoteShell) -> String {
    if let Some(host) = &args.data_host {
        return host.clone();
    }
    if args.no_tailscale || args.prefer != PathPreference::Tailscale {
        return ssh_host_without_user(&remote.ssh_host).to_string();
    }
    probe_remote_tailscale_ipv4(args, &remote.ssh_host, remote_shell)
        .unwrap_or_else(|| ssh_host_without_user(&remote.ssh_host).to_string())
}

fn probe_remote_tailscale_ipv4(
    args: &SendArgs,
    ssh_host: &str,
    remote_shell: RemoteShell,
) -> Option<String> {
    let argv = ["tailscale".to_string(), "ip".to_string(), "-4".to_string()];
    let mut command = ssh_command(args, ssh_host);
    command.arg(remote_shell_command(remote_shell, &argv).ok()?);
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let candidate = stdout.lines().next()?.trim();
    if candidate.is_empty() || candidate.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    Some(candidate.to_string())
}

fn append_remote_receiver_options(args: &SendArgs, argv: &mut Vec<String>) {
    if args.transport == Transport::Quic {
        if args.resume {
            argv.push("--resume".to_string());
        }
        if args.quic_resume {
            argv.push("--quic-resume".to_string());
        }
        if args.quic_tree_delta {
            argv.push("--quic-tree-delta".to_string());
        } else if args.quic_cdc_delta {
            argv.push("--quic-cdc-delta".to_string());
        } else if args.quic_delta_chunks {
            argv.push("--quic-delta-chunks".to_string());
        }
    }
    if args.transport == Transport::Rq {
        if args.rq_authenticated_control {
            argv.push("--rq-authenticated-control".to_string());
        }
        if args.rq_delta_chunks {
            argv.push("--rq-delta-chunks".to_string());
        } else if args.rq_cdc_delta {
            argv.push("--rq-cdc-delta".to_string());
        }
    }
    if matches!(args.transport, Transport::Rq | Transport::Quic) {
        if args.allow_special_files {
            argv.push("--allow-special-files".to_string());
        }
        if args.preserve_xattrs {
            argv.push("--preserve-xattrs".to_string());
        }
    }
    if args.sparse_files {
        argv.push("--sparse-files".to_string());
    }
    argv.extend(args.mirror.receiver_option());
}

fn spawn_remote_receiver(
    args: &SendArgs,
    remote: &RemoteTarget,
    rq_auth: Option<&RqAuthChoice>,
    remote_shell: RemoteShell,
) -> Result<Child, String> {
    let receiver_peer_id = format!("{}-remote", args.peer_id);
    let mut argv = vec![
        args.remote_atp.clone(),
        "recv".to_string(),
        remote.remote_path.clone(),
        "--listen".to_string(),
        args.remote_listen.to_string(),
        "--once".to_string(),
        "--transport".to_string(),
        args.transport.cli_arg().to_string(),
        "--peer-id".to_string(),
        receiver_peer_id,
        "--max-bytes".to_string(),
        args.max_bytes.to_string(),
        "--workers".to_string(),
        args.workers.max(1).to_string(),
        "--max-block-size".to_string(),
        args.max_block_size.remote_arg(),
        "--repair-overhead".to_string(),
        args.repair_overhead.to_string(),
        "--rq-round0-loss-pct".to_string(),
        args.rq_round0_loss_pct.to_string(),
        "--rq-tail-drain-ms".to_string(),
        args.rq_tail_drain_ms.to_string(),
    ];
    // Forward --symbol-size only when the local user set it explicitly: both
    // ends resolve the same per-transport default (1400 rq, 1144 quic), so an
    // omitted flag stays consistent across the pair — including through the
    // auto ladder, where each leg picks its own fitting default.
    if let Some(symbol_size) = args.symbol_size {
        argv.push("--symbol-size".to_string());
        argv.push(symbol_size.to_string());
    }
    if matches!(rq_auth, Some(RqAuthChoice::UnauthenticatedLab)) {
        argv.push("--rq-allow-unauthenticated-lab".to_string());
    }
    if args.no_delta {
        argv.push("--no-delta".to_string());
    }
    if args.allow_plaintext && args.transport == Transport::Tcp {
        // The remote receiver listens on `--remote-listen` (non-loopback by
        // default) and refuses plaintext tcp there without the same opt-in.
        argv.push("--allow-plaintext".to_string());
    }
    append_remote_receiver_options(args, &mut argv);
    if args.transport == Transport::Quic {
        // Validated in `run_send_via_ssh`; these are paths on the remote host.
        if let Some(cert) = &args.server_cert {
            argv.push("--server-cert".to_string());
            argv.push(cert.display().to_string());
        }
        if let Some(key) = &args.server_key {
            argv.push("--server-key".to_string());
            argv.push(key.display().to_string());
        }
    }

    let key = rq_auth_key(rq_auth);
    let mut command = ssh_command(args, &remote.ssh_host);
    let remote_command =
        configure_remote_command(&mut command, &args.ssh_options, remote_shell, &argv, key)?;
    preflight_ssh_secret_stdin(&args.ssh_options, &remote.ssh_host, &remote_command, key)?;
    command.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| format!("spawn ssh receiver {}: {err}", remote.ssh_host))?;
    write_remote_secret_stdin(
        &mut child,
        key,
        &format!("SSH receiver bootstrap on {}", remote.ssh_host),
    )?;
    Ok(child)
}

fn ssh_command(args: &SendArgs, ssh_host: &str) -> ProcessCommand {
    ssh_base_command(&args.ssh_options, ssh_host)
}

fn ssh_options_command(ssh_options: &[String]) -> ProcessCommand {
    let mut command = ProcessCommand::new("ssh");
    // The protected channel is stdin only. Never let a locally configured key
    // leak into the ssh process environment or a matching SendEnv rule.
    command.env_remove(RQ_AUTH_ENV);
    command
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ControlMaster=no")
        .arg("-o")
        .arg("ControlPath=none")
        .arg("-o")
        .arg("ControlPersist=no")
        .arg("-o")
        .arg("ForwardX11=no")
        .arg("-o")
        .arg("PermitLocalCommand=no")
        .arg("-o")
        .arg("RequestTTY=no")
        .arg("-o")
        .arg("RemoteCommand=none");
    for option in ssh_options {
        command.arg(option);
    }
    command
}

fn ssh_base_command(ssh_options: &[String], ssh_host: &str) -> ProcessCommand {
    let mut command = ssh_options_command(ssh_options);
    // Keep imperative transport invariants after raw user options. `-T`
    // prevents a tty/escape filter; `-x` prevents a configured xauth helper
    // from inheriting the protected stdin pipe before the remote session.
    command
        .arg("-T")
        .arg("-x")
        .arg("-S")
        .arg("none")
        .arg("--")
        .arg(ssh_host);
    command
}

/// A remote wildcard bind address describes the listener, not the network path
/// selected by the sender. Take only its port from the selected transport's
/// readiness message. The fixed-port form also accepts older unqualified
/// listener announcements; those cannot select a different port.
fn remote_ready_port(
    line: &str,
    transport: Transport,
    requested_port: u16,
) -> Option<Result<u16, String>> {
    let line = line.trim_start();
    // Windows PowerShell may wrap native stderr as "program : atp: ..." or
    // an XML error record. Match the same ATP payload inside those wrappers.
    let message = match line.split_once("atp: ") {
        Some((prefix, message))
            if prefix.is_empty() || prefix.ends_with(" : ") || prefix.ends_with('>') =>
        {
            message
        }
        _ => line,
    };
    let prefix = match transport {
        Transport::Tcp => "tcp listening on ",
        Transport::Rq => "rq control listening on ",
        Transport::Quic => "quic listening on ",
        Transport::Auto => return None,
    };
    let endpoint = match message.strip_prefix(prefix) {
        Some(endpoint) => endpoint,
        None if requested_port != 0 => message.strip_prefix("listening on ")?,
        None => return None,
    };
    let address = endpoint.split([',', ' ']).next()?.parse::<SocketAddr>();
    Some(match address {
        Ok(address) if address.port() == 0 => Err("remote atp announced port zero".to_string()),
        Ok(address) if requested_port != 0 && requested_port != address.port() => Err(format!(
            "remote atp announced port {} instead of requested port {requested_port}",
            address.port()
        )),
        Ok(address) => Ok(address.port()),
        Err(_) => Err("remote atp announced an invalid listen address".to_string()),
    })
}

fn wait_for_remote_ready(
    child: &mut Child,
    timeout: Duration,
    redaction: Option<SecretString>,
    transport: Transport,
    requested_port: u16,
) -> Result<(u16, mpsc::Receiver<String>), String> {
    let Some(stderr) = child.stderr.take() else {
        terminate_and_reap(child);
        return Err("ssh stderr pipe unavailable".to_string());
    };
    let (log_tx, log_rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();

    thread::spawn(move || {
        let mut log = std::collections::VecDeque::with_capacity(8);
        let mut ready_sent = false;
        for line in BufReader::new(stderr).lines() {
            let line = line
                .map(|line| redact_captured_line(line, redaction.as_ref()))
                .unwrap_or_else(|err| format!("<stderr read error: {err}>"));
            if log.len() == 8 {
                log.pop_front();
            }
            if !ready_sent && let Some(result) = remote_ready_port(&line, transport, requested_port)
            {
                ready_sent = true;
                let _ = ready_tx.send(result);
            }
            log.push_back(line);
        }
        let _ = log_tx.send(log.make_contiguous().join("\n"));
        if !ready_sent {
            let _ = ready_tx.send(Err(
                "remote atp receiver exited before readiness".to_string()
            ));
        }
    });

    match ready_rx.recv_timeout(timeout) {
        Ok(Ok(port)) => Ok((port, log_rx)),
        Ok(Err(error)) => {
            terminate_and_reap(child);
            Err(format!(
                "{error}; stderr: {}",
                completed_remote_stderr(&log_rx)
            ))
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!(
                "remote atp receiver did not report readiness within {}s",
                timeout.as_secs()
            ))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            terminate_and_reap(child);
            Err("remote atp readiness watcher disconnected".to_string())
        }
    }
}

fn completed_remote_stderr(log: &mpsc::Receiver<String>) -> String {
    // A local SSH helper could inherit stderr past the SSH process exit.
    log.recv_timeout(Duration::from_secs(2))
        .unwrap_or_else(|_| "<remote stderr unavailable>".to_string())
}

fn terminate_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child_timeout(
    child: &mut Child,
    timeout: Duration,
    what: &str,
) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => {
                terminate_and_reap(child);
                return Err(error.to_string());
            }
        }
        if Instant::now() >= deadline {
            terminate_and_reap(child);
            return Err(format!("{what} did not exit within {}s", timeout.as_secs()));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn shell_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn powershell_utf8_expression(value: &str) -> String {
    let encoded = STANDARD.encode(value.as_bytes());
    format!("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))")
}

fn powershell_encoded_command(argv: &[String]) -> Result<String, String> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| "remote command argv must not be empty".to_string())?;
    let mut script = "$ErrorActionPreference='Stop';$utf8=New-Object System.Text.UTF8Encoding($false);[Console]::OutputEncoding=$utf8;$OutputEncoding=$utf8;".to_string();
    script.push_str("& ");
    script.push_str(&powershell_utf8_expression(program));
    for arg in args {
        script.push(' ');
        script.push_str(&powershell_utf8_expression(arg));
    }
    script.push_str(";$atpExit=$LASTEXITCODE;");
    script.push_str("if ($atpExit -ne 0) { exit $atpExit }");

    let mut utf16le = Vec::with_capacity(script.len().saturating_mul(2));
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let encoded = STANDARD.encode(utf16le);
    let command =
        format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}");
    // cmd.exe, still a common Windows OpenSSH default shell, has an 8191-byte
    // command-line ceiling. Fail explicitly instead of launching a truncated
    // command that might reinterpret the tail.
    if command.len() > 8_000 {
        return Err(format!(
            "encoded Windows remote command is {} bytes (maximum 8000)",
            command.len()
        ));
    }
    Ok(command)
}

fn remote_shell_command(shell: RemoteShell, argv: &[String]) -> Result<String, String> {
    match shell {
        RemoteShell::Posix => Ok(shell_command(argv)),
        RemoteShell::Powershell => powershell_encoded_command(argv),
        RemoteShell::Auto => {
            Err("remote shell must be resolved before command construction".to_string())
        }
    }
}

fn rq_auth_key(rq_auth: Option<&RqAuthChoice>) -> Option<&AuthKey> {
    match rq_auth {
        Some(RqAuthChoice::Key(key)) => Some(key),
        Some(RqAuthChoice::UnauthenticatedLab) | None => None,
    }
}

#[cfg(unix)]
fn ssh_local_home_dir() -> Option<PathBuf> {
    nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|user| user.dir)
}

#[cfg(unix)]
fn ssh_named_user_home(name: &str) -> Option<PathBuf> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|user| user.dir)
}

#[cfg(not(unix))]
fn ssh_named_user_home(_name: &str) -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn ssh_local_user_name() -> Option<String> {
    nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|user| user.name)
}

#[cfg(not(unix))]
fn ssh_local_user_name() -> Option<String> {
    env::var("USERNAME").ok()
}

#[cfg(unix)]
fn ssh_hostname_from_command_stdout(mut stdout: Vec<u8>) -> Option<String> {
    if stdout.pop() != Some(b'\n') {
        return None;
    }
    let hostname = String::from_utf8(stdout).ok()?;
    (!hostname.is_empty()).then_some(hostname)
}

#[cfg(unix)]
fn ssh_hostname_command(executable: &str) -> ProcessCommand {
    let mut command = ProcessCommand::new(executable);
    command.env_remove(RQ_AUTH_ENV);
    command
}

#[cfg(unix)]
fn ssh_local_hostname() -> Option<String> {
    for executable in ["/bin/hostname", "/usr/bin/hostname"] {
        let Ok(output) = ssh_hostname_command(executable).output() else {
            continue;
        };
        if output.status.success() {
            if let Some(hostname) = ssh_hostname_from_command_stdout(output.stdout) {
                return Some(hostname);
            }
        }
    }
    None
}

#[cfg(not(unix))]
fn ssh_local_hostname() -> Option<String> {
    env::var("COMPUTERNAME").ok()
}

fn ssh_proxy_jump_token(value: Option<&str>) -> Option<String> {
    let value = value.map(str::trim).unwrap_or_default();
    if value.is_empty() || value.eq_ignore_ascii_case("none") {
        return Some(String::new());
    }

    // OpenSSH expands %j to the hostname of the final ProxyJump hop. User,
    // port, URI syntax, and any preceding hops are deliberately excluded.
    let hop = value.rsplit(',').next()?.trim();
    let hop = hop.strip_prefix("ssh://").unwrap_or(hop);
    let host_and_port = hop.rsplit_once('@').map_or(hop, |(_, value)| value);
    if let Some(bracketed) = host_and_port.strip_prefix('[') {
        let closing = bracketed.find(']')?;
        let host = &bracketed[..closing];
        let suffix = &bracketed[closing + 1..];
        if host.is_empty()
            || !(suffix.is_empty()
                || suffix.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
                }))
        {
            return None;
        }
        return Some(host.to_string());
    }

    if host_and_port.matches(':').count() == 1
        && let Some((host, port)) = host_and_port.rsplit_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return Some(host.to_string());
    }
    (!host_and_port.is_empty()).then(|| host_and_port.to_string())
}

fn ssh_short_local_hostname(hostname: &str) -> Option<String> {
    hostname
        .split('.')
        .next()
        .filter(|hostname| !hostname.is_empty())
        .map(str::to_string)
}

#[cfg(not(unix))]
fn ssh_local_home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE").map(PathBuf::from).or_else(|| {
        match (env::var_os("HOMEDRIVE"), env::var_os("HOMEPATH")) {
            (Some(drive), Some(path)) => Some(PathBuf::from(drive).join(path)),
            _ => None,
        }
    })
}

#[derive(Clone, Copy)]
enum SshPathExpansion {
    Literal,
    TildeOnly,
    TildePercentDollar,
    SecurityKeyProvider,
}

fn expand_ssh_tilde(path: &str, home: &Path) -> Option<String> {
    let home = home.to_str()?;
    if path == "~" {
        return Some(home.to_string());
    }
    if let Some(home_relative) = path.strip_prefix("~/") {
        return Some(format!("{home}/{home_relative}"));
    }
    let Some(named_home) = path.strip_prefix('~') else {
        return Some(path.to_string());
    };
    let (name, relative) = named_home
        .split_once('/')
        .map_or((named_home, ""), |(name, relative)| (name, relative));
    let named_home = (!name.is_empty())
        .then_some(name)
        .and_then(ssh_named_user_home)?;
    let named_home = named_home.to_str()?;
    if relative.is_empty() {
        Some(named_home.to_string())
    } else {
        Some(format!("{named_home}/{relative}"))
    }
}

fn expand_ssh_file_path<F, T>(
    path: &str,
    environment: &F,
    home: &Path,
    token_value: &T,
    expansion: SshPathExpansion,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
    T: Fn(char) -> Option<String>,
{
    if matches!(expansion, SshPathExpansion::SecurityKeyProvider) {
        let Some(name) = path.strip_prefix('$') else {
            return Some(path.to_string());
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|character| character == '_' || character.is_ascii_alphanumeric())
        {
            return None;
        }
        return environment(name);
    }

    let path = match expansion {
        SshPathExpansion::TildeOnly | SshPathExpansion::TildePercentDollar => {
            expand_ssh_tilde(path, home)?
        }
        SshPathExpansion::Literal => path.to_string(),
        SshPathExpansion::SecurityKeyProvider => unreachable!("handled above"),
    };
    if matches!(
        expansion,
        SshPathExpansion::Literal | SshPathExpansion::TildeOnly
    ) {
        return Some(path);
    }

    // OpenSSH performs tilde expansion first, then scans the resulting text
    // once for percent and ${...} substitutions. Expansion results are
    // appended literally; they are never recursively rescanned for tokens.
    let mut expanded = String::with_capacity(path.len());
    let mut cursor = 0;
    while cursor < path.len() {
        if path[cursor..].starts_with("${") {
            let name_start = cursor + 2;
            let relative_end = path[name_start..].find('}')?;
            let end = name_start + relative_end;
            let name = &path[name_start..end];
            if name.is_empty() {
                return None;
            }
            expanded.push_str(&environment(name)?);
            cursor = end + 1;
            continue;
        }

        let character = path[cursor..].chars().next()?;
        cursor += character.len_utf8();
        if character == '%' {
            let token = path[cursor..].chars().next()?;
            cursor += token.len_utf8();
            match token {
                '%' => expanded.push('%'),
                'd' => expanded.push_str(home.to_str()?),
                token => expanded.push_str(&token_value(token)?),
            }
        } else {
            expanded.push(character);
        }
    }
    Some(expanded)
}

fn ssh_raw_path_token_value(token: char) -> Option<String> {
    // These are the common file-path tokens documented by ssh_config(5).
    // Raw options are followed by an exact `ssh -G` effective-config pass,
    // which resolves them to the values OpenSSH will actually use.
    matches!(
        token,
        'C' | 'h' | 'i' | 'j' | 'k' | 'L' | 'l' | 'n' | 'p' | 'r' | 'u'
    )
    .then(|| "__atp_ssh_token__".to_string())
}

fn ssh_path_targets_inherited_stdin_with_expansion<F, T>(
    path: &str,
    environment: &F,
    home: &Path,
    token_value: &T,
    expansion: SshPathExpansion,
) -> bool
where
    F: Fn(&str) -> Option<String>,
    T: Fn(char) -> Option<String>,
{
    #[cfg(windows)]
    let path = path.replace('\\', "/");
    #[cfg(not(windows))]
    let path = path.to_string();
    if path == "-" {
        return true;
    }

    let Some(path) = expand_ssh_file_path(&path, environment, home, token_value, expansion) else {
        return true;
    };

    let path = if path.starts_with('/') {
        path
    } else {
        match env::current_dir() {
            Ok(cwd) => {
                let Some(cwd) = cwd.to_str() else {
                    return true;
                };
                format!("{cwd}/{path}")
            }
            Err(_) => path,
        }
    };

    if ssh_path_lexically_targets_inherited_stdin(&path) {
        return true;
    }

    // Resolve aliases one component at a time and keep the unresolved suffix.
    // This catches both a final IdentityFile symlink and a parent-directory
    // alias such as `fd-dir -> /proc/self/fd` followed by `/0`.
    let mut candidate = PathBuf::from(&path);
    for _ in 0..32 {
        let components = candidate
            .components()
            .map(|component| component.as_os_str().to_owned())
            .collect::<Vec<_>>();
        let mut prefix = PathBuf::new();
        let mut replacement = None;
        for (index, component) in components.iter().enumerate() {
            prefix.push(component);
            let metadata = match std::fs::symlink_metadata(&prefix) {
                Ok(metadata) => metadata,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(_) => return true,
            };
            if !metadata.file_type().is_symlink() {
                continue;
            }
            let Ok(target) = std::fs::read_link(&prefix) else {
                return true;
            };
            let mut next = if target.is_absolute() {
                target
            } else {
                prefix
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .join(target)
            };
            for remaining in &components[index + 1..] {
                next.push(remaining);
            }
            replacement = Some(next);
            break;
        }

        let Some(next) = replacement else {
            return false;
        };
        candidate = next;
        let Some(candidate_text) = candidate.to_str() else {
            return true;
        };
        #[cfg(windows)]
        let candidate_text = candidate_text.replace('\\', "/");
        #[cfg(not(windows))]
        let candidate_text = candidate_text.to_string();
        if ssh_path_lexically_targets_inherited_stdin(&candidate_text) {
            return true;
        }
    }

    // A symlink chain beyond the platform's usual resolution limit cannot be
    // proven safe and would fail in OpenSSH as well.
    true
}

#[cfg(test)]
fn ssh_path_targets_inherited_stdin_with_env_and_home<F>(
    path: &str,
    environment: &F,
    home: &Path,
) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    ssh_path_targets_inherited_stdin_with_expansion(
        path,
        environment,
        home,
        &ssh_raw_path_token_value,
        SshPathExpansion::TildePercentDollar,
    )
}

fn ssh_path_targets_inherited_stdin_with_profile(path: &str, expansion: SshPathExpansion) -> bool {
    let Some(home) = ssh_local_home_dir() else {
        return true;
    };
    ssh_path_targets_inherited_stdin_with_expansion(
        path,
        &|name| env::var(name).ok(),
        &home,
        &ssh_raw_path_token_value,
        expansion,
    )
}

#[cfg(test)]
fn ssh_path_targets_inherited_stdin_with_env<F>(path: &str, environment: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let Some(home) = ssh_local_home_dir() else {
        return true;
    };
    ssh_path_targets_inherited_stdin_with_env_and_home(path, environment, &home)
}

#[cfg(test)]
fn ssh_path_targets_inherited_stdin(path: &str) -> bool {
    ssh_path_targets_inherited_stdin_with_env(path, &|name| env::var(name).ok())
}

fn ssh_path_lexically_targets_inherited_stdin(path: &str) -> bool {
    let absolute = path.starts_with('/');
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                let _ = components.pop();
            }
            component => components.push(component.to_ascii_lowercase()),
        }
    }
    if !absolute {
        return false;
    }
    matches!(
        components.as_slice(),
        [dev, stdin]
            if dev == "dev" && stdin == "stdin"
    ) || matches!(
        components.as_slice(),
        [dev, fd, zero]
            if dev == "dev" && fd == "fd" && zero == "0"
    ) || matches!(
        components.as_slice(),
        [proc, process, fd, zero]
            if proc == "proc"
                && matches!(process.as_str(), "self" | "thread-self" | "curproc")
                && fd == "fd"
                && zero == "0"
    )
}

fn ssh_sensitive_path_expansion(name: &str) -> SshPathExpansion {
    match name {
        "identityfile" | "certificatefile" | "userknownhostsfile" | "revokedhostkeys" => {
            SshPathExpansion::TildePercentDollar
        }
        "globalknownhostsfile" => SshPathExpansion::TildeOnly,
        "securitykeyprovider" => SshPathExpansion::SecurityKeyProvider,
        "pkcs11provider" | "xauthlocation" => SshPathExpansion::Literal,
        _ => SshPathExpansion::Literal,
    }
}

fn ssh_sensitive_path_value_conflicts_with_secret_stdin_with_expansion<F, T>(
    name: &str,
    value: &str,
    environment: &F,
    home: &Path,
    token_value: &T,
) -> bool
where
    F: Fn(&str) -> Option<String>,
    T: Fn(char) -> Option<String>,
{
    if name == "securitykeyprovider" && value.eq_ignore_ascii_case("internal") {
        return false;
    }
    let expansion = ssh_sensitive_path_expansion(name);
    ssh_path_targets_inherited_stdin_with_expansion(
        value,
        environment,
        home,
        token_value,
        expansion,
    ) || value.split_whitespace().any(|path| {
        ssh_path_targets_inherited_stdin_with_expansion(
            path,
            environment,
            home,
            token_value,
            expansion,
        )
    })
}

fn ssh_sensitive_path_value_conflicts_with_secret_stdin_with_env<F>(
    name: &str,
    value: &str,
    environment: &F,
) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let Some(home) = ssh_local_home_dir() else {
        return true;
    };
    ssh_sensitive_path_value_conflicts_with_secret_stdin_with_expansion(
        name,
        value,
        environment,
        &home,
        &ssh_raw_path_token_value,
    )
}

fn ssh_sensitive_path_value_conflicts_with_secret_stdin(name: &str, value: &str) -> bool {
    ssh_sensitive_path_value_conflicts_with_secret_stdin_with_env(name, value, &|name| {
        env::var(name).ok()
    })
}

fn ssh_assignment_conflicts_with_secret_stdin(assignment: &str) -> bool {
    let (name, raw_value) = assignment
        .split_once('=')
        .or_else(|| assignment.split_once(char::is_whitespace))
        .unwrap_or((assignment, ""));
    let name = name.trim().to_ascii_lowercase();
    let contains_hash = raw_value.contains('#');
    let mut tokens = raw_value.split_whitespace();
    let value = tokens.next().unwrap_or_default().to_ascii_lowercase();
    let has_extra_tokens = tokens.next().is_some();
    match name.as_str() {
        "batchmode" => contains_hash || has_extra_tokens || value != "yes",
        "controlmaster" | "controlpersist" => contains_hash || has_extra_tokens || value != "no",
        "controlpath" => contains_hash || has_extra_tokens || value != "none",
        "forwardx11"
        | "permitlocalcommand"
        | "requesttty"
        | "stdinnull"
        | "forkafterauthentication" => contains_hash || has_extra_tokens || value != "no",
        "sessiontype" => contains_hash || has_extra_tokens || value != "default",
        "localcommand" | "remotecommand" => contains_hash || has_extra_tokens || value != "none",
        "proxycommand" => raw_value.trim() == "-",
        "include" => true,
        "identityfile"
        | "certificatefile"
        | "userknownhostsfile"
        | "globalknownhostsfile"
        | "revokedhostkeys"
        | "pkcs11provider"
        | "securitykeyprovider"
        | "xauthlocation" => {
            ssh_sensitive_path_value_conflicts_with_secret_stdin(&name, raw_value.trim())
        }
        _ => false,
    }
}

fn validate_ssh_secret_stdin_options(ssh_options: &[String]) -> Result<(), String> {
    #[derive(Clone, Copy)]
    enum PendingValue {
        Generic,
        Assignment,
        SensitiveFile(SshPathExpansion),
    }

    let mut pending = None;
    for option in ssh_options {
        let trimmed = option.trim();
        if trimmed != option {
            return Err(format!(
                "--ssh-option {option:?} has ambiguous leading or trailing whitespace"
            ));
        }
        if let Some(expected) = pending.take() {
            let conflicts = match expected {
                PendingValue::Generic => false,
                PendingValue::Assignment => ssh_assignment_conflicts_with_secret_stdin(trimmed),
                PendingValue::SensitiveFile(expansion) => {
                    ssh_path_targets_inherited_stdin_with_profile(trimmed, expansion)
                }
            };
            if conflicts {
                return Err(format!(
                    "--ssh-option {trimmed:?} conflicts with protected SSH stdin delivery"
                ));
            }
            continue;
        }

        let Some(cluster) = trimmed.strip_prefix('-') else {
            return Err(format!(
                "--ssh-option {trimmed:?} is an unexpected positional SSH argument"
            ));
        };
        if cluster.is_empty() || cluster.starts_with('-') {
            return Err(format!(
                "--ssh-option {trimmed:?} cannot precede protected SSH stdin delivery"
            ));
        }

        let first = cluster.chars().next().expect("non-empty SSH option");
        if first == 'o' {
            let assignment = cluster[1..].trim_start_matches('=').trim();
            if assignment.is_empty() {
                pending = Some(PendingValue::Assignment);
            } else if ssh_assignment_conflicts_with_secret_stdin(assignment) {
                return Err(format!(
                    "--ssh-option {assignment:?} conflicts with protected SSH stdin delivery"
                ));
            }
            continue;
        }

        // An alternate config can read fd 0 through Include before `ssh -G`
        // and the real child see the same bytes. Secret-bearing sessions keep
        // the normal trusted user/system config, but reject raw `-F` entirely.
        if first == 'F' {
            return Err(format!(
                "--ssh-option {trimmed:?} cannot select an alternate config for protected SSH stdin delivery"
            ));
        }
        if first == 'S' {
            return Err(format!(
                "--ssh-option {trimmed:?} cannot select a multiplex control socket for protected SSH stdin delivery"
            ));
        }
        if matches!(first, 'E' | 'i' | 'I') {
            let expansion = match first {
                'i' => SshPathExpansion::TildePercentDollar,
                'E' | 'I' => SshPathExpansion::Literal,
                _ => unreachable!("matched sensitive SSH file option"),
            };
            let sensitive_file = &cluster[1..];
            if sensitive_file.is_empty() {
                pending = Some(PendingValue::SensitiveFile(expansion));
            } else if ssh_path_targets_inherited_stdin_with_profile(sensitive_file, expansion) {
                return Err(format!(
                    "--ssh-option {trimmed:?} reads the protected SSH stdin channel as a local SSH input"
                ));
            }
            continue;
        }

        // Keep secret-bearing raw options structurally unambiguous: options
        // that consume values may use an attached value or the next argv word;
        // no-argument options may cluster only with other safe flags.
        const TAKES_ARGUMENT: &str = "BbcDEeFIiJLlmPpRSWw";
        if matches!(first, 'W' | 'O' | 'Q') {
            return Err(format!(
                "--ssh-option {trimmed:?} replaces the remote ATP session"
            ));
        }
        if TAKES_ARGUMENT.contains(first) {
            if cluster.len() == 1 {
                pending = Some(PendingValue::Generic);
            }
            continue;
        }
        const SAFE_FLAGS: &str = "46AaCgKkqTvxy";
        if !cluster.chars().all(|flag| SAFE_FLAGS.contains(flag)) {
            return Err(format!(
                "--ssh-option {trimmed:?} conflicts with protected SSH stdin delivery"
            ));
        }
    }
    if pending.is_some() {
        return Err("--ssh-option is missing its required value".to_string());
    }
    Ok(())
}

/// Anonymous files keep short-lived preflights bounded even if a local SSH
/// configuration helper inherits its output handles and outlives the child.
fn capture_ssh_preflight_output(
    command: &mut ProcessCommand,
    label: &str,
) -> Result<(fs::File, fs::File), String> {
    let stdout =
        tempfile::tempfile().map_err(|error| format!("create {label} stdout capture: {error}"))?;
    let stderr =
        tempfile::tempfile().map_err(|error| format!("create {label} stderr capture: {error}"))?;
    let child_stdout = stdout
        .try_clone()
        .map_err(|error| format!("clone {label} stdout capture: {error}"))?;
    let child_stderr = stderr
        .try_clone()
        .map_err(|error| format!("clone {label} stderr capture: {error}"))?;
    command
        .stdout(Stdio::from(child_stdout))
        .stderr(Stdio::from(child_stderr));
    Ok((stdout, stderr))
}

/// Read a finite raw-byte snapshot without depending on inherited pipe EOF.
fn read_ssh_preflight_output(mut file: fs::File, label: &str) -> Result<Vec<u8>, String> {
    std::io::Seek::rewind(&mut file).map_err(|error| format!("rewind {label} capture: {error}"))?;
    let mut bytes = Vec::new();
    file.take(SSH_PREFLIGHT_MAX_OUTPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {label} capture: {error}"))?;
    if bytes.len() as u64 > SSH_PREFLIGHT_MAX_OUTPUT_BYTES {
        return Err(format!("{label} exceeds the output limit"));
    }
    Ok(bytes)
}

/// Reject host-specific SSH configuration that would detach, discard, or
/// divert the protected stdin channel. The effective-config probe runs before
/// the secret-bearing child is spawned. Its stdin receives only a public,
/// additive config canary so an `Include` that reads fd 0 is detectable; the
/// key itself never enters this probe through argv, the environment, or stdin.
fn preflight_ssh_secret_stdin(
    ssh_options: &[String],
    ssh_host: &str,
    remote_command: &str,
    key: Option<&AuthKey>,
) -> Result<(), String> {
    if key.is_none() {
        return Ok(());
    }
    validate_ssh_secret_stdin_options(ssh_options)?;

    let mut command = ssh_options_command(ssh_options);
    // `-G` is kept after the exact user options and final imperative `-T`, but
    // before the destination as required by ssh's option grammar. Supplying the
    // exact eventual command after the destination is essential: otherwise
    // `Match command` and `Match sessiontype` could hide a stdin-diverting rule
    // from the probe. No connection is opened and the secret is never supplied.
    let (stdout, stderr) = capture_ssh_preflight_output(&mut command, "effective SSH config")?;
    command
        .arg("-T")
        .arg("-x")
        .arg("-S")
        .arg("none")
        .arg("-G")
        .arg("--")
        .arg(ssh_host)
        .arg(remote_command)
        .stdin(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("inspect effective SSH config for {ssh_host}: {error}"))?;
    let canary = format!("IdentityFile {SSH_STDIN_CONFIG_CANARY_PATH}\n");
    let Some(mut stdin) = child.stdin.take() else {
        terminate_and_reap(&mut child);
        return Err("effective SSH config probe stdin pipe is unavailable".to_string());
    };
    let write_result = stdin.write_all(canary.as_bytes());
    drop(stdin);
    let status = wait_child_timeout(
        &mut child,
        SSH_CONFIG_INSPECTION_TIMEOUT,
        &format!("effective SSH config on {ssh_host}"),
    )?;
    let stdout = read_ssh_preflight_output(stdout, "effective SSH config stdout")?;
    let stderr = read_ssh_preflight_output(stderr, "effective SSH config stderr")?;
    if let Err(error) = write_result
        && error.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!(
            "write effective SSH config canary for {ssh_host}: {error}"
        ));
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        return Err(format!(
            "inspect effective SSH config for {ssh_host} failed ({}); stderr: {}",
            status,
            last_log_lines(&stderr, 8),
        ));
    }
    let stdout = String::from_utf8(stdout).map_err(|_| {
        format!(
            "effective SSH config for {ssh_host} is not valid UTF-8; refusing lossy path checks"
        )
    })?;
    validate_ssh_secret_stdin_effective_config(&stdout, ssh_host)
}

fn ssh_effective_config_entry(line: &str) -> Option<(&str, &str)> {
    let split_at = line.find(char::is_whitespace)?;
    let delimiter = line[split_at..].chars().next()?;
    let value_start = split_at + delimiter.len_utf8();
    Some((&line[..split_at], &line[value_start..]))
}

fn ssh_effective_config_value<'a>(effective_config: &'a str, wanted: &str) -> Option<&'a str> {
    effective_config.lines().find_map(|line| {
        let (name, value) = ssh_effective_config_entry(line)?;
        name.eq_ignore_ascii_case(wanted).then_some(value)
    })
}

fn validate_ssh_secret_stdin_effective_config(
    effective_config: &str,
    ssh_host: &str,
) -> Result<(), String> {
    if effective_config.lines().any(|line| line.trim() != line) {
        return Err(format!(
            "effective SSH config for {ssh_host} contains ambiguous leading or trailing whitespace"
        ));
    }
    let original_host = ssh_host.rsplit_once('@').map_or(ssh_host, |(_, host)| host);
    let hostname =
        ssh_effective_config_value(effective_config, "hostname").unwrap_or(original_host);
    let port = ssh_effective_config_value(effective_config, "port").unwrap_or("22");
    let remote_user = ssh_effective_config_value(effective_config, "user");
    let proxy_jump =
        ssh_proxy_jump_token(ssh_effective_config_value(effective_config, "proxyjump"));
    let host_key_alias = ssh_effective_config_value(effective_config, "hostkeyalias")
        .filter(|value| !value.eq_ignore_ascii_case("none"))
        .unwrap_or(original_host);
    #[cfg(unix)]
    let local_user_id = Some(nix::unistd::getuid().as_raw().to_string());
    #[cfg(not(unix))]
    let local_user_id: Option<String> = None;
    let local_user = ssh_local_user_name();
    let local_hostname = ssh_local_hostname();
    let connection_hash = local_hostname.as_ref().and_then(|local_hostname| {
        remote_user
            .zip(proxy_jump.as_deref())
            .map(|(remote_user, proxy_jump)| {
                use sha1::Digest as _;

                let input = format!("{local_hostname}{hostname}{port}{remote_user}{proxy_jump}");
                hex::encode(sha1::Sha1::digest(input.as_bytes()))
            })
    });
    let short_local_hostname = local_hostname.as_deref().and_then(ssh_short_local_hostname);
    let token_value = |token| match token {
        'C' => connection_hash.clone(),
        'h' => Some(hostname.to_string()),
        'i' => local_user_id.clone(),
        'j' => proxy_jump.clone(),
        'k' => Some(host_key_alias.to_string()),
        'L' => short_local_hostname.clone(),
        'l' => local_hostname.clone(),
        'n' => Some(original_host.to_string()),
        'p' => Some(port.to_string()),
        'r' => remote_user.map(str::to_string),
        'u' => local_user.clone(),
        _ => None,
    };
    let local_home = ssh_local_home_dir();
    let environment = |name: &str| env::var(name).ok();

    for line in effective_config.lines() {
        let Some((name, value)) = ssh_effective_config_entry(line) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        let keyword_value = value.to_ascii_lowercase();
        let safe = match name.as_str() {
            "batchmode" => keyword_value == "yes" || keyword_value == "true",
            "controlmaster" | "controlpersist" => keyword_value == "no" || keyword_value == "false",
            "controlpath" => keyword_value == "none",
            "forwardx11" => keyword_value == "no" || keyword_value == "false",
            "permitlocalcommand" => keyword_value == "no" || keyword_value == "false",
            "requesttty" | "stdinnull" | "forkafterauthentication" => {
                keyword_value == "no" || keyword_value == "false"
            }
            "sessiontype" => keyword_value == "default",
            "localcommand" | "remotecommand" => keyword_value == "none",
            "proxycommand" => keyword_value != "-",
            "identityfile"
            | "certificatefile"
            | "userknownhostsfile"
            | "globalknownhostsfile"
            | "revokedhostkeys"
            | "pkcs11provider"
            | "securitykeyprovider"
            | "xauthlocation" => {
                let references_canary = value.eq_ignore_ascii_case(SSH_STDIN_CONFIG_CANARY_PATH)
                    || value
                        .split_whitespace()
                        .any(|path| path.eq_ignore_ascii_case(SSH_STDIN_CONFIG_CANARY_PATH));
                let path_is_safe = local_home.as_deref().is_some_and(|home| {
                    !ssh_sensitive_path_value_conflicts_with_secret_stdin_with_expansion(
                        &name,
                        value,
                        &environment,
                        home,
                        &token_value,
                    )
                });
                !references_canary && path_is_safe
            }
            _ => true,
        };
        if !safe {
            return Err(format!(
                "effective SSH config for {ssh_host} sets {name}={value:?}, which conflicts with protected SSH stdin delivery"
            ));
        }
    }
    Ok(())
}

/// Attach a remote ATP command without ever formatting the secret as text.
/// The only public protocol marker is a hidden flag telling ATP to read one
/// bounded key line directly from its inherited stdin.
fn configure_remote_command(
    command: &mut ProcessCommand,
    ssh_options: &[String],
    remote_shell: RemoteShell,
    argv: &[String],
    key: Option<&AuthKey>,
) -> Result<String, String> {
    if key.is_some() {
        validate_ssh_secret_stdin_options(ssh_options)?;
    }
    let mut argv = argv.to_vec();
    if key.is_some() {
        argv.push("--rq-auth-key-stdin".to_string());
    }
    let remote_command = remote_shell_command(remote_shell, &argv)?;
    command.arg(&remote_command);
    command.stdin(if key.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    Ok(remote_command)
}

/// Deliver one validated RQ key to a freshly spawned SSH child and close the
/// pipe immediately. Any setup/write failure terminates and reaps the child;
/// error text is deliberately derived only from public context and I/O state.
fn write_remote_secret_stdin(
    child: &mut Child,
    key: Option<&AuthKey>,
    context: &str,
) -> Result<(), String> {
    let Some(key) = key else {
        return Ok(());
    };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = [0u8; AUTH_KEY_SIZE * 2 + 1];
    for (index, byte) in key.as_bytes().iter().copied().enumerate() {
        encoded[index * 2] = HEX[usize::from(byte >> 4)];
        encoded[index * 2 + 1] = HEX[usize::from(byte & 0x0f)];
    }
    encoded[AUTH_KEY_SIZE * 2] = b'\n';

    let result = match child.stdin.take() {
        Some(mut stdin) => stdin
            .write_all(&encoded)
            .and_then(|()| stdin.flush())
            .map_err(|error| format!("{context}: write SSH secret stdin: {error}")),
        None => Err(format!("{context}: SSH secret stdin is unavailable")),
    };
    encoded.zeroize();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn resolve_remote_shell(
    requested: RemoteShell,
    ssh_options: &[String],
    ssh_host: &str,
) -> Result<RemoteShell, String> {
    if requested != RemoteShell::Auto {
        return Ok(requested);
    }
    let probe_argv = [
        "cmd.exe".to_string(),
        "/d".to_string(),
        "/s".to_string(),
        "/c".to_string(),
        "echo ATP_WINDOWS_POWERSHELL".to_string(),
    ];
    let probe = powershell_encoded_command(&probe_argv)?;
    let mut command = ssh_base_command(ssh_options, ssh_host);
    command
        .arg(probe)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let output = command
        .output()
        .map_err(|error| format!("probe remote shell on {ssh_host}: {error}"))?;
    if output.status.code() == Some(255) {
        return Err(format!(
            "probe remote shell on {ssh_host} failed: ssh exited with status {}",
            output.status
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success()
        && stdout
            .lines()
            .any(|line| line.trim() == "ATP_WINDOWS_POWERSHELL")
    {
        Ok(RemoteShell::Powershell)
    } else {
        Ok(RemoteShell::Posix)
    }
}

fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let mut out = String::from("'");
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn ssh_host_without_user(ssh_host: &str) -> &str {
    ssh_host.rsplit_once('@').map_or(ssh_host, |(_, host)| host)
}

fn socket_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn last_log_lines(log: &str, count: usize) -> String {
    let lines: Vec<&str> = log.lines().collect();
    lines
        .iter()
        .skip(lines.len().saturating_sub(count))
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(any())]
mod unused_delta_sidecar_draft {
    use super::*;

    #[derive(Debug)]
    enum DeltaSshSend {
        AlreadyInSync(serde_json::Value),
        Package {
            package_root: PathBuf,
            plan: DeltaResyncPlan,
        },
    }

    #[cfg(any())]
    mod unused_cli_delta_package_v2 {
        use super::*;

        #[derive(Debug)]
        struct DeltaMaterial {
            root_name: String,
            is_directory: bool,
            entries: Vec<DeltaPackageEntry>,
            manifest: PersistentChunkManifest,
            store: DeltaChunkStore,
        }

        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct DeltaPackageEntry {
            rel_path: String,
            size_bytes: u64,
        }

        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct DeltaPackageChunk {
            index: u32,
            content_id_hex: String,
            size_bytes: u64,
            file_name: String,
        }

        #[derive(Debug, Serialize, Deserialize)]
        struct DeltaPackage {
            schema: String,
            target_root_name: String,
            target_is_directory: bool,
            target_manifest_hex: String,
            entries: Vec<DeltaPackageEntry>,
            chunks: Vec<DeltaPackageChunk>,
        }

        #[derive(Debug, Serialize, Deserialize)]
        struct DeltaState {
            schema: String,
            root_name: String,
            is_directory: bool,
            manifest_hex: String,
            updated_unix_secs: u64,
        }

        fn prepare_delta_ssh_send(
            args: &SendArgs,
            remote: &RemoteTarget,
        ) -> Result<Option<DeltaSshSend>, String> {
            let source = build_delta_material_from_path(&args.source)?;
            let Some(state) = read_remote_delta_state(args, remote)? else {
                return Ok(None);
            };
            if state.schema != DELTA_STATE_SCHEMA
                || state.root_name != source.root_name
                || state.is_directory != source.is_directory
            {
                return Ok(None);
            }

            let receiver_manifest = PersistentChunkManifest::from_canonical_bytes(&decode_hex(
                &state.manifest_hex,
                "remote delta manifest",
            )?)
            .map_err(|err| format!("decode remote delta manifest: {err}"))?;
            let receiver_coverage = ReceiverCasCoverage::from_manifest(&receiver_manifest);
            let plan = plan_incremental_resync_with_receiver_coverage(
                &source.manifest,
                Some(&receiver_manifest),
                &receiver_coverage,
            );

            match plan.mode {
                DeltaResyncMode::AlreadyInSync => {
                    Ok(Some(DeltaSshSend::AlreadyInSync(serde_json::json!({
                        "event": "atp_send",
                        "transport": args.transport.cli_arg(),
                        "delta_mode": "already_in_sync",
                        "committed": true,
                        "bytes_sent": 0,
                        "files": source.entries.len(),
                        "merkle_root": source.manifest.merkle_root.to_hex(),
                        "peer": remote.ssh_host,
                    }))))
                }
                DeltaResyncMode::DeltaChunks => {
                    let package_root = write_delta_package(&source, &plan)?;
                    Ok(Some(DeltaSshSend::Package { package_root, plan }))
                }
                DeltaResyncMode::FullObjectFallback => Ok(None),
            }
        }

        fn read_remote_delta_state(
            args: &SendArgs,
            remote: &RemoteTarget,
        ) -> Result<Option<DeltaState>, String> {
            let state_path = Path::new(&remote.remote_path)
                .join(DELTA_STATE_DIR)
                .join(DELTA_STATE_FILE);
            let mut command = ssh_command(args, &remote.ssh_host);
            command.arg(format!(
                "cat {}",
                shell_quote(&state_path.display().to_string())
            ));
            let output = command
                .output()
                .map_err(|err| format!("read remote delta state: {err}"))?;
            if !output.status.success() {
                return Ok(None);
            }
            serde_json::from_slice(&output.stdout)
                .map(Some)
                .map_err(|err| format!("parse remote delta state: {err}"))
        }

        fn build_delta_material_from_path(root: &Path) -> Result<DeltaMaterial, String> {
            let root_name = root.file_name().map_or_else(
                || "transfer".to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            let metadata = fs::metadata(root)
                .map_err(|err| format!("stat delta source {}: {err}", root.display()))?;
            let is_directory = metadata.is_dir();
            let mut files = Vec::new();
            if metadata.is_file() {
                files.push((root_name.clone(), root.to_path_buf()));
            } else if is_directory {
                collect_delta_files(root, root, &mut files)?;
            } else {
                return Err(format!(
                    "delta source {} is not a regular file or directory",
                    root.display()
                ));
            }
            files.sort_by(|left, right| left.0.cmp(&right.0));

            let mut store = DeltaChunkStore::new();
            let mut chunks = Vec::new();
            let mut entries = Vec::new();
            let mut stream_offset = 0u64;
            for (rel_path, path) in files {
                let mut file = fs::File::open(&path)
                    .map_err(|err| format!("open delta source {}: {err}", path.display()))?;
                let mut entry_size = 0u64;
                let mut buf = vec![0u8; DELTA_TREE_OBJECT_MAX_CHUNK_BYTES];
                loop {
                    let n = file
                        .read(&mut buf)
                        .map_err(|err| format!("read delta source {}: {err}", path.display()))?;
                    if n == 0 {
                        break;
                    }
                    let insert = store
                        .insert(&buf[..n])
                        .map_err(|err| format!("store delta chunk: {err}"))?;
                    let index = u32::try_from(chunks.len())
                        .map_err(|_| "delta manifest chunk count exceeds u32::MAX".to_string())?;
                    let size_bytes = u64::try_from(n)
                        .map_err(|_| "delta chunk length exceeds u64::MAX".to_string())?;
                    chunks.push(CasChunkRef {
                        index,
                        byte_offset: stream_offset,
                        size_bytes,
                        content_id: insert.content_id,
                    });
                    entry_size = entry_size.saturating_add(size_bytes);
                    stream_offset = stream_offset.saturating_add(size_bytes);
                }
                entries.push(DeltaPackageEntry {
                    rel_path,
                    size_bytes: entry_size,
                });
            }

            let manifest = PersistentChunkManifest::new(root_name.clone(), chunks)
                .map_err(|err| format!("build delta manifest: {err}"))?;
            Ok(DeltaMaterial {
                root_name,
                is_directory,
                entries,
                manifest,
                store,
            })
        }

        fn collect_delta_files(
            root: &Path,
            dir: &Path,
            files: &mut Vec<(String, PathBuf)>,
        ) -> Result<(), String> {
            let mut entries = fs::read_dir(dir)
                .map_err(|err| format!("read delta directory {}: {err}", dir.display()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| format!("read delta directory entry: {err}"))?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|err| format!("stat delta entry {}: {err}", path.display()))?;
                if file_type.is_dir() {
                    collect_delta_files(root, &path, files)?;
                } else if file_type.is_file() {
                    let rel_path = path
                        .strip_prefix(root)
                        .map_err(|err| format!("strip delta root {}: {err}", path.display()))?
                        .components()
                        .map(|component| component.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    files.push((rel_path, path));
                }
            }
            Ok(())
        }

        fn write_delta_package(
            source: &DeltaMaterial,
            plan: &DeltaResyncPlan,
        ) -> Result<PathBuf, String> {
            let package_root = env::temp_dir().join(format!(
                "{DELTA_PACKAGE_PREFIX}{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|err| format!("system clock before unix epoch: {err}"))?
                    .as_nanos()
            ));
            let chunk_dir = package_root.join(DELTA_CHUNK_DIR);
            fs::create_dir_all(&chunk_dir)
                .map_err(|err| format!("create delta package {}: {err}", chunk_dir.display()))?;

            let mut chunk_records = Vec::new();
            for chunk in &plan.missing_chunks {
                let bytes = source.store.get(&chunk.content_id).ok_or_else(|| {
                    format!("delta chunk {} missing from sender CAS", chunk.content_id)
                })?;
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != chunk.size_bytes {
                    return Err(format!(
                        "delta chunk {} size mismatch before packaging",
                        chunk.content_id
                    ));
                }
                let file_name = delta_chunk_file_name(&chunk.content_id, chunk.size_bytes);
                let path = chunk_dir.join(&file_name);
                fs::File::create(&path)
                    .and_then(|mut file| file.write_all(bytes))
                    .map_err(|err| format!("write delta chunk {}: {err}", path.display()))?;
                chunk_records.push(DeltaPackageChunk {
                    index: chunk.index,
                    content_id_hex: chunk.content_id.to_hex(),
                    size_bytes: chunk.size_bytes,
                    file_name,
                });
            }

            let package = DeltaPackage {
                schema: DELTA_PACKAGE_SCHEMA.to_string(),
                target_root_name: source.root_name.clone(),
                target_is_directory: source.is_directory,
                target_manifest_hex: hex::encode(source.manifest.to_canonical_bytes()),
                entries: source.entries.clone(),
                chunks: chunk_records,
            };
            let package_json = serde_json::to_vec_pretty(&package)
                .map_err(|err| format!("encode delta package: {err}"))?;
            fs::write(package_root.join(DELTA_PACKAGE_FILE), package_json)
                .map_err(|err| format!("write delta package manifest: {err}"))?;
            Ok(package_root)
        }

        fn maybe_apply_delta_after_receive(
            dest: &Path,
            report: &ReceiveReport,
        ) -> Result<(), String> {
            for path in &report.committed_paths {
                if path
                    .file_name()
                    .is_some_and(|name| name == DELTA_PACKAGE_FILE)
                {
                    apply_delta_package(dest, path)?;
                    return Ok(());
                }
            }
            refresh_delta_state_from_report(dest, report)
        }

        fn apply_delta_package(dest: &Path, package_manifest_path: &Path) -> Result<(), String> {
            let package_root = package_manifest_path
                .parent()
                .ok_or_else(|| "delta package manifest has no parent directory".to_string())?;
            let package: DeltaPackage = serde_json::from_slice(
                &fs::read(package_manifest_path)
                    .map_err(|err| format!("read delta package manifest: {err}"))?,
            )
            .map_err(|err| format!("parse delta package manifest: {err}"))?;
            if package.schema != DELTA_PACKAGE_SCHEMA {
                return Err(format!(
                    "unsupported delta package schema: {}",
                    package.schema
                ));
            }

            let target_manifest = PersistentChunkManifest::from_canonical_bytes(&decode_hex(
                &package.target_manifest_hex,
                "delta package target manifest",
            )?)
            .map_err(|err| format!("decode delta package target manifest: {err}"))?;

            let target_root = dest.join(&package.target_root_name);
            let prior_store = if target_root.exists() {
                build_delta_material_from_path(&target_root)
                    .map(|material| material.store)
                    .unwrap_or_else(|_| DeltaChunkStore::new())
            } else {
                DeltaChunkStore::new()
            };
            let mut decoded = BTreeMap::<ContentId, Vec<u8>>::new();
            for chunk in &package.chunks {
                let bytes = fs::read(package_root.join(DELTA_CHUNK_DIR).join(&chunk.file_name))
                    .map_err(|err| {
                        format!("read delta package chunk {}: {err}", chunk.file_name)
                    })?;
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != chunk.size_bytes {
                    return Err(format!(
                        "delta package chunk {} size mismatch",
                        chunk.file_name
                    ));
                }
                let content_id = ContentId::from_bytes(&bytes);
                if content_id.to_hex() != chunk.content_id_hex {
                    return Err(format!(
                        "delta package chunk {} hash mismatch",
                        chunk.file_name
                    ));
                }
                decoded.insert(content_id, bytes);
            }

            let rebuilt =
                rebuild_delta_files(&target_manifest, &prior_store, &decoded, &package.entries)?;
            for (entry, bytes) in package.entries.iter().zip(rebuilt) {
                let out_path = if package.target_is_directory {
                    target_root.join(&entry.rel_path)
                } else {
                    target_root.clone()
                };
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent).map_err(|err| {
                        format!("create delta output {}: {err}", parent.display())
                    })?;
                }
                fs::write(&out_path, bytes)
                    .map_err(|err| format!("write delta output {}: {err}", out_path.display()))?;
            }

            write_delta_state(
                dest,
                &DeltaMaterial {
                    root_name: package.target_root_name,
                    is_directory: package.target_is_directory,
                    entries: package.entries,
                    manifest: target_manifest,
                    store: prior_store,
                },
            )
        }

        fn rebuild_delta_files(
            manifest: &PersistentChunkManifest,
            receiver_store: &DeltaChunkStore,
            decoded: &BTreeMap<ContentId, Vec<u8>>,
            entries: &[DeltaPackageEntry],
        ) -> Result<Vec<Vec<u8>>, String> {
            let mut files = Vec::with_capacity(entries.len());
            let mut chunk_index = 0usize;
            let mut chunk_offset = 0usize;
            for entry in entries {
                let mut remaining = entry.size_bytes;
                let mut out = Vec::with_capacity(usize::try_from(entry.size_bytes).unwrap_or(0));
                while remaining > 0 {
                    let chunk = manifest
                        .chunks
                        .get(chunk_index)
                        .ok_or_else(|| "delta package manifest ended before entries".to_string())?;
                    let bytes = receiver_store
                        .get(&chunk.content_id)
                        .or_else(|| decoded.get(&chunk.content_id).map(Vec::as_slice))
                        .ok_or_else(|| {
                            format!("delta package missing chunk {}", chunk.content_id)
                        })?;
                    let available = bytes.len().saturating_sub(chunk_offset);
                    let take = available.min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    if take == 0 {
                        return Err("delta package encountered empty chunk slice".to_string());
                    }
                    out.extend_from_slice(&bytes[chunk_offset..chunk_offset + take]);
                    remaining -= u64::try_from(take).unwrap_or(remaining);
                    chunk_offset += take;
                    if chunk_offset == bytes.len() {
                        chunk_index += 1;
                        chunk_offset = 0;
                    }
                }
                files.push(out);
            }
            Ok(files)
        }

        fn refresh_delta_state_from_report(
            dest: &Path,
            report: &ReceiveReport,
        ) -> Result<(), String> {
            let mut roots = BTreeMap::<String, usize>::new();
            for path in &report.committed_paths {
                let Ok(rel) = path.strip_prefix(dest) else {
                    continue;
                };
                if let Some(first) = rel.components().next() {
                    let root = first.as_os_str().to_string_lossy().into_owned();
                    *roots.entry(root).or_insert(0) += 1;
                }
            }
            let Some((root_name, _)) = roots.into_iter().next() else {
                return Ok(());
            };
            let root_path = dest.join(root_name);
            if !root_path.exists() {
                return Ok(());
            }
            let material = build_delta_material_from_path(&root_path)?;
            write_delta_state(dest, &material)
        }

        fn write_delta_state(dest: &Path, material: &DeltaMaterial) -> Result<(), String> {
            let state_dir = dest.join(DELTA_STATE_DIR);
            fs::create_dir_all(&state_dir)
                .map_err(|err| format!("create delta state dir {}: {err}", state_dir.display()))?;
            let state = DeltaState {
                schema: DELTA_STATE_SCHEMA.to_string(),
                root_name: material.root_name.clone(),
                is_directory: material.is_directory,
                manifest_hex: hex::encode(material.manifest.to_canonical_bytes()),
                updated_unix_secs: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|err| format!("system clock before unix epoch: {err}"))?
                    .as_secs(),
            };
            let bytes = serde_json::to_vec_pretty(&state)
                .map_err(|err| format!("encode delta state: {err}"))?;
            fs::write(state_dir.join(DELTA_STATE_FILE), bytes)
                .map_err(|err| format!("write delta state: {err}"))
        }

        fn delta_chunk_file_name(content_id: &ContentId, size_bytes: u64) -> String {
            format!("{}-{size_bytes:016x}.chunk", content_id.to_hex())
        }

        fn decode_hex(raw: &str, label: &str) -> Result<Vec<u8>, String> {
            hex::decode(raw).map_err(|err| format!("decode {label} hex: {err}"))
        }
    }
}

async fn preflight_receive_destination(dest: &Path, operation: &str) -> Result<(), String> {
    let mut ancestors = dest
        .ancestors()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    ancestors.reverse();
    for ancestor in ancestors {
        match path_is_link_or_reparse(&ancestor).await {
            Ok(true) => {
                return Err(format!(
                    "refusing to {operation} through symlink or reparse-point prefix {}",
                    ancestor.display()
                ));
            }
            Ok(false) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "inspect receive destination prefix {} before {operation}: {err}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

async fn create_receive_destination(dest: &Path) -> Result<(), String> {
    preflight_receive_destination(dest, "create receive destination").await?;
    asupersync::fs::create_dir_all(dest)
        .await
        .map_err(|error| format!("create dest {}: {error}", dest.display()))?;
    preflight_receive_destination(dest, "use receive destination").await
}

fn run_recv(mut args: RecvArgs, persistent: bool) -> Result<(), String> {
    args.no_delta |= args.delta == Delta::Off;
    validate_rq_control_options(
        args.transport,
        args.rq_authenticated_control,
        args.rq_delta_chunks,
        args.rq_cdc_delta,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
    )?;
    validate_quic_delta_chunks_options(
        args.transport,
        args.quic_delta_chunks,
        args.quic_cdc_delta,
        args.quic_tree_delta,
        args.quic_resume,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
        Compress::Off,
    )?;
    validate_resume_option(
        args.resume,
        args.transport,
        args.no_delta,
        args.rq_allow_unauthenticated_lab,
        Compress::Off,
    )?;
    validate_transport_metadata_options(
        args.transport,
        args.preserve_xattrs,
        args.allow_special_files,
    )?;
    validate_receiver_sparse_platform(args.sparse_files)?;
    if args.allow_unauthenticated_delta_sidecar {
        return Err(
            "--allow-unauthenticated-delta-sidecar was removed; RQ delta negotiation is authenticated on the existing control stream"
                .to_string(),
        );
    }
    if args.transport == Transport::Auto {
        return Err(
            "atp recv/serve --transport auto is sender-only; choose tcp, rq, or quic".to_string(),
        );
    }
    validate_plaintext_tcp(
        args.transport,
        &[args.listen],
        args.allow_plaintext,
        "listening on",
    )?;
    if args.rq_auth_key_stdin && !matches!(args.transport, Transport::Rq | Transport::Quic) {
        return Err("--rq-auth-key-stdin is valid only with --transport rq or quic".to_string());
    }
    let mut rq_auth = if args.transport == Transport::Rq || args.rq_auth_key_stdin {
        let stdin = std::io::stdin();
        Some(resolve_rq_auth_choice_with_stdin(
            args.rq_auth_key_hex.take().map(SecretString::from_string),
            args.rq_allow_unauthenticated_lab,
            args.rq_auth_key_stdin,
            &mut stdin.lock(),
        )?)
    } else {
        None
    };
    let one_shot = args.once && !persistent;
    if args.transport == Transport::Quic && !one_shot && args.listen.port() == 0 {
        return Err(
            "persistent QUIC serve requires a fixed non-zero --listen port; port 0 would change after each transfer"
                .to_string(),
        );
    }
    let (stop, _signals) = AtpServeStop::for_receive(one_shot)?;
    let runtime = build_runtime(args.workers)?;
    let dest = args.dest.clone();
    let listen = args.listen;
    let peer_id = args.peer_id.clone();
    let udp_bind_ip = listen.ip().to_string();
    let max_bytes = args.max_bytes;
    let delta_enabled = cli_content_delta_enabled(args.no_delta);
    match args.transport {
        Transport::Auto => Err(
            "atp recv/serve --transport auto is sender-only; choose tcp, rq, or quic".to_string(),
        ),
        Transport::Tcp => {
            let mut cfg =
                tcp_receive_config(args.max_bytes, !args.no_delta, one_shot, args.sparse_files);
            cfg.accept_timeout = recv_listen_timeout(&args)?;
            let receive_options = tcp_receive_options(&args.mirror);
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("receiver cx");
                create_receive_destination(&dest).await?;
                let listener = TcpListener::bind(listen)
                    .await
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                let bound = listener.local_addr().map_err(|e| e.to_string())?;
                eprintln!("atp: tcp listening on {bound}, dest {}", dest.display());
                if one_shot {
                    let start = Instant::now();
                    let outcome = transport_tcp::receive_once_with_options_and_outcome(
                        &cx,
                        &listener,
                        &dest,
                        cfg,
                        &peer_id,
                        receive_options,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let report = &outcome.report;
                    let elapsed = start.elapsed();
                    let post_receive_error = if outcome.receipt_error.is_none() {
                        handle_post_receive_delta(&dest, delta_enabled, max_bytes).err()
                    } else {
                        None
                    };
                    print_atp_metrics_line(
                        "receive",
                        Transport::Tcp,
                        report.bytes_received,
                        None,
                        Some(report.symbols_accepted),
                        report.feedback_rounds,
                        Some(report.decode_micros),
                        1,
                        Some(elapsed),
                    );
                    let mut json = tcp_recv_json(report, Some(elapsed));
                    mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                    let result = annotate_receive_errors(
                        &mut json,
                        outcome.receipt_error.as_ref().map(ToString::to_string),
                        None,
                        post_receive_error,
                    );
                    print_json(&json);
                    result
                } else {
                    let delta_dest = dest.clone();
                    let _serving = stop.attach(&cx);
                    transport_tcp::serve_with_options_and_outcome(
                        &cx,
                        listener,
                        dest.clone(),
                        cfg,
                        peer_id.clone(),
                        receive_options,
                        |o| match o {
                            Ok(outcome) => {
                                let r = &outcome.report;
                                let post_receive_error = if outcome.receipt_error.is_none() {
                                    handle_post_receive_delta(&delta_dest, delta_enabled, max_bytes)
                                        .err()
                                } else {
                                    None
                                };
                                print_atp_metrics_line(
                                    "receive",
                                    Transport::Tcp,
                                    r.bytes_received,
                                    None,
                                    Some(r.symbols_accepted),
                                    r.feedback_rounds,
                                    Some(r.decode_micros),
                                    1,
                                    None,
                                );
                                let mut json = tcp_recv_json(r, None);
                                mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                                let result = annotate_receive_errors(
                                    &mut json,
                                    outcome.receipt_error.as_ref().map(ToString::to_string),
                                    None,
                                    post_receive_error,
                                );
                                print_json(&json);
                                if let Err(error) = result {
                                    stop.report_failed(&error);
                                }
                            }
                            Err(e) => stop.report_failed(&e),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|()| stop.stopped(Transport::Tcp, bound))
                }
            }))
        }
        Transport::Rq => {
            let symbol_size = resolved_symbol_size(args.symbol_size, false);
            let cfg = rq_config_base(
                args.max_bytes,
                symbol_size,
                1,
                args.max_block_size.effective(symbol_size)?,
                args.repair_overhead,
                args.rq_round0_loss_pct,
                args.rq_tail_drain_ms,
            )?;
            let auth = rq_auth
                .take()
                .expect("RQ auth resolved before transport dispatch");
            let mut cfg = config_with_rq_auth(cfg, &auth);
            drop(auth);
            cfg.metadata_policy = selected_cli_opt_in_metadata_policy(args.preserve_xattrs);
            cfg.enable_delta = !args.no_delta;
            cfg.accept_timeout = recv_listen_timeout(&args)?;
            let receive_options = rq_cli_receive_options(&args);
            let chosen_fanout = cfg.udp_fanout.max(1);
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("receiver cx");
                create_receive_destination(&dest).await?;
                let listener = TcpListener::bind(listen)
                    .await
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                let bound = listener.local_addr().map_err(|e| e.to_string())?;
                eprintln!(
                    "atp: rq control listening on {bound} (udp on {udp_bind_ip}), dest {}",
                    dest.display()
                );
                if one_shot {
                    let start = Instant::now();
                    let outcome = transport_rq::receive_once_with_options_and_outcome(
                        &cx,
                        &listener,
                        &udp_bind_ip,
                        &dest,
                        cfg,
                        &peer_id,
                        receive_options,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let report = &outcome.report;
                    let elapsed = start.elapsed();
                    let post_receive_error =
                        if outcome.receipt_error.is_none() && outcome.cleanup_error.is_none() {
                            handle_post_receive_delta(&dest, delta_enabled, max_bytes).err()
                        } else {
                            None
                        };
                    print_atp_metrics_line(
                        "receive",
                        Transport::Rq,
                        report.bytes_received,
                        None,
                        Some(report.symbols_accepted),
                        report.feedback_rounds,
                        None,
                        chosen_fanout,
                        Some(elapsed),
                    );
                    let mut json = rq_recv_json(report, chosen_fanout, Some(elapsed));
                    mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                    let result = annotate_receive_errors(
                        &mut json,
                        outcome.receipt_error.as_ref().map(ToString::to_string),
                        outcome.cleanup_error.as_ref().map(ToString::to_string),
                        post_receive_error,
                    );
                    print_json(&json);
                    result
                } else {
                    let delta_dest = dest.clone();
                    let _serving = stop.attach(&cx);
                    transport_rq::serve_with_options_and_outcome(
                        &cx,
                        listener,
                        udp_bind_ip.clone(),
                        dest.clone(),
                        cfg,
                        peer_id.clone(),
                        receive_options,
                        |o| match o {
                            Ok(outcome) => {
                                let r = &outcome.report;
                                let post_receive_error = if outcome.receipt_error.is_none()
                                    && outcome.cleanup_error.is_none()
                                {
                                    handle_post_receive_delta(&delta_dest, delta_enabled, max_bytes)
                                        .err()
                                } else {
                                    None
                                };
                                print_atp_metrics_line(
                                    "receive",
                                    Transport::Rq,
                                    r.bytes_received,
                                    None,
                                    Some(r.symbols_accepted),
                                    r.feedback_rounds,
                                    None,
                                    chosen_fanout,
                                    None,
                                );
                                let mut json = rq_recv_json(r, chosen_fanout, None);
                                mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                                let result = annotate_receive_errors(
                                    &mut json,
                                    outcome.receipt_error.as_ref().map(ToString::to_string),
                                    outcome.cleanup_error.as_ref().map(ToString::to_string),
                                    post_receive_error,
                                );
                                print_json(&json);
                                if let Err(error) = result {
                                    stop.report_failed(&error);
                                }
                            }
                            Err(e) => stop.report_failed(&e),
                        },
                    )
                    .await
                    .or_else(|error| stop.rq_accept_stopped(&cx, &error))
                    .and_then(|()| stop.stopped(Transport::Rq, bound))
                }
            }))
        }
        Transport::Quic => {
            #[cfg(feature = "tls")]
            {
                let cfg = quic_config_recv(&args, rq_auth.as_ref())?;
                let receive_options = quic_cli_receive_options(&args);
                drop(rq_auth);
                let chosen_fanout = cfg.datagram_fanout.max(1);
                runtime.block_on(runtime.handle().spawn(async move {
                    use asupersync::net::atp::transport_quic::native_link::{
                        bind_server_endpoint, receive_on_endpoint_with_options_and_outcome,
                    };
                    let cx = Cx::current().expect("receiver cx");
                    if one_shot {
                        create_receive_destination(&dest).await?;
                        let endpoint = bind_server_endpoint(&cx, listen)
                            .await
                            .map_err(|e| e.to_string())?;
                        eprintln!(
                            "atp: quic listening on {}, dest {}",
                            endpoint.local_addr(),
                            dest.display()
                        );
                        let start = Instant::now();
                        let outcome = receive_on_endpoint_with_options_and_outcome(
                            &cx,
                            endpoint,
                            &dest,
                            &cfg,
                            &peer_id,
                            receive_options,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        let report = &outcome.report;
                        let elapsed = start.elapsed();
                        let post_receive_error =
                            if outcome.receipt_error.is_none() && outcome.cleanup_error.is_none() {
                                handle_post_receive_delta(&dest, delta_enabled, max_bytes).err()
                            } else {
                                None
                            };
                        print_atp_metrics_line(
                            "receive",
                            Transport::Quic,
                            report.bytes_received,
                            None,
                            Some(report.symbols_accepted),
                            report.feedback_rounds,
                            Some(report.decode_micros),
                            chosen_fanout,
                            Some(elapsed),
                        );
                        let mut json = quic_recv_json(report, chosen_fanout, Some(elapsed));
                        mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                        let result = annotate_receive_errors(
                            &mut json,
                            outcome.receipt_error.as_ref().map(ToString::to_string),
                            outcome.cleanup_error.as_ref().map(ToString::to_string),
                            post_receive_error,
                        );
                        print_json(&json);
                        result
                    } else {
                        let first_endpoint = bind_server_endpoint(&cx, listen)
                            .await
                            .map_err(|e| e.to_string())?;
                        let bound = first_endpoint.local_addr();
                        create_receive_destination(&dest).await?;
                        eprintln!("atp: quic listening on {bound}, dest {}", dest.display());
                        let mut endpoint = Some(first_endpoint);
                        let _serving = stop.attach(&cx);
                        while let Some(current) =
                            stop.next_quic_endpoint(&cx, &mut endpoint, bound).await?
                        {
                            let heard = current.metrics();
                            match receive_on_endpoint_with_options_and_outcome(
                                &cx,
                                current,
                                &dest,
                                &cfg,
                                &peer_id,
                                receive_options,
                            )
                            .await
                            {
                                Ok(outcome) => {
                                    let r = &outcome.report;
                                    let post_receive_error = if outcome.receipt_error.is_none()
                                        && outcome.cleanup_error.is_none()
                                    {
                                        handle_post_receive_delta(&dest, delta_enabled, max_bytes)
                                            .err()
                                    } else {
                                        None
                                    };
                                    print_atp_metrics_line(
                                        "receive",
                                        Transport::Quic,
                                        r.bytes_received,
                                        None,
                                        Some(r.symbols_accepted),
                                        r.feedback_rounds,
                                        Some(r.decode_micros),
                                        chosen_fanout,
                                        None,
                                    );
                                    let mut json = quic_recv_json(r, chosen_fanout, None);
                                    mirror::add_to_report(&mut json, outcome.mirror.as_ref());
                                    let result = annotate_receive_errors(
                                        &mut json,
                                        outcome.receipt_error.as_ref().map(ToString::to_string),
                                        outcome.cleanup_error.as_ref().map(ToString::to_string),
                                        post_receive_error,
                                    );
                                    print_json(&json);
                                    if let Err(error) = result {
                                        stop.report_failed(&error);
                                    }
                                }
                                Err(e) => stop.report_failed_unless_idle(&e, &heard),
                            }
                        }
                        stop.stopped(Transport::Quic, bound)
                    }
                }))
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = (&dest, &listen, &peer_id, one_shot, &udp_bind_ip);
                Err("this atp binary was built without TLS — rebuild with --features atp-cli,tls-ring (or --features atp-cli,tls) for host CLI QUIC/TLS".to_string())
            }
        }
    }
}

/// Keep completed publication visible even when later receipt or cleanup work
/// fails. `committed` and the paths describe the local filesystem; `error`
/// keeps existing report consumers from treating the whole operation as clean.
/// Successful reports retain their existing JSON shape.
fn annotate_receive_errors(
    report: &mut serde_json::Value,
    receipt_error: Option<String>,
    cleanup_error: Option<String>,
    post_receive_error: Option<String>,
) -> Result<(), String> {
    let primary_error = receipt_error
        .as_ref()
        .or(cleanup_error.as_ref())
        .or(post_receive_error.as_ref())
        .cloned();
    for (field, error) in [
        ("receipt_error", receipt_error),
        ("cleanup_error", cleanup_error),
        ("post_receive_error", post_receive_error),
    ] {
        if let Some(error) = error {
            report[field] = serde_json::Value::String(error);
        }
    }
    if let Some(error) = primary_error {
        report["error"] = serde_json::Value::String(error.clone());
        Err(error)
    } else {
        Ok(())
    }
}

fn tcp_recv_json(report: &ReceiveReport, elapsed: Option<Duration>) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_receive", "transport": "tcp",
        "transfer_id": report.transfer_id,
        "committed": report.committed,
        "bytes_received": report.bytes_received,
        "files": report.files,
        "symbols_accepted": report.symbols_accepted,
        "feedback_rounds": report.feedback_rounds,
        "decode_count": report.decode_count,
        "decode_micros": report.decode_micros,
        "metrics": atp_metrics_json(
            report.bytes_received,
            None,
            Some(report.symbols_accepted),
            report.feedback_rounds,
            Some(report.decode_count),
            Some(report.decode_micros),
            1,
            elapsed,
        ),
        "committed_paths": report.committed_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "peer": report.peer.to_string(),
    })
}

fn tcp_send_json(report: &SendReport, elapsed: Option<Duration>) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_send", "transport": "tcp",
        "transfer_id": report.transfer_id,
        "committed": report.receipt.committed,
        "bytes_sent": report.bytes_sent,
        "files": report.files,
        "symbols_sent": report.symbols_sent,
        "feedback_rounds": report.feedback_rounds,
        "merkle_root": report.merkle_root_hex,
        "sha_ok": report.receipt.sha_ok,
        "merkle_ok": report.receipt.merkle_ok,
        "metrics": atp_metrics_json(
            report.bytes_sent,
            Some(report.symbols_sent),
            Some(report.receipt.symbols_accepted),
            report.feedback_rounds,
            Some(report.receipt.decode_count),
            Some(report.receipt.decode_micros),
            1,
            elapsed,
        ),
        "peer": report.peer.to_string(),
    })
}

fn rq_recv_json(
    report: &transport_rq::ReceiveReport,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_receive", "transport": "rq",
        "transfer_id": report.transfer_id,
        "committed": report.committed,
        "bytes_received": report.bytes_received,
        "files": report.files,
        "symbols_accepted": report.symbols_accepted,
        "feedback_rounds": report.feedback_rounds,
        "metrics": atp_metrics_json(
            report.bytes_received,
            None,
            Some(report.symbols_accepted),
            report.feedback_rounds,
            None,
            None,
            chosen_fanout,
            elapsed,
        ),
        "committed_paths": report.committed_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "peer": report.peer.to_string(),
    })
}

fn rq_send_json(
    report: &transport_rq::SendReport,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_send", "transport": "rq",
        "transfer_id": report.transfer_id,
        "committed": report.receipt.committed,
        "bytes_sent": report.bytes_sent,
        "files": report.files,
        "symbols_sent": report.symbols_sent,
        "feedback_rounds": report.feedback_rounds,
        "merkle_root": report.merkle_root_hex,
        "sha_ok": report.receipt.sha_ok,
        "merkle_ok": report.receipt.merkle_ok,
        "udp_send_acceleration": report.udp_send_acceleration,
        "metrics": atp_metrics_json(
            report.bytes_sent,
            Some(report.symbols_sent),
            Some(report.receipt.symbols_accepted),
            report.feedback_rounds,
            None,
            None,
            chosen_fanout,
            elapsed,
        ),
        "peer": report.peer.to_string(),
    })
}

fn bond_donate_json(
    report: &transport_rq::BondedDonateReport,
    elapsed: Option<Duration>,
    symbols_over_control: bool,
) -> serde_json::Value {
    let mut receipt = serde_json::json!({
        "event": "atp_bond_donate", "transport": "rq",
        "symbol_transport": if symbols_over_control { "control-stream" } else { "udp" },
        "transfer_id": report.transfer_id,
        "donor_index": report.donor_index,
        "donor_count": report.donor_count,
        "feedback_rounds": report.feedback_rounds,
        "committed": report.receipt.committed,
        "sha_ok": report.receipt.sha_ok,
        "merkle_ok": report.receipt.merkle_ok,
        "receiver_endpoints": report
            .spray
            .receiver_endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "entries": report.spray.entries,
        "blocks": report.spray.blocks,
        "source_symbols_sent": report.spray.source_symbols_sent,
        "repair_symbols_sent": report.spray.repair_symbols_sent,
        "round0_symbols_sent": report.spray.symbols_sent,
        "symbols_sent": report.symbols_sent,
        "round0_payload_bytes": report.spray.udp_send_acceleration.payload_bytes,
        "pacing": {
            "initial_rate_bytes_per_sec": report.spray.pacing.initial_rate_bytes_per_sec,
            "final_rate_bytes_per_sec": report.spray.pacing.final_rate_bytes_per_sec,
            "burst_symbols": report.spray.pacing.burst_symbols,
            "burst_bytes": report.spray.pacing.burst_bytes,
            "datagram_bytes": report.spray.pacing.datagram_bytes,
            "clean_round0_ramp_enabled": report.spray.pacing.clean_round0_ramp_enabled,
        },
        "udp_send_acceleration": report.spray.udp_send_acceleration,
        "metrics": atp_metrics_json(
            report.spray.udp_send_acceleration.payload_bytes,
            Some(report.symbols_sent),
            Some(report.receipt.symbols_accepted),
            report.feedback_rounds,
            None,
            None,
            report.spray.receiver_endpoints.len(),
            elapsed,
        ),
    });
    if symbols_over_control {
        // The public donor report retains its legacy UDP counters. Do not
        // present their zero values as measured TCP bytes or throughput, or
        // attribute the whole receiver's file bytes to each donor leg.
        receipt["round0_payload_bytes"] = serde_json::Value::Null;
        receipt["udp_send_acceleration"] = serde_json::Value::Null;
        receipt["metrics"]["bytes"] = serde_json::Value::Null;
        receipt["metrics"]["throughput_bytes_per_sec"] = serde_json::Value::Null;
        receipt["metrics"]["chosen_fanout"] = serde_json::json!(1);
    }
    receipt
}

fn bond_recv_json(
    report: &transport_rq::BondedReceiveReport,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_bond_receive", "transport": "rq",
        "transfer_id": report.transfer_id,
        "committed": report.committed,
        "bytes_received": report.bytes_received,
        "files": report.files,
        "symbols_accepted": report.symbols_accepted,
        "feedback_rounds": report.feedback_rounds,
        "enrolled_donors": report.enrolled_donors,
        "reallocated_repair_windows": report.reallocated_repair_windows,
        "donor_ingress": report
            .donor_ingress
            .iter()
            .map(|(donor_index, stats)| serde_json::json!({
                "donor_index": donor_index,
                "symbols_received": stats.symbols_received,
                "symbols_accepted": stats.symbols_accepted,
                "duplicate_symbols": stats.duplicate_symbols,
                "source_symbols_accepted": stats.source_symbols_accepted,
                "repair_symbols_accepted": stats.repair_symbols_accepted,
                "symbols_rejected_by_retention": stats.symbols_rejected_by_retention,
            }))
            .collect::<Vec<_>>(),
        "metrics": atp_metrics_json(
            report.bytes_received,
            None,
            Some(report.symbols_accepted),
            report.feedback_rounds,
            None,
            None,
            chosen_fanout,
            elapsed,
        ),
        "committed_paths": report.committed_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
    })
}

#[cfg(feature = "tls")]
fn quic_recv_json(
    report: &asupersync::net::atp::transport_quic::ReceiveReport,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_receive", "transport": "quic",
        "transfer_id": report.transfer_id,
        "committed": report.committed,
        "bytes_received": report.bytes_received,
        "files": report.files,
        "symbols_accepted": report.symbols_accepted,
        "feedback_rounds": report.feedback_rounds,
        "decode_count": report.decode_count,
        "decode_micros": report.decode_micros,
        "metrics": atp_metrics_json(
            report.bytes_received,
            None,
            Some(report.symbols_accepted),
            report.feedback_rounds,
            Some(report.decode_count),
            Some(report.decode_micros),
            chosen_fanout,
            elapsed,
        ),
        "committed_paths": report.committed_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "peer": report.peer.to_string(),
    })
}

#[cfg(feature = "tls")]
fn quic_send_json(
    report: &asupersync::net::atp::transport_quic::SendReport,
    limiter: &asupersync::net::atp::transport_quic::QuicSendLimiterReport,
    chosen_fanout: usize,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    serde_json::json!({
        "event": "atp_send", "transport": "quic",
        "transfer_id": report.transfer_id,
        "committed": report.receipt.committed,
        "bytes_sent": report.bytes_sent,
        "files": report.files,
        "symbols_sent": report.symbols_sent,
        "feedback_rounds": report.feedback_rounds,
        "merkle_root": report.merkle_root_hex,
        "sha_ok": report.receipt.sha_ok,
        "merkle_ok": report.receipt.merkle_ok,
        "metrics": atp_metrics_json(
            report.bytes_sent,
            Some(report.symbols_sent),
            Some(report.receipt.symbols_accepted),
            report.feedback_rounds,
            Some(report.receipt.decode_count),
            Some(report.receipt.decode_micros),
            chosen_fanout,
            elapsed,
        ),
        "limiter": quic_limiter_json(limiter, elapsed),
        "peer": report.peer.to_string(),
    })
}

/// Microseconds of a wall-clock duration, saturating at `u64::MAX`.
fn duration_micros_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// The `limiter` block of the QUIC `atp_send` report (br-asupersync-bi2462.2).
///
/// Every stall reason with its count and held microseconds, the dominant
/// reason (and its share of the wall time, integer percent), QUIC recovery
/// state at the end of the transfer, loss/retransmit counters, and the UDP
/// socket facts. Additive: consumers that ignore the block keep parsing the
/// report unchanged.
fn quic_limiter_json(
    limiter: &asupersync::net::atp::transport_quic::QuicSendLimiterReport,
    elapsed: Option<Duration>,
) -> serde_json::Value {
    let stalls: serde_json::Map<String, serde_json::Value> = limiter
        .stalls()
        .iter()
        .map(|(reason, stall)| {
            (
                reason.name().to_string(),
                serde_json::json!({ "count": stall.count, "micros": stall.micros }),
            )
        })
        .collect();
    let dominant = limiter.dominant_stall();
    let elapsed_micros = elapsed.map(duration_micros_u64);
    let dominant_share_pct = dominant.and_then(|(_, stall)| {
        elapsed_micros
            .filter(|micros| *micros > 0)
            .map(|micros| stall.micros.saturating_mul(100) / micros)
    });
    serde_json::json!({
        "stalls": stalls,
        "total_stall_micros": limiter.total_stall_micros(),
        "dominant_stall": dominant.map(|(reason, _)| reason.name()),
        "dominant_stall_micros": dominant.map(|(_, stall)| stall.micros),
        "dominant_stall_share_pct": dominant_share_pct,
        "transport_samples": limiter.transport_samples,
        "peak_bytes_in_flight": limiter.peak_bytes_in_flight,
        "peak_congestion_window_bytes": limiter.peak_congestion_window_bytes,
        "min_congestion_window_bytes": limiter.min_congestion_window_bytes,
        "final_congestion_window_bytes": limiter.final_congestion_window_bytes,
        "final_ssthresh_bytes": limiter.final_ssthresh_bytes,
        "slow_start_exited": limiter.slow_start_exited,
        "min_rtt_micros": limiter.min_rtt_micros,
        "smoothed_rtt_micros": limiter.smoothed_rtt_micros,
        "path_rtprop_micros": limiter.path_rtprop_micros,
        "path_bottleneck_bytes_per_s": limiter.path_bottleneck_bytes_per_s,
        "min_unacked_admission_cap_bytes": limiter.min_unacked_admission_cap_bytes,
        "peak_stream_unacked_bytes": limiter.peak_stream_unacked_bytes,
        "stream_window_requests": limiter.stream_window_requests,
        "peak_stream_send_window_bytes": limiter.peak_stream_send_window_bytes,
        "loss_timeouts": limiter.loss_timeouts,
        "lost_packets": limiter.lost_packets,
        "lost_bytes": limiter.lost_bytes,
        "retransmit_batches": limiter.retransmit_batches,
        "retransmitted_stream_bytes": limiter.retransmitted_stream_bytes,
        "pto_count": limiter.pto_count,
        "unacked_admission_cap_bytes": limiter.unacked_admission_cap_bytes,
        "min_stream_send_credit_bytes": limiter.min_stream_send_credit_bytes,
        "udp_send_errors": limiter.udp_send_errors,
        "socket_buffers": {
            "requested_send_bytes": limiter.requested_send_buffer_bytes,
            "applied_send_bytes": limiter.applied_send_buffer_bytes,
            "requested_recv_bytes": limiter.requested_recv_buffer_bytes,
            "applied_recv_bytes": limiter.applied_recv_buffer_bytes,
        },
    })
}

/// One stderr progress line naming the sender's dominant limiter, so a slow
/// QUIC cell is explained without parsing the JSON report.
fn print_quic_limiter_line(
    limiter: &asupersync::net::atp::transport_quic::QuicSendLimiterReport,
    elapsed: Option<Duration>,
) {
    let (dominant, dominant_micros) = limiter
        .dominant_stall()
        .map_or(("none", 0), |(reason, stall)| (reason.name(), stall.micros));
    let share_pct = elapsed
        .map(duration_micros_u64)
        .filter(|micros| *micros > 0)
        .map_or_else(
            || "n/a".to_string(),
            |micros| (dominant_micros.saturating_mul(100) / micros).to_string(),
        );
    eprintln!(
        "[atp] progress quic_limiter dominant={dominant} dominant_micros={dominant_micros} \
         dominant_share_pct={share_pct} total_stall_micros={} peak_bytes_in_flight={} \
         peak_cwnd={} final_cwnd={} final_ssthresh={:?} slow_start_exited={} min_rtt_micros={:?} \
         smoothed_rtt_micros={:?} loss_timeouts={} lost_packets={} lost_bytes={} \
         retransmit_batches={} retransmitted_stream_bytes={} pto_count={} \
         unacked_admission_cap_bytes={} min_stream_send_credit_bytes={:?} udp_send_errors={} \
         sndbuf_requested={:?} sndbuf_applied={:?} rcvbuf_applied={:?}",
        limiter.total_stall_micros(),
        limiter.peak_bytes_in_flight,
        limiter.peak_congestion_window_bytes,
        limiter.final_congestion_window_bytes,
        limiter.final_ssthresh_bytes,
        limiter.slow_start_exited,
        limiter.min_rtt_micros,
        limiter.smoothed_rtt_micros,
        limiter.loss_timeouts,
        limiter.lost_packets,
        limiter.lost_bytes,
        limiter.retransmit_batches,
        limiter.retransmitted_stream_bytes,
        limiter.pto_count,
        limiter.unacked_admission_cap_bytes,
        limiter.min_stream_send_credit_bytes,
        limiter.udp_send_errors,
        limiter.requested_send_buffer_bytes,
        limiter.applied_send_buffer_bytes,
        limiter.applied_recv_buffer_bytes,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retained_receive_report() -> ReceiveReport {
        ReceiveReport {
            transfer_id: "retained-local-commit".to_string(),
            bytes_received: 17,
            files: 1,
            committed: true,
            symbols_accepted: 0,
            feedback_rounds: 0,
            decode_count: 0,
            decode_micros: 0,
            committed_paths: vec![PathBuf::from("inbox/payload.bin")],
            peer: "127.0.0.1:8472".parse().unwrap(),
        }
    }

    #[test]
    fn receive_json_preserves_success_shape_without_terminal_errors() {
        let expected = tcp_recv_json(&retained_receive_report(), None);
        let mut observed = expected.clone();
        assert!(annotate_receive_errors(&mut observed, None, None, None).is_ok());
        assert_eq!(observed, expected);
        assert!(observed.get("error").is_none());
    }

    #[test]
    fn receive_json_retains_published_paths_without_hiding_terminal_failures() {
        for (field, receipt, cleanup, post_receive) in [
            ("receipt_error", Some("receipt lost"), None, None),
            ("cleanup_error", None, Some("staging cleanup failed"), None),
            (
                "post_receive_error",
                None,
                None,
                Some("delta refresh failed"),
            ),
        ] {
            let mut report = tcp_recv_json(&retained_receive_report(), None);
            let error = annotate_receive_errors(
                &mut report,
                receipt.map(str::to_string),
                cleanup.map(str::to_string),
                post_receive.map(str::to_string),
            )
            .expect_err("late failure must keep a nonzero one-shot result");
            assert_eq!(report["committed"], true);
            assert_eq!(
                report["committed_paths"],
                serde_json::json!(["inbox/payload.bin"])
            );
            assert_eq!(report["transfer_id"], "retained-local-commit");
            assert_eq!(report["bytes_received"], 17);
            assert_eq!(report["files"], 1);
            assert_eq!(report["error"], error);
            assert_eq!(report[field], report["error"]);
        }
    }

    #[test]
    fn receive_json_keeps_all_late_errors_with_original_receipt_precedence() {
        let mut report = tcp_recv_json(&retained_receive_report(), None);
        let error = annotate_receive_errors(
            &mut report,
            Some("receipt lost".to_string()),
            Some("cleanup failed".to_string()),
            Some("delta refresh failed".to_string()),
        )
        .unwrap_err();
        assert_eq!(error, "receipt lost");
        assert_eq!(report["error"], "receipt lost");
        assert_eq!(report["receipt_error"], "receipt lost");
        assert_eq!(report["cleanup_error"], "cleanup failed");
        assert_eq!(report["post_receive_error"], "delta refresh failed");
        assert_eq!(report["committed"], true);
    }

    /// asupersync-bi2462.126: plaintext tcp is refused toward or on a non-loopback
    /// address unless the caller opts in; loopback and other transports are unaffected.
    #[test]
    fn plaintext_tcp_is_refused_off_loopback_without_the_opt_in() {
        let loopback: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        let loopback6: SocketAddr = "[::1]:8472".parse().unwrap();
        let lan: SocketAddr = "192.0.2.7:8472".parse().unwrap();
        let unspecified: SocketAddr = "0.0.0.0:8472".parse().unwrap();

        assert!(
            validate_plaintext_tcp(Transport::Tcp, &[loopback, loopback6], false, "to").is_ok()
        );
        let err = validate_plaintext_tcp(Transport::Tcp, &[loopback, lan], false, "to")
            .expect_err("a non-loopback candidate must be refused");
        assert!(
            err.contains("192.0.2.7:8472")
                && err.contains("--allow-plaintext")
                && err.contains("--transport quic"),
            "{err}"
        );
        // The receiver's default 0.0.0.0 listen accepts non-loopback peers.
        assert!(
            validate_plaintext_tcp(Transport::Tcp, &[unspecified], false, "listening on").is_err()
        );
        assert!(validate_plaintext_tcp(Transport::Tcp, &[lan, unspecified], true, "to").is_ok());
        for other in [Transport::Quic, Transport::Rq, Transport::Auto] {
            assert!(validate_plaintext_tcp(other, &[lan], false, "to").is_ok());
        }
    }

    #[test]
    fn allow_plaintext_parses_on_send_recv_and_serve() {
        for command in ["recv", "serve"] {
            for (argv_tail, expected) in [(&["--allow-plaintext"][..], true), (&[][..], false)] {
                let mut argv = vec!["atp", command, "destination"];
                argv.extend_from_slice(argv_tail);
                let cli = Cli::try_parse_from(argv).expect("parse receive command");
                let args = match cli.command {
                    Command::Recv(args) | Command::Serve(args) => args,
                    _ => panic!("expected receive command"),
                };
                assert_eq!(args.allow_plaintext, expected, "{command}");
            }
        }
        let cli = Cli::try_parse_from(["atp", "send", "payload", "host:8472", "--allow-plaintext"])
            .expect("parse send");
        let Command::Send(send) = cli.command else {
            panic!("expected send command");
        };
        assert!(send.allow_plaintext);
    }

    #[cfg(all(unix, feature = "tls", not(target_arch = "wasm32")))]
    #[test]
    fn live_commands_require_explicit_configuration_and_keep_bulk_pull_distinct() {
        for command in ["serve", "serve-resumable"] {
            let mut args = vec!["atp", "live", command, "--config", "receiver.json"];
            if command == "serve-resumable" {
                args.extend([
                    "--max-sessions",
                    "2",
                    "--max-sessions-per-client",
                    "1",
                    "--max-session-keys",
                    "8",
                    "--attempts-per-session",
                    "3",
                ]);
            }
            let parsed = Cli::try_parse_from(args).expect("shared live receiver command");
            assert!(matches!(parsed.command, Command::Live(_)));
            assert!(Cli::try_parse_from(["atp", "live", command]).is_err());
        }
        let parsed = Cli::try_parse_from([
            "atp",
            "live",
            "send",
            "--config",
            "sender.json",
            "--input",
            "source.bin",
        ])
        .expect("shared live sender command");
        assert!(matches!(parsed.command, Command::Live(_)));
        assert!(Cli::try_parse_from(["atp", "live", "send", "--input", "source.bin"]).is_err());
        assert!(Cli::try_parse_from(["atp", "live", "send", "--config", "sender.json"]).is_err());
        let bulk = Cli::try_parse_from(["atp", "pull", "user@host:/source", "destination"])
            .expect("existing SSH pull remains unchanged");
        assert!(matches!(bulk.command, Command::Pull(_)));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn quic_limiter_json_names_the_dominant_stall_and_lists_every_reason() {
        use asupersync::net::atp::transport_quic::{
            QuicSendLimiterReport, QuicSendStall, QuicSendStallReason,
        };
        let mut limiter = QuicSendLimiterReport::default();
        limiter.cwnd = QuicSendStall {
            count: 3,
            micros: 900_000,
        };
        limiter.pacing = QuicSendStall {
            count: 40,
            micros: 100_000,
        };
        limiter.peak_bytes_in_flight = 1_234_567;
        limiter.final_ssthresh_bytes = Some(65_536);
        limiter.slow_start_exited = true;
        limiter.udp_send_errors = 2;
        limiter.applied_send_buffer_bytes = Some(4 * 1024 * 1024);

        let json = quic_limiter_json(&limiter, Some(Duration::from_secs(2)));
        assert_eq!(json["dominant_stall"], "cwnd");
        assert_eq!(json["dominant_stall_micros"], 900_000);
        // 0.9 s of a 2 s transfer = 45 %.
        assert_eq!(json["dominant_stall_share_pct"], 45);
        assert_eq!(json["total_stall_micros"], 1_000_000);
        for reason in QuicSendStallReason::ALL {
            assert!(
                json["stalls"][reason.name()].is_object(),
                "missing stall entry {}",
                reason.name()
            );
        }
        assert_eq!(json["stalls"]["pacing"]["count"], 40);
        assert_eq!(json["stalls"]["stream_credit"]["micros"], 0);
        assert_eq!(json["peak_bytes_in_flight"], 1_234_567);
        assert_eq!(json["final_ssthresh_bytes"], 65_536);
        assert_eq!(json["slow_start_exited"], true);
        assert_eq!(json["udp_send_errors"], 2);
        assert_eq!(
            json["socket_buffers"]["applied_send_bytes"],
            4 * 1024 * 1024
        );

        // Nothing stalled: the dominant fields are null, never a made-up reason.
        let idle = quic_limiter_json(&QuicSendLimiterReport::default(), None);
        assert!(idle["dominant_stall"].is_null());
        assert!(idle["dominant_stall_share_pct"].is_null());
        assert_eq!(idle["total_stall_micros"], 0);
    }

    #[test]
    fn symbol_size_defaults_per_transport_and_respects_explicit_values() {
        use asupersync::net::atp::transport_quic::QUIC_DEFAULT_SYMBOL_SIZE;
        // No flag: each transport gets a default that just works.
        assert_eq!(resolved_symbol_size(None, false), DEFAULT_SYMBOL_SIZE);
        assert_eq!(resolved_symbol_size(None, true), QUIC_DEFAULT_SYMBOL_SIZE);
        // Explicit values always win — including ones that will fail closed
        // downstream (an explicit 1400 on quic must NOT be silently shrunk).
        assert_eq!(resolved_symbol_size(Some(1400), true), 1400);
        assert_eq!(resolved_symbol_size(Some(512), false), 512);
    }

    #[test]
    fn cli_quic_delta_supports_metadata_while_legacy_packaging_falls_back() {
        assert!(!cli_delta_policy_is_content_only(&MetadataPolicy::default()));
        assert!(cli_delta_policy_is_content_only(&MetadataPolicy::portable()));
        assert!(!cli_content_delta_enabled(false));
        assert!(!cli_content_delta_enabled(true));
        assert!(cli_quic_delta_enabled(false));
        assert!(!cli_quic_delta_enabled(true));
    }

    #[test]
    fn cli_defaults_preserve_timestamps_and_hardlinks() {
        let policy = selected_cli_metadata_policy();
        assert!(policy.preserve_timestamps);
        let tcp = tcp_config(DEFAULT_MAX_TRANSFER_BYTES, true);
        assert_eq!(tcp.metadata_policy, policy);
        assert!(tcp.preserve_hardlinks);
        let rq = rq_config(
            DEFAULT_MAX_TRANSFER_BYTES,
            DEFAULT_SYMBOL_SIZE,
            1,
            AUTO_MAX_BLOCK_SIZE,
            DEFAULT_REPAIR_OVERHEAD,
            0.0,
            DEFAULT_ROUND_TAIL_DRAIN_MS,
            Some(VALID_KEY_HEX),
            false,
        )
        .expect("RQ CLI config");
        assert_eq!(rq.metadata_policy, policy);
        assert!(rq.preserve_hardlinks);
    }

    #[test]
    fn tcp_sparse_policy_applies_at_the_receiving_endpoint() {
        for cmd in ["recv", "serve"] {
            let cli =
                Cli::try_parse_from(["atp", cmd, "inbox", "--transport=tcp", "--sparse-files"])
                    .unwrap();
            let (Command::Recv(args) | Command::Serve(args)) = cli.command else {
                panic!("expected receiver");
            };
            let config = tcp_receive_config(
                args.max_bytes,
                !args.no_delta,
                cmd == "recv",
                args.sparse_files,
            );
            assert!(config.sparse_files);
            assert!(!tcp_receive_config(args.max_bytes, true, true, false).sparse_files);
        }
        let send = SendArgs::try_parse_from([
            "send",
            "image",
            "peer:/inbox",
            "--transport=tcp",
            "--sparse-files",
        ])
        .unwrap();
        let mut argv = Vec::new();
        append_remote_receiver_options(&send, &mut argv);
        assert_eq!(argv, ["--sparse-files"]);
        assert!(validate_send_sparse_delivery(send.sparse_files, false).is_err());
    }

    #[test]
    fn rq_and_quic_metadata_cli_flags_are_opt_in_and_transport_scoped() {
        let send = Cli::try_parse_from([
            "atp",
            "send",
            "payload",
            "127.0.0.1:8472",
            "--transport",
            "quic",
            "--preserve-xattrs",
            "--allow-special-files",
            "--sparse-files",
        ])
        .expect("parse QUIC send metadata flags");
        let Command::Send(send) = send.command else {
            panic!("expected send command");
        };
        assert!(send.preserve_xattrs);
        assert!(send.allow_special_files);
        assert!(send.sparse_files);

        let recv = Cli::try_parse_from([
            "atp",
            "recv",
            "destination",
            "--transport",
            "quic",
            "--preserve-xattrs",
            "--allow-special-files",
            "--sparse-files",
        ])
        .expect("parse QUIC receive metadata flags");
        let Command::Recv(recv) = recv.command else {
            panic!("expected recv command");
        };
        assert!(recv.preserve_xattrs);
        assert!(recv.allow_special_files);
        assert!(recv.sparse_files);

        let serve = Cli::try_parse_from([
            "atp",
            "serve",
            "destination",
            "--transport",
            "quic",
            "--preserve-xattrs",
            "--allow-special-files",
            "--sparse-files",
        ])
        .expect("parse QUIC serve metadata flags");
        let Command::Serve(serve) = serve.command else {
            panic!("expected serve command");
        };
        assert!(serve.preserve_xattrs);
        assert!(serve.allow_special_files);
        assert!(serve.sparse_files);

        for command in ["recv", "serve"] {
            let rq = Cli::try_parse_from([
                "atp",
                command,
                "destination",
                "--transport",
                "rq",
                "--preserve-xattrs",
                "--allow-special-files",
                "--sparse-files",
            ])
            .expect("parse RQ metadata receive flags");
            let rq = match rq.command {
                Command::Recv(args) | Command::Serve(args) => args,
                _ => panic!("expected receive command"),
            };
            assert!(rq.allow_special_files);
            assert!(rq.preserve_xattrs);
            assert!(rq.sparse_files);
        }

        let send_defaults = Cli::try_parse_from([
            "atp",
            "send",
            "payload",
            "127.0.0.1:8472",
            "--transport",
            "quic",
        ])
        .expect("parse default QUIC send metadata flags");
        let Command::Send(send_defaults) = send_defaults.command else {
            panic!("expected send command");
        };
        assert!(!send_defaults.preserve_xattrs);
        assert!(!send_defaults.allow_special_files);
        assert!(!send_defaults.sparse_files);

        for command in ["recv", "serve"] {
            let defaults =
                Cli::try_parse_from(["atp", command, "destination", "--transport", "quic"])
                    .expect("parse default QUIC receive metadata flags");
            let defaults = match defaults.command {
                Command::Recv(args) | Command::Serve(args) => args,
                _ => panic!("expected receive command"),
            };
            assert!(!defaults.preserve_xattrs);
            assert!(!defaults.allow_special_files);
            assert!(!defaults.sparse_files);
        }

        let policy = selected_cli_opt_in_metadata_policy(true);
        assert!(policy.preserve_timestamps);
        assert!(policy.preserve_extended_attributes);
        assert!(!selected_cli_opt_in_metadata_policy(false).preserve_extended_attributes);
        validate_transport_metadata_options(Transport::Quic, true, true)
            .expect("QUIC accepts explicit metadata options");
        validate_transport_metadata_options(Transport::Rq, true, true)
            .expect("RQ accepts explicit xattr, special-file, and sparse policies");
        let rq_options = rq_receive_options(true, true);
        assert!(rq_options.allow_special_files());
        assert!(rq_options.sparse_files());
        let rq_defaults = rq_receive_options(false, false);
        assert!(!rq_defaults.allow_special_files());
        assert!(!rq_defaults.sparse_files());
        for transport in [Transport::Tcp, Transport::Auto] {
            let error = validate_transport_metadata_options(transport, true, false)
                .expect_err("transport must reject unsupported xattr policy");
            assert!(error.contains("--preserve-xattrs"));
            assert!(error.contains("requires --transport rq or quic"));
            let error = validate_transport_metadata_options(transport, false, true)
                .expect_err("transport must reject unsupported special-file policy");
            assert!(error.contains("--allow-special-files"));
            assert!(error.contains("requires --transport rq or quic"));
        }

        let ssh_send = SendArgs::try_parse_from([
            "atp-send",
            "payload",
            "user@receiver:/destination",
            "--transport",
            "quic",
            "--sparse-files",
        ])
        .expect("parse SSH sparse receiver option");
        let mut remote_argv = Vec::new();
        append_remote_receiver_options(&ssh_send, &mut remote_argv);
        assert_eq!(remote_argv, vec!["--sparse-files".to_string()]);

        let rq_ssh_send = SendArgs::try_parse_from([
            "atp-send",
            "payload",
            "user@receiver:/destination",
            "--transport",
            "rq",
            "--preserve-xattrs",
            "--allow-special-files",
            "--sparse-files",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .expect("parse RQ SSH metadata receiver options");
        let rq_send_config = rq_send_config(&rq_ssh_send).expect("map RQ xattr sender policy");
        assert!(rq_send_config.metadata_policy.preserve_extended_attributes);
        let mut rq_remote_argv = Vec::new();
        append_remote_receiver_options(&rq_ssh_send, &mut rq_remote_argv);
        assert_eq!(
            rq_remote_argv,
            vec![
                "--allow-special-files".to_string(),
                "--preserve-xattrs".to_string(),
                "--sparse-files".to_string()
            ]
        );
        validate_send_sparse_delivery(true, true).expect("SSH forwards sparse receiver option");
        let error = validate_send_sparse_delivery(true, false)
            .expect_err("direct sender cannot configure receiver allocation");
        assert!(error.contains("requires an SSH target"));
        #[cfg(unix)]
        validate_receiver_sparse_platform(true)
            .expect("Unix receiver admits sparse allocation attempts");
        #[cfg(not(unix))]
        assert!(validate_receiver_sparse_platform(true).is_err());
    }

    #[test]
    fn rq_send_config_maps_nondefault_send_args_exactly() {
        let args = SendArgs::try_parse_from([
            "atp-send",
            "payload.bin",
            "127.0.0.1:8472",
            "--transport",
            "rq",
            "--max-bytes",
            "999999",
            "--symbol-size",
            "1024",
            "--streams",
            "3",
            "--max-block-size",
            "65536",
            "--repair-overhead",
            "1.25",
            "--rq-round0-loss-pct",
            "2.5",
            "--rq-tail-drain-ms",
            "17",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--preserve-xattrs",
        ])
        .expect("parse RQ send args");

        let from_args = rq_send_config(&args).expect("effective RQ send config");
        let mut direct = rq_config(
            999_999,
            1024,
            3,
            65_536,
            1.25,
            2.5,
            17,
            Some(VALID_KEY_HEX),
            false,
        )
        .expect("direct RQ config");
        direct.metadata_policy = selected_cli_opt_in_metadata_policy(true);

        assert_eq!(from_args.symbol_size, direct.symbol_size);
        assert_eq!(from_args.max_block_size, direct.max_block_size);
        assert_eq!(from_args.udp_fanout, direct.udp_fanout);
        assert_eq!(from_args.max_transfer_bytes, direct.max_transfer_bytes);
        assert_eq!(from_args.repair_overhead, direct.repair_overhead);
        assert_eq!(from_args.round0_loss_target, direct.round0_loss_target);
        assert_eq!(from_args.round_tail_drain, direct.round_tail_drain);
        assert_eq!(from_args.metadata_policy, direct.metadata_policy);
        assert!(from_args.metadata_policy.preserve_extended_attributes);
        assert_eq!(from_args.preserve_hardlinks, direct.preserve_hardlinks);
        assert_eq!(from_args.symbol_auth_mode(), direct.symbol_auth_mode());
    }

    #[test]
    #[cfg(feature = "tls")]
    fn quic_chunk_delta_cli_maps_options_authentication_and_ssh_forwarding() {
        for flag in [
            None,
            Some("--quic-delta-chunks"),
            Some("--quic-cdc-delta"),
            Some("--quic-tree-delta"),
            Some("--quic-resume"),
        ] {
            let mut argv = vec![
                "atp-send",
                "payload.bin",
                "user@receiver:/destination",
                "--transport",
                "quic",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ];
            if let Some(flag) = flag {
                argv.push(flag);
            }
            let send = SendArgs::try_parse_from(argv).expect("parse QUIC delta sender");
            let options = quic_cli_send_options(&send);
            assert_eq!(options.delta_chunks(), flag.is_some());
            assert_eq!(options.cdc_delta(), flag == Some("--quic-cdc-delta"));
            assert_eq!(options.tree_delta(), flag == Some("--quic-tree-delta"));
            assert_eq!(options.resume(), flag == Some("--quic-resume"));
            let config = quic_source_config(&send, None).expect("configured delta authority");
            assert!(config.delta_control_auth_context.is_some());
            assert!(config.enable_delta);
            let mut remote = Vec::new();
            append_remote_receiver_options(&send, &mut remote);
            assert_eq!(
                remote,
                flag.into_iter().map(str::to_string).collect::<Vec<_>>()
            );
            for command in ["recv", "serve"] {
                let mut argv = vec!["atp", command, "destination", "--transport", "quic"];
                if let Some(flag) = flag {
                    argv.push(flag);
                }
                let parsed = Cli::try_parse_from(argv).expect("parse QUIC delta receiver");
                let recv = match parsed.command {
                    Command::Recv(args) | Command::Serve(args) => args,
                    _ => panic!("expected receiver"),
                };
                let options = quic_cli_receive_options(&recv);
                assert_eq!(options.delta_chunks(), flag.is_some());
                assert_eq!(options.cdc_delta(), flag == Some("--quic-cdc-delta"));
                assert_eq!(options.tree_delta(), flag == Some("--quic-tree-delta"));
                assert_eq!(options.resume(), flag == Some("--quic-resume"));
                assert!(!options.sparse_files());
            }
        }
        let unauthenticated = asupersync::net::atp::transport_quic::QuicConfig::default();
        validate_quic_delta_chunks_auth(false, false, false, false, &unauthenticated)
            .expect("legacy TLS-only mode remains available");
        for (fixed, cdc, tree, resume, flag) in [
            (true, false, false, false, "--quic-delta-chunks"),
            (false, true, false, false, "--quic-cdc-delta"),
            (false, false, true, false, "--quic-tree-delta"),
            (false, false, false, true, "--quic-resume"),
        ] {
            let error = validate_quic_delta_chunks_auth(fixed, cdc, tree, resume, &unauthenticated)
                .expect_err("every delta mode requires explicit control authority");
            assert!(error.contains(flag), "{error}");
        }
    }

    const EXPERT_DELTA_FLAGS: [(&str, &str); 6] = [
        ("rq", "--rq-delta-chunks"),
        ("rq", "--rq-cdc-delta"),
        ("quic", "--quic-delta-chunks"),
        ("quic", "--quic-cdc-delta"),
        ("quic", "--quic-tree-delta"),
        ("quic", "--quic-resume"),
    ];

    fn parse_send(source: &str, options: &[&str]) -> Result<SendArgs, String> {
        let command = ["atp-send", source, "user@host:/inbox"];
        SendArgs::try_parse_from(command.iter().chain(options)).map_err(|error| error.to_string())
    }

    fn parse_recv(options: &[&str]) -> Result<RecvArgs, String> {
        RecvArgs::try_parse_from(["atp-recv", "never-created"].iter().chain(options))
            .map_err(|error| error.to_string())
    }

    #[test]
    fn delta_is_automatic_until_it_is_turned_off() {
        for (options, automatic) in [
            (&[][..], true),
            (&["--delta", "auto"][..], true),
            (&["--no-delta"][..], false),
        ] {
            let send = parse_send("payload.bin", options).expect("sender options");
            let recv = parse_recv(options).expect("receiver options");
            assert_eq!(rq_cli_send_options(&send).auto_delta(), automatic);
            assert_eq!(rq_cli_receive_options(&recv).auto_delta(), automatic);
            // It asks for nothing that an older or keyless peer would have to refuse.
            assert!(!rq_cli_send_options(&send).authenticated_control());
            assert!(!rq_cli_receive_options(&recv).authenticated_control());
            #[cfg(feature = "tls")]
            {
                assert_eq!(quic_cli_send_options(&send).auto_delta(), automatic);
                assert_eq!(quic_cli_receive_options(&recv).auto_delta(), automatic);
                assert!(!quic_cli_send_options(&send).delta_chunks());
                assert!(!quic_cli_receive_options(&recv).delta_chunks());
            }
            // A receiver that is started over SSH chooses for itself, and may be older.
            for transport in ["rq", "quic"] {
                let options = [&["--transport", transport][..], options].concat();
                let send = parse_send("payload.bin", &options).unwrap();
                let mut remote = Vec::new();
                append_remote_receiver_options(&send, &mut remote);
                assert_eq!(remote, Vec::<String>::new());
            }
        }
        let refused: [&[&str]; 2] = [&["--delta", "off", "--no-delta"], &["--delta", "on"]];
        for options in refused {
            assert!(parse_send("payload.bin", options).is_err(), "{options:?}");
            assert!(parse_recv(options).is_err(), "{options:?}");
        }
    }

    #[test]
    fn delta_off_refuses_every_expert_flag_before_anything_is_read() {
        for (transport, flag) in EXPERT_DELTA_FLAGS
            .into_iter()
            .chain([("rq", "--rq-authenticated-control"), ("quic", "--resume")])
        {
            let options = ["--transport", transport, "--delta", "off", flag];
            let expected = format!("{flag} conflicts with --delta off");
            let send = parse_send("source-must-not-be-read", &options).expect("sender options");
            assert_eq!(run_send(send).unwrap_err(), expected);
            let recv = parse_recv(&options).expect("receiver options");
            assert_eq!(run_recv(recv, false).unwrap_err(), expected);
        }
    }

    #[test]
    fn the_help_shows_one_choice_and_no_expert_flag() {
        use clap::CommandFactory as _;
        for mut command in [SendArgs::command(), RecvArgs::command()] {
            let help = command.render_long_help().to_string();
            for shown in [
                "--delta <MODE>",
                "--no-delta",
                "--resume",
                // What protects a transfer has to be found.
                "--rq-authenticated-control",
                "--rq-auth-key-stdin\n",
            ] {
                assert!(help.contains(shown), "{shown} is missing in {help}");
            }
            for (_, flag) in EXPERT_DELTA_FLAGS {
                assert!(!help.contains(flag), "{flag} is shown in {help}");
            }
        }
    }

    #[test]
    #[cfg(feature = "tls")]
    fn resume_takes_the_layout_from_the_source_and_cleans_up() {
        let directory = tempfile::tempdir().expect("source directory");
        let file = directory.path().join("payload.bin");
        fs::write(&file, b"resumable contents").expect("write source");
        let key = ["--rq-auth-key-hex", VALID_KEY_HEX];
        let quic = ["--transport", "quic", "--resume"];
        for (source, tree) in [(file.as_path(), false), (directory.path(), true)] {
            let source = source.to_str().expect("UTF-8 path");
            let send = parse_send(source, &quic).expect("resumable sender");
            let options = quic_cli_send_options(&send);
            assert!(options.resume() && !options.cdc_delta());
            assert_eq!(options.tree_delta(), tree);
            let mut remote = Vec::new();
            append_remote_receiver_options(&send, &mut remote);
            assert_eq!(remote, ["--resume"]);
            let error = quic_source_config(&send, Some(&RqAuthChoice::UnauthenticatedLab))
                .expect_err("resume needs a key");
            assert!(
                error.starts_with("--resume requires --rq-auth-key-hex"),
                "{error}"
            );
            let send = parse_send(source, &[&quic[..], &key, &["--dry-run"]].concat()).unwrap();
            let config = quic_source_config(&send, None).expect("resume with a key");
            let patience = Duration::from_millis(send.quic_handshake_timeout_ms);
            assert!(config.idle_timeout < patience, "too long for the next");
            run_send(send).expect("a plan needs no peer");
        }
        let options = quic_cli_receive_options(&parse_recv(&quic).expect("resumable receiver"));
        assert!(options.resume() && options.resume_cleanup());
        assert!(options.tree_delta() && !options.cdc_delta());
        // The expert flag keeps its cache, as it always did.
        let expert = parse_recv(&["--transport", "quic", "--quic-resume"]).unwrap();
        assert!(!quic_cli_receive_options(&expert).resume_cleanup());
    }

    #[test]
    fn resume_names_what_it_needs_before_anything_is_read() {
        for transport in ["tcp", "rq", "auto"] {
            let options = ["--transport", transport, "--resume"];
            let expected = "--resume requires --transport quic";
            let send = parse_send("source-must-not-be-read", &options).unwrap();
            assert_eq!(run_send(send).unwrap_err(), expected);
            let recv = parse_recv(&options).unwrap();
            assert_eq!(run_recv(recv, false).unwrap_err(), expected);
        }
        let quic = ["--transport", "quic", "--resume"];
        let options = [&quic[..], &["--compress", "zstd"]].concat();
        let send = parse_send("source-must-not-be-read", &options).unwrap();
        assert_eq!(
            run_send(send).unwrap_err(),
            "--resume currently requires --compress off"
        );
        for other in EXPERT_DELTA_FLAGS.map(|(_, flag)| flag).into_iter().chain([
            "--rq-authenticated-control",
            "--no-delta",
            "--rq-allow-unauthenticated-lab",
        ]) {
            let options = [&quic[..], &[other]].concat();
            for error in [
                parse_send("payload.bin", &options).err(),
                parse_recv(&options).err(),
            ] {
                let error = error.expect("the options exclude each other");
                assert!(error.contains("--resume"), "{error}");
                assert!(error.contains(other), "{error}");
            }
        }
        #[cfg(unix)]
        {
            let directory = tempfile::tempdir().expect("source directory");
            let link = directory.path().join("link");
            std::os::unix::fs::symlink(directory.path(), &link).expect("create link");
            let send = parse_send(link.to_str().expect("UTF-8 path"), &quic).unwrap();
            assert_eq!(
                run_send(send).unwrap_err(),
                "--resume requires a regular file or a directory"
            );
        }
    }

    #[test]
    fn quic_chunk_delta_cli_rejects_conflicts_before_source_or_network_io() {
        for flag in [
            "--quic-delta-chunks",
            "--quic-cdc-delta",
            "--quic-tree-delta",
            "--quic-resume",
        ] {
            for command in ["send", "recv", "serve"] {
                for conflict in [
                    "--no-delta",
                    "--rq-allow-unauthenticated-lab",
                    "--rq-cdc-delta",
                    "--quic-delta-chunks",
                    "--quic-cdc-delta",
                    "--quic-tree-delta",
                    "--quic-resume",
                ] {
                    if conflict == flag {
                        continue;
                    }
                    let mut argv = vec!["atp", command, "payload"];
                    if command == "send" {
                        argv.push("127.0.0.1:8472");
                    }
                    argv.extend(["--transport", "quic", flag, conflict]);
                    let resume_layout = match (flag, conflict) {
                        ("--quic-resume", layout) | (layout, "--quic-resume")
                            if matches!(layout, "--quic-tree-delta" | "--quic-cdc-delta") =>
                        {
                            Some(layout)
                        }
                        _ => None,
                    };
                    if let Some(layout) = resume_layout {
                        let parsed = Cli::try_parse_from(argv).expect("composable resume layout");
                        if let Command::Send(args) = parsed.command {
                            let mut remote = Vec::new();
                            append_remote_receiver_options(&args, &mut remote);
                            assert_eq!(remote, ["--quic-resume", layout]);
                        }
                        continue;
                    }
                    let error = Cli::try_parse_from(argv)
                        .err()
                        .expect("incompatible modes fail during parsing")
                        .to_string();
                    assert!(error.contains(flag), "{error}");
                    assert!(error.contains(conflict), "{error}");
                }
            }
            for transport in ["tcp", "rq", "auto"] {
                let send = SendArgs::try_parse_from([
                    "atp-send",
                    "source-must-not-be-read",
                    "target-must-not-be-resolved",
                    "--transport",
                    transport,
                    flag,
                    "--rq-auth-key-stdin",
                ])
                .expect("parse incompatible transport");
                assert_eq!(
                    run_send(send).expect_err("reject before source/stdin/DNS"),
                    format!("{flag} requires --transport quic")
                );
                let recv = RecvArgs::try_parse_from([
                    "atp-recv",
                    "destination-must-not-be-created",
                    "--transport",
                    transport,
                    flag,
                    "--rq-auth-key-stdin",
                ])
                .expect("parse incompatible receiver");
                assert_eq!(
                    run_recv(recv, false).expect_err("reject before stdin or bind"),
                    format!("{flag} requires --transport quic")
                );
            }
            for codec in ["zstd", "auto"] {
                let send = SendArgs::try_parse_from([
                    "atp-send",
                    "source-must-not-be-read",
                    "target-must-not-be-resolved",
                    "--transport",
                    "quic",
                    flag,
                    "--compress",
                    codec,
                ])
                .expect("parse incompatible compression");
                assert_eq!(
                    run_send(send).expect_err("raw delta mode rejects compression"),
                    format!("{flag} currently requires --compress off")
                );
            }
            let directory = tempfile::tempdir().expect("source directory");
            let file = directory.path().join("payload.bin");
            std::fs::write(&file, b"regular file").expect("write incompatible tree source");
            let (source, expected_shape) = if flag == "--quic-tree-delta" {
                (file.as_path(), "a directory")
            } else {
                (directory.path(), "one regular file")
            };
            for dry_run in [false, true] {
                let mut argv = vec![
                    "atp-send",
                    source.to_str().expect("UTF-8 path"),
                    "target-must-not-be-resolved",
                    "--transport",
                    "quic",
                    flag,
                    "--rq-auth-key-stdin",
                ];
                if dry_run {
                    argv.push("--dry-run");
                }
                let args = SendArgs::try_parse_from(argv).expect("parse incompatible source");
                let error = run_send(args).expect_err("reject unsupported source before stdin");
                assert!(
                    error.contains(&format!("{flag} requires {expected_shape}")),
                    "{error}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "tls")]
    fn quic_tree_delta_cli_accepts_an_offline_directory_plan() {
        let directory = tempfile::tempdir().expect("source directory");
        std::fs::write(directory.path().join("kept.txt"), b"tree contents")
            .expect("write source member");
        std::fs::write(directory.path().join("empty.txt"), b"").expect("write empty source member");
        let mut argv = vec![
            "atp-send",
            directory.path().to_str().expect("UTF-8 source path"),
            "target-must-not-be-resolved",
            "--transport",
            "quic",
            "--quic-tree-delta",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--dry-run",
        ];
        for resume in [false, true] {
            if resume {
                argv.push("--quic-resume");
            }
            let args =
                SendArgs::try_parse_from(argv.iter().copied()).expect("parse directory delta plan");
            run_send(args).expect("directory delta dry run needs no peer or TLS handshake");
        }
    }

    #[test]
    #[cfg(feature = "tls")]
    fn quic_resume_cli_accepts_an_offline_regular_file_plan() {
        let directory = tempfile::tempdir().expect("source directory");
        let source = directory.path().join("payload.bin");
        std::fs::write(&source, b"resumable contents").expect("write source");
        let args = SendArgs::try_parse_from([
            "atp-send",
            source.to_str().expect("UTF-8 source path"),
            "target-must-not-be-resolved",
            "--transport",
            "quic",
            "--quic-resume",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--dry-run",
        ])
        .expect("parse resumable file plan");
        run_send(args).expect("resume dry run needs no destination, peer, or TLS handshake");
    }

    #[test]
    fn rq_authenticated_control_cli_options_and_ssh_forwarding() {
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("shared key");
        for strict in [false, true] {
            for cdc in [false, true] {
                let mut argv = vec![
                    "atp-send",
                    "payload.bin",
                    "user@receiver:/destination",
                    "--transport",
                    "rq",
                    "--rq-auth-key-hex",
                    VALID_KEY_HEX,
                ];
                if strict {
                    argv.push("--rq-authenticated-control");
                }
                if cdc {
                    argv.push("--rq-cdc-delta");
                }
                let send = SendArgs::try_parse_from(argv).expect("parse RQ sender");
                let options = rq_cli_send_options(&send);
                assert_eq!(options.authenticated_control(), strict || cdc);
                assert_eq!(options.delta_chunks(), cdc);
                assert_eq!(options.cdc_delta(), cdc);
                let config = rq_send_config(&send).expect("shared-key configuration");
                assert!(config.enable_delta);
                assert_eq!(
                    config.symbol_auth_context.as_ref().unwrap().mode(),
                    asupersync::security::AuthMode::Strict
                );

                for command_name in ["recv", "serve"] {
                    let mut remote = vec![
                        "atp".to_string(),
                        command_name.to_string(),
                        "/destination".to_string(),
                        "--transport".to_string(),
                        "rq".to_string(),
                    ];
                    append_remote_receiver_options(&send, &mut remote);
                    let parsed = Cli::try_parse_from(remote.iter().map(String::as_str))
                        .expect("remote parses forwarded options");
                    let mut recv = match parsed.command {
                        Command::Recv(args) | Command::Serve(args) => args,
                        _ => panic!("expected receiver"),
                    };
                    assert_eq!(recv.rq_authenticated_control, strict);
                    let options = rq_cli_receive_options(&recv);
                    assert_eq!(options.authenticated_control(), strict || cdc);
                    assert_eq!(options.delta_chunks(), cdc);
                    assert_eq!(options.cdc_delta(), cdc);
                    assert!(!options.allow_special_files());
                    assert!(!options.sparse_files());
                    recv.allow_special_files = true;
                    recv.sparse_files = true;
                    let filesystem_options = rq_cli_receive_options(&recv);
                    assert!(filesystem_options.allow_special_files());
                    assert!(filesystem_options.sparse_files());
                    assert_eq!(filesystem_options.authenticated_control(), strict || cdc);
                    let limited = rq_cli_send_options(&send).with_bandwidth_limit(Some(65_536));
                    assert_eq!(limited.bandwidth_limit(), Some(65_536));
                    assert_eq!(limited.authenticated_control(), strict || cdc);

                    if !strict {
                        continue;
                    }
                    for shell in [RemoteShell::Posix, RemoteShell::Powershell] {
                        let mut command = ssh_base_command(&[], "user@receiver");
                        let encoded =
                            configure_remote_command(&mut command, &[], shell, &remote, Some(&key))
                                .expect("protected SSH command");
                        let body = match shell {
                            RemoteShell::Posix => {
                                assert!(encoded.contains("'--rq-authenticated-control'"));
                                assert!(encoded.contains("'--rq-auth-key-stdin'"));
                                encoded
                            }
                            RemoteShell::Powershell => {
                                let payload = encoded.split_whitespace().last().unwrap();
                                let bytes = STANDARD.decode(payload).expect("PowerShell payload");
                                let units = bytes
                                    .chunks_exact(2)
                                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                                    .collect::<Vec<_>>();
                                let script = String::from_utf16(&units).expect("PowerShell script");
                                for flag in ["--rq-authenticated-control", "--rq-auth-key-stdin"] {
                                    assert!(script.contains(&STANDARD.encode(flag.as_bytes())));
                                }
                                script
                            }
                            RemoteShell::Auto => unreachable!("resolved shells only"),
                        };
                        assert!(!body.contains(VALID_KEY_HEX));
                        assert!(!body.contains(&STANDARD.encode(VALID_KEY_HEX.as_bytes())));
                        assert!(!body.contains("--rq-auth-key-hex"));
                    }
                }
            }
        }
    }

    #[test]
    fn rq_authenticated_control_cli_rejects_conflicting_modes_before_io() {
        for command in ["send", "recv", "serve"] {
            for conflict in [
                "--no-delta",
                "--rq-allow-unauthenticated-lab",
                "--quic-delta-chunks",
                "--quic-cdc-delta",
                "--quic-tree-delta",
                "--quic-resume",
            ] {
                let mut argv = vec!["atp", command, "payload"];
                if command == "send" {
                    argv.push("127.0.0.1:8472");
                }
                argv.extend(["--transport", "rq", "--rq-authenticated-control", conflict]);
                let error = Cli::try_parse_from(argv)
                    .err()
                    .expect("conflicting mode must fail during parsing")
                    .to_string();
                assert!(error.contains("--rq-authenticated-control"), "{error}");
                assert!(error.contains(conflict), "{error}");
            }
        }
        for transport in ["tcp", "quic", "auto"] {
            let send = SendArgs::try_parse_from([
                "atp-send",
                "missing-source-must-not-be-read",
                "unresolved-target-must-not-be-contacted",
                "--transport",
                transport,
                "--rq-authenticated-control",
                "--rq-auth-key-stdin",
            ])
            .expect("parse sender transport mismatch");
            assert_eq!(
                run_send(send).expect_err("refuse before stdin, source walk, or DNS"),
                "--rq-authenticated-control requires --transport rq"
            );
            for persistent in [false, true] {
                let recv = RecvArgs::try_parse_from([
                    "atp-recv",
                    "unused-destination",
                    "--transport",
                    transport,
                    "--rq-authenticated-control",
                    "--rq-auth-key-stdin",
                ])
                .expect("parse receiver transport mismatch");
                assert_eq!(
                    run_recv(recv, persistent).expect_err("refuse before stdin, bind, or create"),
                    "--rq-authenticated-control requires --transport rq"
                );
            }
        }
    }

    #[test]
    fn rq_authenticated_control_cli_refuses_unsupported_sources_before_bootstrap() {
        let temp = tempfile::tempdir().expect("source directory");
        let source = temp.path().join("payload.bin");
        fs::write(&source, b"authenticated source").expect("source bytes");
        let tree_plan = SendArgs::try_parse_from([
            "atp-send",
            temp.path().to_str().unwrap(),
            "unresolved.invalid:/inbox",
            "--transport",
            "rq",
            "--rq-authenticated-control",
            "--rq-auth-key-stdin",
            "--dry-run",
        ])
        .unwrap();
        run_send(tree_plan).expect("directory preflight accepts strict control");
        #[cfg(unix)]
        {
            let source = temp.path().join("link.bin");
            std::os::unix::fs::symlink(temp.path().join("payload.bin"), &source).unwrap();
            for target in ["127.0.0.1:1", "user@example.invalid:/destination"] {
                for dry_run in [false, true] {
                    let mut argv = vec![
                        "atp-send",
                        source.to_str().expect("UTF-8 source"),
                        target,
                        "--transport",
                        "rq",
                        "--rq-authenticated-control",
                        "--rq-auth-key-stdin",
                    ];
                    if dry_run {
                        argv.push("--dry-run");
                    }
                    let args = SendArgs::try_parse_from(argv).expect("parse strict source request");
                    let error = run_send(args).expect_err("refuse before stdin or SSH bootstrap");
                    assert!(
                        error.contains(
                            "--rq-authenticated-control requires a regular file or directory"
                        ),
                        "{error}"
                    );
                }
            }
        }
        let args = SendArgs::try_parse_from([
            "atp-send",
            source.to_str().expect("UTF-8 source"),
            "target-must-not-be-resolved",
            "--transport",
            "rq",
            "--rq-authenticated-control",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
            "--dry-run",
        ])
        .expect("parse strict file plan");
        run_send(args).expect("supported file plan needs no peer or SSH bootstrap");
    }

    #[test]
    fn rq_authenticated_control_cli_missing_auth_stays_fatal_before_source_or_network() {
        let args = SendArgs::try_parse_from([
            "atp-send",
            "missing-source-must-not-be-read",
            "127.0.0.1:1",
            "--transport",
            "rq",
            "--rq-authenticated-control",
        ])
        .expect("parse strict sender without a key");
        let runtime = build_runtime(2).expect("sender runtime");
        for allow_unauthenticated_symbols in [false, true] {
            // A missing key in an already prepared configuration cannot turn
            // strict mode into either a legacy or lab transfer.
            let config = RqConfig {
                enable_delta: true,
                allow_unauthenticated_symbols,
                ..RqConfig::default()
            };
            let error = send_to_addr_with_transport(
                &runtime,
                &args,
                Transport::Rq,
                "127.0.0.1:1".parse().unwrap(),
                Some(&config),
                None,
            )
            .expect_err("strict key requirement precedes source access and connect");
            assert!(
                error.message.contains("strict symbol-authentication key"),
                "{error:?}"
            );
            assert!(!error.address_fallback_eligible);
            assert!(!error.transport_fallback_eligible);
        }

        let temp = tempfile::tempdir().expect("receiver fixture");
        let destination = temp.path().join("must-not-be-created");
        for persistent in [false, true] {
            let recv = RecvArgs::try_parse_from([
                "atp-recv",
                destination.to_str().expect("UTF-8 destination"),
                "--transport",
                "rq",
                "--rq-authenticated-control",
                "--rq-auth-key-hex",
                "",
                "--listen",
                "127.0.0.1:0",
            ])
            .expect("parse empty explicit receiver key");
            run_recv(recv, persistent).expect_err("empty key must fail before bind or create");
            assert!(!destination.exists());
        }
    }

    fn rq_authenticated_control_cli_transfer(
        source: &Path,
        destination: &Path,
        send_flags: &[&str],
        receive_flags: &[&str],
    ) -> (
        Result<serde_json::Value, SendTransportFailure>,
        Result<transport_rq::ReceiveReport, RqError>,
    ) {
        let mut sender_argv = vec![
            "atp-send",
            source.to_str().expect("UTF-8 source"),
            "127.0.0.1:1",
            "--transport",
            "rq",
            "--streams",
            "1",
            "--symbol-size",
            "256",
            "--max-block-size",
            "4096",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ];
        sender_argv.extend_from_slice(send_flags);
        let args = SendArgs::try_parse_from(sender_argv).expect("CLI sender mode");
        let mut receiver_argv = vec![
            "atp-recv",
            destination.to_str().expect("UTF-8 destination"),
            "--transport",
            "rq",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ];
        receiver_argv.extend_from_slice(receive_flags);
        let recv = RecvArgs::try_parse_from(receiver_argv).expect("CLI receiver mode");
        let options = rq_cli_receive_options(&recv);
        let mut config = rq_send_config(&args).expect("CLI shared-key configuration");
        config.accept_timeout = Duration::from_secs(5);
        config.delta_control_timeout = Duration::from_secs(5);
        let mut receive_config = config.clone();
        receive_config.enable_delta = !recv.no_delta;
        let dest = destination.to_path_buf();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let receiver = thread::spawn(move || {
            let runtime = build_runtime(2).expect("receiver runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("receiver Cx");
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("receiver listener");
                ready_tx
                    .send(listener.local_addr().expect("receiver address"))
                    .expect("publish bound receiver");
                asupersync::time::timeout(
                    cx.now(),
                    Duration::from_secs(20),
                    transport_rq::receive_once_with_options(
                        &cx,
                        &listener,
                        "127.0.0.1",
                        &dest,
                        receive_config,
                        "strict-cli-receiver",
                        options,
                    ),
                )
                .await
                .expect("receiver terminates")
            }))
        });
        let address = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("receiver readiness");
        let runtime = build_runtime(2).expect("sender runtime");
        let sent = send_to_addr_with_transport(
            &runtime,
            &args,
            Transport::Rq,
            address,
            Some(&config),
            None,
        );
        let received = receiver.join().expect("receiver thread");
        (sent, received)
    }

    #[test]
    fn rq_authenticated_control_cli_loopback_full_then_signed_noop() {
        let temp = tempfile::tempdir().expect("transfer fixture");
        let source = temp.path().join("payload.bin");
        let destination = temp.path().join("destination");
        fs::create_dir(&destination).expect("destination");
        let payload: Vec<_> = (0..16_519u32)
            .map(|index| index.wrapping_mul(1_664_525).rotate_left(3) as u8)
            .collect();
        fs::write(&source, &payload).expect("source bytes");
        let installed = destination.join("payload.bin");
        fs::write(
            &installed,
            b"previous destination must be replaced only after verification",
        )
        .expect("previous destination");
        let flags = ["--rq-authenticated-control"];
        let (sent, received) =
            rq_authenticated_control_cli_transfer(&source, &destination, &flags, &flags);
        let sent = sent.expect("strict CLI dispatch transfers full file");
        let received = received.expect("strict receiver commits");
        assert_eq!(sent["committed"], true);
        assert_eq!(sent["sha_ok"], true);
        assert_eq!(sent["merkle_ok"], true);
        assert_eq!(sent["bytes_sent"], payload.len() as u64);
        assert!(sent["symbols_sent"].as_u64().unwrap() > 0);
        assert!(received.committed);
        assert_eq!(received.bytes_received, payload.len() as u64);
        assert_eq!(fs::read(&installed).expect("installed file"), payload);
        assert_eq!(
            fs::metadata(&installed).unwrap().modified().unwrap(),
            fs::metadata(&source).unwrap().modified().unwrap()
        );

        let (sent, received) =
            rq_authenticated_control_cli_transfer(&source, &destination, &flags, &flags);
        let sent = sent.expect("signed no-op succeeds");
        let received = received.expect("signed no-op receipt");
        assert_eq!(sent["committed"], true);
        assert_eq!(sent["bytes_sent"], 0);
        assert_eq!(sent["symbols_sent"], 0);
        assert!(received.committed);
        assert_eq!(received.bytes_received, 0);
        assert_eq!(fs::read(&installed).expect("unchanged file"), payload);
    }

    #[test]
    fn rq_authenticated_control_cli_loopback_refuses_legacy_control_without_publish() {
        let temp = tempfile::tempdir().expect("transfer fixture");
        let source = temp.path().join("payload.bin");
        let destination = temp.path().join("destination");
        fs::create_dir(&destination).expect("destination");
        fs::write(&source, b"new authenticated content").expect("source bytes");
        let installed = destination.join("payload.bin");
        let previous = b"previous committed content";
        fs::write(&installed, previous).expect("previous destination");
        let strict = ["--rq-authenticated-control"];

        let (sent, received) =
            rq_authenticated_control_cli_transfer(&source, &destination, &strict, &[]);
        let failure = sent.expect_err("strict sender must refuse legacy full-object selection");
        assert!(!failure.address_fallback_eligible, "{failure:?}");
        assert!(!failure.transport_fallback_eligible, "{failure:?}");
        assert!(received.is_err());
        assert_eq!(
            fs::read(&installed).expect("preserved destination"),
            previous
        );

        let (sent, received) =
            rq_authenticated_control_cli_transfer(&source, &destination, &["--no-delta"], &strict);
        assert!(
            sent.is_err(),
            "strict receiver must refuse a legacy handshake"
        );
        assert!(matches!(received, Err(RqError::Authentication(_))));
        assert_eq!(
            fs::read(&installed).expect("preserved destination"),
            previous
        );
    }

    #[test]
    fn rq_fixed_delta_cli_maps_local_and_remote_peers_and_previews_without_stdin() {
        let dir = tempfile::tempdir().expect("source directory");
        let source = dir.path().join("data.bin");
        fs::write(&source, b"fixed chunks").expect("write source");
        let args = SendArgs::try_parse_from([
            "send",
            source.to_str().unwrap(),
            "peer:/receiver",
            "--transport=rq",
            "--rq-delta-chunks",
            "--rq-auth-key-stdin",
            "--dry-run",
        ])
        .unwrap();
        let send = rq_cli_send_options(&args);
        assert!(send.authenticated_control() && send.delta_chunks() && !send.cdc_delta());
        let mut forwarded = Vec::new();
        append_remote_receiver_options(&args, &mut forwarded);
        assert_eq!(forwarded, ["--rq-delta-chunks"]);
        run_send(args).expect("offline plan with credentials deferred to transfer time");
        for command in ["recv", "serve"] {
            let cli = Cli::try_parse_from([
                "atp",
                command,
                "inbox",
                "--transport=rq",
                "--rq-delta-chunks",
            ])
            .unwrap();
            let (Command::Recv(args) | Command::Serve(args)) = cli.command else {
                panic!("expected receiver");
            };
            let recv = rq_cli_receive_options(&args);
            assert!(recv.authenticated_control() && recv.delta_chunks() && !recv.cdc_delta());
        }
        for conflict in [
            "--no-delta",
            "--rq-allow-unauthenticated-lab",
            "--rq-cdc-delta",
            "--quic-delta-chunks",
        ] {
            assert!(
                SendArgs::try_parse_from(["send", "file", "peer", "--rq-delta-chunks", conflict])
                    .is_err()
            );
        }
        let invalid = SendArgs::try_parse_from([
            "send",
            "missing",
            "peer",
            "--transport=auto",
            "--rq-delta-chunks",
        ])
        .unwrap();
        assert_eq!(
            run_send(invalid).unwrap_err(),
            "--rq-delta-chunks requires --transport rq"
        );
    }

    #[test]
    fn rq_cdc_delta_cli_is_explicit_authenticated_and_forwarded() {
        for enabled in [false, true] {
            let mut argv = vec![
                "atp-send",
                "payload.bin",
                "user@receiver:/destination",
                "--transport",
                "rq",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ];
            if enabled {
                argv.push("--rq-cdc-delta");
            }
            let send = SendArgs::try_parse_from(argv).expect("parse RQ delta sender");
            let config = rq_send_config(&send).expect("authenticated RQ config");
            assert_eq!(send.rq_cdc_delta, enabled);
            assert!(config.enable_delta);
            assert!(config.symbol_auth_context.is_some());
            assert!(config.metadata_policy.preserve_timestamps);
            let mut remote_options = Vec::new();
            append_remote_receiver_options(&send, &mut remote_options);
            assert_eq!(
                remote_options,
                if enabled {
                    vec!["--rq-cdc-delta".to_string()]
                } else {
                    Vec::new()
                }
            );

            for command in ["recv", "serve"] {
                let mut argv = vec!["atp", command, "destination", "--transport", "rq"];
                if enabled {
                    argv.push("--rq-cdc-delta");
                }
                let parsed = Cli::try_parse_from(argv).expect("parse RQ delta receiver");
                let recv = match parsed.command {
                    Command::Recv(args) | Command::Serve(args) => args,
                    _ => panic!("expected receiver"),
                };
                let options = rq_cli_receive_options(&recv);
                assert_eq!(options.cdc_delta(), enabled);
                assert_eq!(options.delta_chunks(), enabled);
                assert_eq!(options.authenticated_control(), enabled);
                assert!(!options.allow_special_files());
                assert!(!options.sparse_files());
            }
        }
    }

    #[test]
    fn rq_cdc_delta_cli_rejects_conflicting_modes_before_io() {
        for command in ["send", "recv", "serve"] {
            for conflict in ["--no-delta", "--rq-allow-unauthenticated-lab"] {
                let mut argv = vec!["atp", command, "payload"];
                if command == "send" {
                    argv.push("127.0.0.1:8472");
                }
                argv.extend(["--transport", "rq", "--rq-cdc-delta", conflict]);
                let error = Cli::try_parse_from(argv)
                    .err()
                    .expect("contradictory mode must fail during parsing")
                    .to_string();
                assert!(error.contains("--rq-cdc-delta"), "{error}");
                assert!(error.contains(conflict), "{error}");
            }
        }
        for transport in ["tcp", "quic", "auto"] {
            let send = SendArgs::try_parse_from([
                "atp-send",
                "missing-source-must-not-be-read",
                "unresolved-target-must-not-be-contacted",
                "--transport",
                transport,
                "--rq-cdc-delta",
                "--rq-auth-key-stdin",
            ])
            .expect("parse transport mismatch");
            assert_eq!(
                run_send(send).expect_err("refuse before stdin, source walk, or DNS"),
                "--rq-cdc-delta requires --transport rq"
            );
            let recv = RecvArgs::try_parse_from([
                "atp-recv",
                "unused-destination",
                "--transport",
                transport,
                "--rq-cdc-delta",
                "--rq-auth-key-stdin",
            ])
            .expect("parse receiver transport mismatch");
            assert_eq!(
                run_recv(recv, false)
                    .expect_err("refuse before stdin, bind, or destination create"),
                "--rq-cdc-delta requires --transport rq"
            );
        }
        let directory = tempfile::tempdir().expect("source directory");
        for dry_run in [false, true] {
            let mut argv = vec![
                "atp-send",
                directory.path().to_str().expect("UTF-8 temporary path"),
                "unresolved-target-must-not-be-contacted",
                "--transport",
                "rq",
                "--rq-cdc-delta",
                "--rq-auth-key-stdin",
            ];
            if dry_run {
                argv.push("--dry-run");
            }
            let args = SendArgs::try_parse_from(argv).expect("parse directory CDC request");
            let error = run_send(args).expect_err("CDC requires one regular source file");
            assert!(
                error.contains("--rq-cdc-delta requires one regular file"),
                "{error}"
            );
        }
    }

    /// asupersync-sizeku: exercise the same dispatch and receiver options as
    /// the CLI, including authenticated full fallback, shifted-tail reuse, and
    /// a live no-op. Payload counts must show CDC was selected, while the
    /// installed file retains the CLI's ordinary metadata policy.
    #[test]
    fn rq_cdc_delta_cli_loopback_transfers_changed_content_and_metadata() {
        let temp = tempfile::tempdir().expect("temporary transfer directory");
        let source_dir = temp.path().join("source");
        let destination = temp.path().join("destination");
        fs::create_dir_all(&source_dir).expect("source directory");
        fs::create_dir_all(&destination).expect("destination directory");
        let source = source_dir.join("payload.bin");
        let mut state = 0x6a09_e667_f3bc_c909u64;
        let baseline: Vec<u8> = (0..2 * 1024 * 1024 + 197)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let write_source = |bytes: &[u8], modified_secs| {
            fs::write(&source, bytes).expect("source bytes");
            fs::File::options()
                .write(true)
                .open(&source)
                .expect("open source metadata")
                .set_times(
                    fs::FileTimes::new()
                        .set_modified(UNIX_EPOCH + Duration::from_secs(modified_secs)),
                )
                .expect("set source mtime");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&source, fs::Permissions::from_mode(0o640))
                    .expect("set source permissions");
            }
        };
        let transfer = |chunk_mode: &str| {
            let mut args = SendArgs::try_parse_from([
                "atp-send",
                source.to_str().expect("UTF-8 source"),
                "127.0.0.1:1",
                "--transport",
                "rq",
                chunk_mode,
                "--streams",
                "1",
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ])
            .expect("parse actual CLI sender mode");
            let recv = RecvArgs::try_parse_from([
                "atp-recv",
                destination.to_str().expect("UTF-8 destination"),
                "--transport",
                "rq",
                chunk_mode,
                "--rq-auth-key-hex",
                VALID_KEY_HEX,
            ])
            .expect("parse actual CLI receiver mode");
            let options = rq_cli_receive_options(&recv);
            let mut config = rq_send_config(&args).expect("CLI authentication and metadata config");
            config.accept_timeout = Duration::from_secs(15);
            config.delta_control_timeout = Duration::from_secs(15);
            let receive_config = config.clone();
            let dest = destination.clone();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
            let receiver = thread::spawn(move || {
                let runtime = build_runtime(2).expect("receiver runtime");
                runtime.block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("receiver Cx");
                    let listener = TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("receiver listener");
                    ready_tx
                        .send(listener.local_addr().expect("receiver address"))
                        .expect("publish bound receiver");
                    asupersync::time::timeout(
                        cx.now(),
                        Duration::from_secs(30),
                        transport_rq::receive_once_with_options(
                            &cx,
                            &listener,
                            "127.0.0.1",
                            &dest,
                            receive_config,
                            "cdc-cli-receiver",
                            options,
                        ),
                    )
                    .await
                    .expect("receiver terminates")
                }))
            });
            let address = ready_rx
                .recv_timeout(Duration::from_secs(15))
                .expect("receiver readiness");
            args.target = address.to_string();
            let runtime = build_runtime(2).expect("sender runtime");
            let sent = send_to_addr_with_transport(
                &runtime,
                &args,
                Transport::Rq,
                address,
                Some(&config),
                None,
            )
            .expect("CLI dispatch transfers successfully");
            let received = receiver
                .join()
                .expect("receiver thread")
                .expect("receiver commits");
            assert_eq!(sent["committed"], true);
            assert_eq!(sent["sha_ok"], true);
            assert_eq!(sent["merkle_ok"], true);
            assert!(received.committed);
            (sent, received)
        };

        write_source(&baseline, 1_700_000_000);
        let (sent, received) = transfer("--rq-cdc-delta");
        assert_eq!(sent["bytes_sent"], baseline.len() as u64);
        assert_eq!(received.bytes_received, baseline.len() as u64);

        let insertion = 512 * 1024 + 123;
        let mut updated = baseline[..insertion].to_vec();
        updated.extend_from_slice(&[0x5a; 713]);
        updated.extend_from_slice(&baseline[insertion..]);
        write_source(&updated, 1_700_000_010);
        let (sent, received) = transfer("--rq-cdc-delta");
        let changed_bytes = sent["bytes_sent"].as_u64().expect("transmitted byte count");
        assert!(
            changed_bytes > 0,
            "the inserted content must cross the connection"
        );
        assert!(
            changed_bytes < updated.len() as u64 / 4,
            "CDC must reuse the shifted tail; sent {changed_bytes} bytes"
        );
        assert_eq!(received.bytes_received, changed_bytes);
        assert_eq!(sent["symbols_sent"], 0);
        let installed = destination.join("payload.bin");
        assert_eq!(fs::read(&installed).expect("installed content"), updated);
        assert_eq!(
            fs::metadata(&installed).unwrap().modified().unwrap(),
            fs::metadata(&source).unwrap().modified().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }

        let (sent, received) = transfer("--rq-cdc-delta");
        assert_eq!(sent["bytes_sent"], 0);
        assert_eq!(received.bytes_received, 0);
        assert_eq!(
            fs::read(&installed).expect("unchanged installed content"),
            updated
        );
        // The same public CLI dispatch can ask for fixed chunks. The installed
        // random file has none of these chunks, so every saving is first-copy
        // fan-out from authenticated payload, including the short final chunk.
        let chunk_bytes = 1024 * 1024 - 12;
        let mut repeated = vec![0x22; 3 * chunk_bytes];
        repeated.extend_from_slice(b"tail");
        write_source(&repeated, 1_700_000_020);
        let (sent, received) = transfer("--rq-delta-chunks");
        assert_eq!(sent["bytes_sent"], chunk_bytes as u64 + 4);
        assert_eq!(sent["symbols_sent"], 0);
        assert_eq!(received.bytes_received, chunk_bytes as u64 + 4);
        assert_eq!(fs::read(&installed).unwrap(), repeated);

        let remaining: Vec<_> = fs::read_dir(&destination)
            .expect("destination entries")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(remaining, vec![std::ffi::OsString::from("payload.bin")]);
    }

    #[test]
    fn rq_dry_run_accepts_the_same_hardlink_topology_as_send() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let source = temp.path().join("payload");
        fs::create_dir(&source).expect("source root");
        fs::write(source.join("primary.bin"), b"same inode").expect("primary file");
        fs::hard_link(source.join("primary.bin"), source.join("duplicate.bin"))
            .expect("hardlink duplicate");
        let source_arg = source.to_str().expect("UTF-8 temp path");
        let args = SendArgs::try_parse_from([
            "atp-send",
            source_arg,
            "127.0.0.1:8472",
            "--transport",
            "rq",
            "--rq-auth-key-hex",
            VALID_KEY_HEX,
        ])
        .expect("parse RQ dry-run args");

        run_send_dry_run(&args).expect("dry-run and real send both preserve hardlink topology");
    }

    #[test]
    fn cached_delta_match_never_commits_without_live_receiver_receipt() {
        assert!(cached_delta_match_requires_live_transfer(
            DeltaResyncMode::AlreadyInSync
        ));
        assert!(!cached_delta_match_requires_live_transfer(
            DeltaResyncMode::DeltaChunks
        ));
    }

    #[test]
    fn user_sources_reject_reserved_delta_names_recursively() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let source = temp.path().join("payload");
        fs::create_dir(&source).expect("source directory");
        fs::write(source.join("ordinary.bin"), b"ok").expect("ordinary source file");
        validate_user_transfer_namespace(&source).expect("ordinary source namespace");

        let reserved = source.join(".AsUpErSyNc-AtP-DeLtA-PaCkAgE-user");
        fs::create_dir(&reserved).expect("reserved fixture directory");
        let error = validate_user_transfer_namespace(&source)
            .expect_err("reserved package namespace must reject before transfer");
        assert!(error.contains("reserved ATP delta namespace"));

        let state_root = temp.path().join(DELTA_STATE_DIR);
        fs::create_dir(&state_root).expect("reserved state fixture");
        assert!(validate_user_transfer_namespace(&state_root).is_err());
    }

    #[test]
    fn transfer_size_limit_accepts_exact_and_rejects_limit_plus_one() {
        enforce_transfer_size("test source", 8, 8).expect("exact size limit");
        let error = enforce_transfer_size("test source", 9, 8)
            .expect_err("dry-run size limit plus one must reject");
        assert!(error.contains("exceeds --max-bytes 8"));
    }

    #[test]
    fn delta_snapshot_enforces_logical_and_encoded_max_bytes() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let source = temp.path().join("payload.bin");
        fs::write(&source, b"123456789").expect("source fixture");
        let error = build_delta_source_snapshot(&source, 8)
            .expect_err("sender snapshot must enforce max bytes while reading");
        assert!(error.contains("exceeds 8 byte limit"));

        fs::write(&source, b"").expect("empty source fixture");
        let error = build_delta_source_snapshot(&source, 0)
            .expect_err("encoded delta object overhead must enforce max bytes");
        assert!(error.contains("encoded delta object size"));

        let repeated = vec![0x5a; 8 * 1024];
        let files = vec![
            DeltaTreeFile {
                rel_path: "tree/a.bin".to_string(),
                bytes: repeated.clone(),
            },
            DeltaTreeFile {
                rel_path: "tree/b.bin".to_string(),
                bytes: repeated,
            },
        ];
        let encoded = encode_delta_tree_object(&files).expect("encode repeated payload tree");
        let encoded_limit = u64::try_from(encoded.len()).expect("encoded fixture length");
        assert!(encoded_limit < 16 * 1024);
        let error = decode_delta_tree_object(&encoded, encoded_limit)
            .expect_err("logical decoded size above max bytes must reject");
        assert!(error.contains("logical file size"));

        let error = decode_delta_tree_object(&encoded, encoded_limit - 1)
            .expect_err("encoded object above max bytes must reject before decode");
        assert!(error.contains("encoded delta object size"));

        let payload = b"123456789".to_vec();
        let snapshot = one_chunk_delta_snapshot("max-bytes-test", payload.clone());
        let mut store = DeltaChunkStore::new();
        store
            .insert(&payload)
            .expect("insert reconstruction fixture");
        let error = reconstruct_delta_object_bytes(&snapshot.manifest, &store, 8)
            .expect_err("reconstruction must enforce receiver max bytes");
        assert!(error.contains("exceeds 8 byte limit"));
    }

    #[test]
    fn delta_commit_retry_removes_staging_and_backup_artifacts() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let dest = temp.path().join("dest");
        let old_root = dest.join("tree");
        fs::create_dir_all(&old_root).expect("old destination tree");
        fs::write(old_root.join("payload.bin"), b"old").expect("old destination file");

        let files = vec![DeltaTreeFile {
            rel_path: "tree/payload.bin".to_string(),
            bytes: b"new".to_vec(),
        }];
        let encoded = encode_delta_tree_object(&files).expect("encode replacement tree");
        let object_sha256_hex = hex::encode(Sha256::digest(&encoded));
        commit_delta_tree_files(
            &dest,
            &files,
            &object_sha256_hex,
            DEFAULT_MAX_TRANSFER_BYTES,
        )
        .expect("commit replacement tree");
        assert_eq!(fs::read(old_root.join("payload.bin")).unwrap(), b"new");

        let state_dir = dest.join(DELTA_STATE_DIR);
        let names = fs::read_dir(&state_dir)
            .expect("delta state directory")
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(!names.iter().any(|name| name.starts_with("staging-")));
        let backup_dir = state_dir.join("backups");
        assert_eq!(
            fs::read_dir(&backup_dir).expect("backup directory").count(),
            0
        );

        commit_delta_tree_files(
            &dest,
            &files,
            &object_sha256_hex,
            DEFAULT_MAX_TRANSFER_BYTES,
        )
        .expect("idempotent retry of committed tree");
    }

    #[test]
    fn sender_delta_package_guard_removes_successful_package() {
        let package_root =
            create_unique_delta_package_root(&"a".repeat(64)).expect("temporary delta package");
        fs::write(package_root.join("payload"), b"test").expect("package fixture");
        let mut guard = DeltaPackageRootGuard::new(package_root.clone()).expect("package guard");
        guard.cleanup().expect("remove sender package");
        assert!(!package_root.exists());
    }

    #[test]
    fn delta_paths_reject_windows_aliases_before_materialization() {
        validate_delta_rel_path("nested/payload.bin").expect("portable delta path");
        for path in [
            "NUL.txt",
            "nested/COM1.log",
            "trailing.",
            "trailing ",
            "alternate:stream",
            ".asupersync-atp-delta-v1/state.json",
            ".ASUPERSYNC-ATP-DELTA-V1/state.json",
            ".AsUpErSyNc-AtP-DeLtA-PaCkAgE-1/payload",
        ] {
            assert!(
                validate_delta_rel_path(path).is_err(),
                "Windows-unsafe delta path {path:?} must fail closed"
            );
        }

        assert!(validate_distinct_delta_paths(["Docs/Readme", "docs/README"]).is_err());
        assert!(
            validate_distinct_delta_paths(["root/Foo/a", "root/foo/b"]).is_err(),
            "case-colliding directory prefixes must reject before Windows materialization"
        );
    }

    #[test]
    fn delta_package_payload_names_are_exact_and_canonical() {
        let target = "a".repeat(64);
        let base = "b".repeat(64);
        let chunk = canonical_delta_chunk_file_name(&target).expect("canonical chunk name");
        let ops = canonical_delta_ops_file_name(&target, &base).expect("canonical ops name");
        require_canonical_delta_file_name(&chunk, &chunk, "chunk").expect("exact chunk name");
        require_canonical_delta_file_name(&ops, &ops, "ops").expect("exact ops name");

        for malicious in [
            "../payload.chunk",
            "/payload.chunk",
            "C:\\payload.chunk",
            "payload:stream",
            "nested/payload.chunk",
            "nested\\payload.chunk",
        ] {
            assert!(
                require_canonical_delta_file_name(malicious, &chunk, "chunk").is_err(),
                "malicious package filename {malicious:?} must reject"
            );
        }
        assert!(canonical_delta_chunk_file_name(&target.to_ascii_uppercase()).is_err());
        assert!(
            require_canonical_delta_file_name(&format!("{}.bin", target), &chunk, "chunk").is_err()
        );
    }

    #[test]
    fn delta_object_counts_are_bounded_by_remaining_body_before_reserve() {
        let mut huge_file_count = DELTA_TREE_OBJECT_MAGIC.to_vec();
        put_u64(&mut huge_file_count, 1_000_001);
        let error = decode_delta_tree_object(&huge_file_count, DEFAULT_MAX_TRANSFER_BYTES)
            .expect_err("huge count with tiny body must reject before allocation");
        assert!(error.contains("file count") || error.contains("payload count"));

        let mut huge_payload_count = DELTA_TREE_OBJECT_MAGIC.to_vec();
        put_u64(&mut huge_payload_count, 1);
        put_len_prefixed(&mut huge_payload_count, b"root/file").expect("test path");
        put_u64(&mut huge_payload_count, 0);
        huge_payload_count.extend_from_slice(&sha256_array(&[]));
        put_u64(&mut huge_payload_count, 1_000_000);
        let error = decode_delta_tree_object(&huge_payload_count, DEFAULT_MAX_TRANSFER_BYTES)
            .expect_err("huge payload count with tiny body must reject before allocation");
        assert!(error.contains("payload count"));

        let mut huge_op_count = DELTA_SUBDELTA_OPS_MAGIC.to_vec();
        put_u64(&mut huge_op_count, 1_000_000);
        let error = validate_subdelta_op_count_before_decode(&huge_op_count)
            .expect_err("huge sub-delta op count must reject before decoder allocation");
        assert!(error.contains("op count"));
    }

    #[test]
    fn delta_exact_file_reader_rejects_declared_limit_plus_one() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let path = temp.path().join("payload.chunk");
        fs::write(&path, b"123456789").expect("write oversized fixture");
        let error = read_delta_file_exact_before(&path, 8, 8, None, "read test chunk")
            .expect_err("declared size plus one must reject");
        assert!(error.contains("exceeds 8 byte limit"));

        let error = read_delta_file_exact_before(&path, 9, 8, None, "read test chunk")
            .expect_err("declared size above hard cap must reject before read");
        assert!(error.contains("declared size 9 exceeds 8 byte limit"));
    }

    #[test]
    fn empty_directory_delta_snapshot_selects_capability_fallback() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let error = collect_delta_tree_files(temp.path(), DEFAULT_MAX_TRANSFER_BYTES)
            .expect_err("empty directory must not produce an unappliable delta object");
        assert!(matches!(
            error,
            DeltaSnapshotFailure::UnsupportedCapability(_)
        ));
    }

    #[test]
    fn full_transfer_ignores_only_capability_limited_delta_refresh() {
        assert!(
            finish_delta_refresh(
                0,
                Err(DeltaSnapshotFailure::unsupported("unsupported metadata"))
            )
            .is_ok()
        );
        assert!(
            finish_delta_refresh(0, Err(DeltaSnapshotFailure::fatal("tampered state"))).is_err()
        );
        assert!(
            finish_delta_refresh(
                1,
                Err(DeltaSnapshotFailure::unsupported("unsupported metadata"))
            )
            .is_err()
        );
    }

    #[test]
    fn persistent_tcp_receive_serializes_destination_commits() {
        assert_eq!(
            tcp_receive_config(1024, true, false, false).max_active_connections,
            1
        );
        assert_eq!(
            tcp_receive_config(1024, true, true, false).max_active_connections,
            TransferConfig::default().max_active_connections
        );
    }

    #[test]
    fn ssh_receiver_port_comes_from_the_selected_transport() {
        for (transport, marker) in [
            (Transport::Tcp, "tcp"),
            (Transport::Rq, "rq control"),
            (Transport::Quic, "quic"),
        ] {
            for endpoint in ["0.0.0.0:35219", "[::]:35219"] {
                let line = format!("atp: {marker} listening on {endpoint}, dest /inbox");
                assert_eq!(remote_ready_port(&line, transport, 0), Some(Ok(35219)));
                assert_eq!(remote_ready_port(&line, transport, 35219), Some(Ok(35219)));
                assert!(remote_ready_port(&line, transport, 8472).unwrap().is_err());
            }
        }
        let rq = "atp: rq control listening on [::1]:4001 (udp on ::1), dest /inbox";
        assert_eq!(remote_ready_port(rq, Transport::Rq, 0), Some(Ok(4001)));
        assert_eq!(remote_ready_port(rq, Transport::Tcp, 0), None);
        for line in [
            "Welcome to the SSH server",
            "atp: delta state sidecar listening on 127.0.0.1:8473",
        ] {
            assert_eq!(remote_ready_port(line, Transport::Tcp, 0), None);
        }
        for line in [
            "atp.exe : atp: tcp listening on 127.0.0.1:8472, dest inbox",
            r#"<S S="Error">atp: tcp listening on 127.0.0.1:8472, dest inbox</S>"#,
        ] {
            assert_eq!(remote_ready_port(line, Transport::Tcp, 0), Some(Ok(8472)));
            assert_eq!(
                remote_ready_port(line, Transport::Tcp, 8472),
                Some(Ok(8472))
            );
        }
        let legacy = "atp: listening on 127.0.0.1:8472";
        assert_eq!(
            remote_ready_port(legacy, Transport::Tcp, 8472),
            Some(Ok(8472))
        );
        assert_eq!(remote_ready_port(legacy, Transport::Tcp, 0), None);
        for endpoint in ["127.0.0.1:0", "missing-port", "127.0.0.1:65536"] {
            let line = format!("atp: tcp listening on {endpoint}, dest /inbox");
            assert!(
                remote_ready_port(&line, Transport::Tcp, 0)
                    .unwrap()
                    .is_err()
            );
        }
    }

    #[test]
    fn ssh_bootstrap_rejects_windows_shell_paths() {
        assert!(RemoteTarget::parse(r"host:C:\inbox").is_some());
        for path in [
            r"C:\inbox",
            "D:/inbox",
            r"\\server\share\inbox",
            r"bin\atp.exe",
        ] {
            let error = validate_posix_ssh_path("test", path)
                .expect_err("Windows path must reject before SSH bootstrap");
            assert!(error.contains("directly on Windows"));
        }
        for path in ["/srv/inbox", "~/bin/atp", "./bin/atp"] {
            validate_posix_ssh_path("test", path).expect("POSIX path");
        }
    }

    #[cfg(unix)]
    #[test]
    fn delta_path_guard_rejects_symlink_ancestor_before_create() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("temporary directory");
        let target = temp.path().join("target");
        fs::create_dir(&target).expect("target directory");
        let link = temp.path().join("link");
        symlink(&target, &link).expect("create symlink");
        let destination = link.join("must-not-exist");

        assert!(ensure_delta_path_chain(&destination, "test create").is_err());
        assert!(!target.join("must-not-exist").exists());
    }

    #[cfg(windows)]
    #[test]
    fn delta_path_guard_rejects_junction_ancestor_before_create() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let target = temp.path().join("target");
        fs::create_dir(&target).expect("target directory");
        let junction = temp.path().join("junction");
        let status = ProcessCommand::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(&target)
            .status()
            .expect("run mklink /J");
        assert!(
            status.success(),
            "mklink /J must succeed so the Windows junction guard is actually tested: {status}"
        );
        let destination = junction.join("must-not-exist");

        assert!(ensure_delta_path_chain(&destination, "test create").is_err());
        assert!(!target.join("must-not-exist").exists());
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_fd_limit_setup_is_a_noop() {
        raise_fd_limit();
    }

    const VALID_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[cfg(feature = "tls")]
    #[test]
    fn pem_file_loaders_keep_first_key_and_reject_bad_input() {
        let directory = tempfile::tempdir().expect("PEM test directory");
        let cert_path = directory.path().join("chain.pem");
        let key_path = directory.path().join("key.pem");
        let cert = include_bytes!("../../tests/fixtures/tls/server.crt");
        fs::write(
            &cert_path,
            [cert.as_slice(), b"\n", cert.as_slice()].concat(),
        )
        .unwrap();
        let chain = load_cert_chain(&cert_path).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], chain[1]);

        // The file loader selects the first format encountered, unlike
        // tls::PrivateKey::from_pem's PKCS#8-first policy.
        let first = b"-----BEGIN EC PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----\n";
        let second = b"-----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n";
        fs::write(&key_path, [first.as_slice(), second.as_slice()].concat()).unwrap();
        let key = load_private_key(&key_path).unwrap();
        assert!(matches!(key, rustls::pki_types::PrivateKeyDer::Sec1(_)));
        assert_eq!(key.secret_der(), &[1, 2, 3]);

        let malformed = b"-----BEGIN PRIVATE KEY-----\n!invalid!\n-----END PRIVATE KEY-----\n";
        fs::write(&key_path, [first.as_slice(), malformed.as_slice()].concat()).unwrap();
        assert_eq!(
            load_private_key(&key_path).unwrap().secret_der(),
            &[1, 2, 3]
        );
        fs::write(&key_path, malformed).unwrap();
        assert!(
            load_private_key(&key_path)
                .unwrap_err()
                .contains("parse key")
        );
        fs::write(&key_path, cert).unwrap();
        assert!(
            load_private_key(&key_path)
                .unwrap_err()
                .contains("no private key")
        );
        fs::write(&cert_path, malformed).unwrap();
        assert!(
            load_cert_chain(&cert_path)
                .unwrap_err()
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
            fs::write(&path, pem).unwrap();
            assert_eq!(
                load_private_key(&path).unwrap_err(),
                format!("parse key in {}: {expected}", path.display())
            );
            assert_eq!(
                load_cert_chain(&path).unwrap_err(),
                format!("parse certs in {}: {expected}", path.display())
            );
        }
    }

    #[cfg(feature = "tls")]
    const QUIC_PINNED_LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWigAwIBAgIUTQyiZ96ufyKHVqRYRZBXpRQABGMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAUMRIwEAYDVQQDDAlhdHBxLXRlc3QwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBbxlDvlrJDWhuXLXcrwcK4\n\
eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hdo4GSMIGPMBoGA1UdEQQTMBGCCWxv\n\
Y2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA\n\
MA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUTWWIxYJyvXlJNVcDd8An36rhuMQw\n\
HwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNzvtYwCgYIKoZIzj0EAwIDRwAw\n\
RAIgOkNWPyvljX7zxCWN9sJ/rpX7XV5ubXvNrPdV70sF8oECIGtMuJr6XEmcump1\n\
YuX2YYZ2gAU6aNU/up/PediXcN5u\n\
-----END CERTIFICATE-----\n";

    #[cfg(feature = "tls")]
    fn parse_quic_pinned_leaf_cert() -> rustls::pki_types::CertificateDer<'static> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};

        let mut reader = std::io::BufReader::new(QUIC_PINNED_LEAF_CERT_PEM.as_bytes());
        CertificateDer::pem_reader_iter(&mut reader)
            .next()
            .expect("one cert")
            .expect("valid cert pem")
    }

    #[test]
    fn rq_auth_key_hex_accepts_valid_32_byte_key_and_normalizes_case() {
        let upper = VALID_KEY_HEX.to_ascii_uppercase();

        assert_eq!(
            normalize_rq_auth_key_hex(&upper),
            Ok(VALID_KEY_HEX.to_string())
        );
        assert!(auth_key_from_hex(VALID_KEY_HEX).is_ok());
    }

    #[test]
    fn rq_auth_key_hex_rejects_wrong_length_non_hex_and_weak_keys() {
        assert!(normalize_rq_auth_key_hex("abcd").is_err());
        assert!(normalize_rq_auth_key_hex(&"g".repeat(AUTH_KEY_SIZE * 2)).is_err());
        assert!(normalize_rq_auth_key_hex(&"00".repeat(AUTH_KEY_SIZE)).is_err());
    }

    #[test]
    fn direct_rq_requires_auth_or_explicit_lab_override() {
        let missing = match rq_config(1024, 1024, 1, 512 * 1024, 1.0, 0.0, 2, None, false) {
            Ok(_) => panic!("direct rq without auth must fail closed"),
            Err(err) => err,
        };
        assert!(missing.contains("requires symbol authentication"));

        assert!(
            rq_config(
                1024,
                1024,
                1,
                512 * 1024,
                1.0,
                0.0,
                2,
                Some(VALID_KEY_HEX),
                false
            )
            .is_ok()
        );
        assert!(rq_config(1024, 1024, 1, 512 * 1024, 1.0, 0.0, 2, None, true).is_ok());
    }

    #[test]
    fn rq_config_applies_max_block_size_for_e4_sweeps() {
        let config = rq_config(
            10 * 1024 * 1024,
            1024,
            4,
            512 * 1024,
            1.0,
            2.0,
            2,
            Some(VALID_KEY_HEX),
            false,
        )
        .expect("authenticated rq config should build");

        assert_eq!(config.max_block_size, 512 * 1024);
        assert_eq!(config.max_block_size / usize::from(config.symbol_size), 512);
        assert_eq!(config.udp_fanout, 4);
        assert_eq!(config.round0_loss_target, 0.02);
    }

    #[test]
    fn max_block_size_arg_accepts_auto_and_numeric_overrides() {
        assert_eq!("auto".parse::<MaxBlockSizeArg>(), Ok(MaxBlockSizeArg::Auto));
        assert_eq!("AUTO".parse::<MaxBlockSizeArg>(), Ok(MaxBlockSizeArg::Auto));
        assert_eq!(
            (512 * 1024).to_string().parse::<MaxBlockSizeArg>(),
            Ok(MaxBlockSizeArg::Bytes(512 * 1024))
        );
        assert_eq!(
            "512KiB".parse::<MaxBlockSizeArg>(),
            Ok(MaxBlockSizeArg::Bytes(512 * 1024))
        );
        assert_eq!(
            "8M".parse::<MaxBlockSizeArg>(),
            Ok(MaxBlockSizeArg::Bytes(8 * 1024 * 1024))
        );
        assert_eq!("0".parse::<MaxBlockSizeArg>(), Ok(MaxBlockSizeArg::Auto));
        assert_eq!("0b".parse::<MaxBlockSizeArg>(), Ok(MaxBlockSizeArg::Auto));
        assert_eq!(
            "not-bytes".parse::<MaxBlockSizeArg>(),
            Err(
                "invalid --max-block-size \"not-bytes\": expected positive bytes, auto, 0, or K/M/G suffix"
                    .to_string()
            )
        );
    }

    #[test]
    fn max_block_size_clap_parser_accepts_auto_and_zero() {
        let send_auto = SendArgs::try_parse_from([
            "send",
            "/tmp/source",
            "127.0.0.1:8472",
            "--max-block-size",
            "auto",
        ])
        .expect("send parser should accept auto max-block-size");
        assert_eq!(send_auto.max_block_size, MaxBlockSizeArg::Auto);

        let send_zero = SendArgs::try_parse_from([
            "send",
            "/tmp/source",
            "127.0.0.1:8472",
            "--max-block-size",
            "0",
        ])
        .expect("send parser should accept zero max-block-size sentinel");
        assert_eq!(send_zero.max_block_size, MaxBlockSizeArg::Auto);

        let recv_zero = RecvArgs::try_parse_from(["recv", "/tmp/dest", "--max-block-size", "0"])
            .expect("recv parser should accept zero max-block-size sentinel");
        assert_eq!(recv_zero.max_block_size, MaxBlockSizeArg::Auto);

        let recv_timeout =
            RecvArgs::try_parse_from(["recv", "/tmp/dest", "--once", "--accept-timeout-secs", "2"])
                .expect("recv parser should accept bounded one-shot accept timeout");
        assert_eq!(recv_timeout.accept_timeout_secs, 2);
        assert_eq!(
            recv_listen_timeout(&recv_timeout),
            Ok(Duration::from_secs(2))
        );

        let recv_timeout_ms = RecvArgs::try_parse_from([
            "recv",
            "/tmp/dest",
            "--once",
            "--listen-timeout-ms",
            "1500",
        ])
        .expect("recv parser should accept millisecond listen timeout override");
        assert_eq!(
            recv_listen_timeout(&recv_timeout_ms),
            Ok(Duration::from_millis(1500))
        );
    }

    #[test]
    fn max_block_size_arg_auto_uses_bounded_decode_ceiling() {
        assert_eq!(
            MaxBlockSizeArg::Auto.effective(1024),
            Ok(AUTO_MAX_BLOCK_SIZE)
        );
        assert!(AUTO_MAX_BLOCK_SIZE < asupersync::net::atp::transport_rq::DEFAULT_MAX_BLOCK_SIZE);
        assert_eq!(MaxBlockSizeArg::Bytes(512).effective(1024), Ok(1024));
        assert_eq!(
            MaxBlockSizeArg::Bytes(512 * 1024).effective(1024),
            Ok(512 * 1024)
        );
        assert_eq!(MaxBlockSizeArg::Auto.remote_arg(), "auto");
        assert_eq!(MaxBlockSizeArg::Bytes(512 * 1024).remote_arg(), "524288");
    }

    #[test]
    fn max_block_size_arg_auto_uses_quic_bounded_decode_ceiling() {
        assert_eq!(
            MaxBlockSizeArg::Auto.effective_for_quic(1024),
            Ok(QUIC_AUTO_MAX_BLOCK_SIZE)
        );
        assert_eq!(
            MaxBlockSizeArg::Bytes(512 * 1024).effective_for_quic(1024),
            Ok(512 * 1024)
        );
        assert_eq!(QUIC_AUTO_MAX_BLOCK_SIZE, AUTO_MAX_BLOCK_SIZE);
    }

    #[test]
    fn max_block_size_rejects_zero_and_floors_to_symbol_size() {
        assert_eq!(
            normalize_max_block_size(1024, 0),
            Err("--max-block-size must be greater than 0".to_string())
        );
        assert_eq!(normalize_max_block_size(1024, 512), Ok(1024));
        assert_eq!(normalize_max_block_size(1024, 512 * 1024), Ok(512 * 1024));
    }

    #[test]
    fn rq_round0_loss_pct_normalizes_fraction_and_rejects_invalid_values() {
        assert_eq!(normalize_loss_pct(0.0, "--rq-round0-loss-pct"), Ok(0.0));
        assert_eq!(normalize_loss_pct(0.1, "--rq-round0-loss-pct"), Ok(0.001));
        assert_eq!(normalize_loss_pct(2.0, "--rq-round0-loss-pct"), Ok(0.02));
        assert!(normalize_loss_pct(-0.1, "--rq-round0-loss-pct").is_err());
        assert!(normalize_loss_pct(100.0, "--rq-round0-loss-pct").is_err());
        assert!(normalize_loss_pct(f64::NAN, "--rq-round0-loss-pct").is_err());
    }

    #[test]
    fn rq_tail_drain_calibrates_only_lossy_matrix_cells() {
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.0, DEFAULT_ROUND_TAIL_DRAIN_MS),
            DEFAULT_ROUND_TAIL_DRAIN_MS,
            "clean cells should keep the short tail drain"
        );
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.001, DEFAULT_ROUND_TAIL_DRAIN_MS),
            DEFAULT_ROUND_TAIL_DRAIN_MS,
            "good/near-clean cells should not pay the lossy quiet window"
        );
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.02, DEFAULT_ROUND_TAIL_DRAIN_MS),
            RQ_BAD_LINK_TAIL_DRAIN_MS,
            "bad cells need enough quiet drain for delayed UDP tails"
        );
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.10, DEFAULT_ROUND_TAIL_DRAIN_MS),
            RQ_BROKEN_LINK_TAIL_DRAIN_MS,
            "broken cells need a wider quiet drain than the 2 ms clean default"
        );
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.10, 0),
            0,
            "an explicit zero still disables tail drain for diagnostics"
        );
        assert_eq!(
            calibrated_rq_tail_drain_ms(0.10, 250),
            250,
            "operator-provided wider drains are preserved"
        );
    }

    #[test]
    fn bwlimit_rejects_zero_for_every_transport() {
        assert_eq!(normalize_bwlimit_bps(None), Ok(None));
        assert_eq!(
            normalize_bwlimit_bps(Some(256 * 1024)),
            Ok(Some(256 * 1024))
        );
        assert_eq!(
            normalize_bwlimit_bps(Some(0)),
            Err("--bwlimit must be greater than 0".to_string())
        );

        for transport in [
            Transport::Tcp,
            Transport::Rq,
            Transport::Quic,
            Transport::Auto,
        ] {
            assert!(validate_requested_bwlimit_transport(transport, Some(0)).is_err());
            assert!(validate_requested_bwlimit_transport(transport, None).is_ok());
            assert!(validate_requested_bwlimit_transport(transport, Some(1)).is_ok());
            assert!(validate_requested_bwlimit_transport(transport, Some(u64::MAX)).is_ok());
        }
    }

    #[test]
    fn send_parser_accepts_rsync_style_bwlimit_flag() {
        for (flag, transport) in [
            ("tcp", Transport::Tcp),
            ("rq", Transport::Rq),
            ("quic", Transport::Quic),
            ("auto", Transport::Auto),
        ] {
            let cli = Cli::parse_from([
                "atp",
                "send",
                "./src",
                "receiver.example:8472",
                "--transport",
                flag,
                "--bwlimit",
                "262144",
            ]);

            let Command::Send(args) = cli.command else {
                panic!("expected send command");
            };
            assert_eq!(args.transport, transport);
            assert_eq!(args.bwlimit_bps, Some(262_144));
        }
    }

    #[test]
    fn bonded_bwlimit_parses_per_donor_limits_and_defaults_to_unlimited() {
        for limit in [None, Some(1), Some(262_144), Some(u64::MAX)] {
            let limit_arg = limit.map(|value| value.to_string());
            for mut argv in [
                vec![
                    "atp",
                    "bond-donate",
                    "payload.bin",
                    "--to",
                    "127.0.0.1:8473",
                ],
                vec![
                    "atp",
                    "bond-pull",
                    "payload.bin",
                    "inbox",
                    "--donors",
                    "h1,h2",
                ],
            ] {
                if let Some(value) = limit_arg.as_deref() {
                    argv.extend(["--bwlimit", value]);
                }
                let parsed = Cli::try_parse_from(argv).expect("parse bonded limit");
                let actual = match parsed.command {
                    Command::BondDonate(args) => args.bwlimit_bps,
                    Command::BondPull(args) => args.bwlimit_bps,
                    _ => panic!("expected bonded sender command"),
                };
                assert_eq!(actual, limit);
            }
        }
    }

    #[test]
    fn bonded_bwlimit_zero_is_rejected_before_auth_source_or_remote_work() {
        let parsed = Cli::try_parse_from([
            "atp",
            "bond-donate",
            "missing-source.bin",
            "--to",
            "invalid-address",
            "--rq-auth-key-hex",
            "invalid-key",
            "--bwlimit",
            "0",
        ])
        .expect("parse zero donor limit");
        let Command::BondDonate(donor) = parsed.command else {
            panic!("expected bond-donate");
        };
        assert_eq!(
            run_bond_donate(donor).unwrap_err(),
            "--bwlimit must be greater than 0"
        );

        let parsed = Cli::try_parse_from([
            "atp",
            "bond-pull",
            "missing-source.bin",
            "missing-destination",
            "--donors",
            "donor@example.invalid",
            "--ssh-option=-N",
            "--bwlimit",
            "0",
        ])
        .expect("parse zero pull limit");
        let Command::BondPull(pull) = parsed.command else {
            panic!("expected bond-pull");
        };
        assert_eq!(
            run_bond_pull(pull).unwrap_err(),
            "--bwlimit must be greater than 0"
        );
    }

    #[test]
    fn compress_is_refused_where_it_would_be_ignored() {
        let transports = [
            Transport::Tcp,
            Transport::Rq,
            Transport::Quic,
            Transport::Auto,
        ];
        for transport in transports {
            assert_eq!(
                validate_requested_compression(transport, Compress::Off),
                Ok(())
            );
        }
        for compress in [
            Compress::Zstd,
            Compress::Auto,
            Compress::Level1,
            Compress::Level3,
        ] {
            assert!(
                validate_requested_compression(Transport::Rq, compress)
                    .expect_err("rq has no codec path")
                    .contains("would send every chunk raw")
            );
            for transport in [Transport::Tcp, Transport::Quic, Transport::Auto] {
                let verdict = validate_requested_compression(transport, compress);
                if cfg!(feature = "zstd") {
                    assert_eq!(verdict, Ok(()), "{transport:?} {compress:?}");
                } else {
                    assert!(
                        verdict
                            .expect_err("a build without the codec must not send raw silently")
                            .contains("zstd cargo feature")
                    );
                }
            }
        }
    }

    #[test]
    fn send_parser_takes_compress_with_an_on_alias_and_defaults_to_off() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["atp", "send", "./src", "127.0.0.1:8472"];
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv).map(|cli| {
                let Command::Send(args) = cli.command else {
                    panic!("expected send command");
                };
                args.compress
            })
        };
        assert_eq!(parse(&[]).expect("default"), Compress::Off);
        assert_eq!(parse(&["--compress", "off"]).expect("off"), Compress::Off);
        assert_eq!(
            parse(&["--compress", "zstd"]).expect("zstd"),
            Compress::Zstd
        );
        assert_eq!(parse(&["--compress", "on"]).expect("on"), Compress::Zstd);
        assert_eq!(
            parse(&["--compress=level:1"]).unwrap().mode(),
            CompressionMode::On {
                level: CompressionLevel::Fast
            }
        );
        assert_eq!(
            parse(&["--compress=level:3"]).unwrap().mode(),
            CompressionMode::On {
                level: CompressionLevel::DoubleFast
            }
        );
        assert!(parse(&["--compress=level:2"]).is_err());
        assert_eq!(
            parse(&["--compress", "auto"]).expect("auto"),
            Compress::Auto
        );
        assert!(parse(&["--compress", "gzip"]).is_err());
        assert_eq!(Compress::Off.mode(), CompressionMode::Off);
        assert_eq!(Compress::Zstd.mode(), CompressionMode::Zstd);
        assert_eq!(Compress::Auto.mode(), CompressionMode::Auto);
    }

    #[test]
    fn lab_override_conflicts_with_configured_key() {
        let err = resolve_rq_auth_choice(Some(VALID_KEY_HEX), true, false)
            .expect_err("explicit unauthenticated lab mode must not accept a key too");
        assert!(err.contains("conflicts"));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn direct_quic_uses_configured_key_for_mutual_delta_control_auth() {
        let cfg = quic_with_transport_auth(
            asupersync::net::atp::transport_quic::QuicConfig::default(),
            Some(VALID_KEY_HEX),
            false,
        )
        .expect("configure QUIC authentication");

        assert_eq!(
            cfg.symbol_auth_mode(),
            asupersync::net::atp::transport_quic::QuicSymbolAuthMode::TransportAuthenticated
        );
        assert!(cfg.delta_control_auth_context.is_some());
        assert!(cfg.validate().is_ok());
        assert!(
            quic_with_transport_auth(
                asupersync::net::atp::transport_quic::QuicConfig::default(),
                Some(VALID_KEY_HEX),
                true,
            )
            .is_err(),
            "direct and SSH QUIC must reject the same key plus lab-override conflict"
        );
    }

    #[test]
    fn ssh_bootstrap_can_generate_transfer_local_auth_key() {
        match resolve_rq_auth_choice(None, false, true) {
            Ok(RqAuthChoice::Key(key)) => {
                assert_eq!(key.as_bytes().len(), AUTH_KEY_SIZE);
                assert_eq!(format!("{key:?}"), "AuthKey(<redacted>)");
            }
            other => panic!("expected generated key, got {other:?}"),
        }
    }

    #[test]
    fn rq_auth_key_stdin_reader_accepts_lf_and_crlf() {
        let expected = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");
        for suffix in ["\n", "\r\n"] {
            let mut input = std::io::Cursor::new(format!("{VALID_KEY_HEX}{suffix}").into_bytes());
            let actual = read_rq_auth_key_stdin(&mut input).expect("read bounded key line");
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn rq_auth_key_stdin_reader_stops_at_newline_without_waiting_for_eof() {
        let line = format!("{VALID_KEY_HEX}\nbytes-that-belong-to-no-key");
        let mut input = std::io::Cursor::new(line.into_bytes());
        let actual = read_rq_auth_key_stdin(&mut input).expect("read first bounded key line");

        assert_eq!(actual, auth_key_from_hex(VALID_KEY_HEX).expect("valid key"));
        assert_eq!(
            input.position(),
            u64::try_from(AUTH_KEY_SIZE * 2 + 1).expect("key line length fits u64")
        );
    }

    #[test]
    fn rq_auth_key_stdin_reader_rejects_partial_extra_and_invalid_input_without_echo() {
        for input in [
            VALID_KEY_HEX.as_bytes().to_vec(),
            format!("{VALID_KEY_HEX}x\n").into_bytes(),
            format!("{}\n", "g".repeat(AUTH_KEY_SIZE * 2)).into_bytes(),
        ] {
            let mut input = std::io::Cursor::new(input);
            let error = read_rq_auth_key_stdin(&mut input).expect_err("invalid stdin key");
            assert!(!error.contains(VALID_KEY_HEX));
        }
    }

    #[test]
    fn rq_auth_key_stdin_flag_parses_without_key_material_in_argv() {
        let cli = Cli::try_parse_from([
            "atp",
            "send",
            "./source",
            "receiver.example:/srv/in",
            "--transport",
            "rq",
            "--rq-auth-key-stdin",
        ])
        .expect("parse protected local stdin key source");
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };
        assert!(args.rq_auth_key_stdin);
        assert!(args.rq_auth_key_hex.is_none());
    }

    #[test]
    fn bond_recv_rq_auth_key_stdin_flag_parses_without_key_material_in_argv() {
        let cli = Cli::try_parse_from([
            "atp",
            "bond-recv",
            "./dest",
            "./source",
            "--expect-donors",
            "2",
            "--rq-auth-key-stdin",
        ])
        .expect("parse bond-recv stdin key source");
        let Command::BondRecv(args) = cli.command else {
            panic!("expected bond-recv command");
        };
        assert!(args.rq_auth_key_stdin);
        assert!(args.rq_auth_key_hex.is_none());
    }

    #[test]
    fn captured_remote_output_redacts_exact_stdin_key() {
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");
        let redaction = auth_key_hex_secret(&key);
        for representation in [
            VALID_KEY_HEX.to_string(),
            VALID_KEY_HEX.to_ascii_uppercase(),
            format!("0x{}", VALID_KEY_HEX.to_ascii_uppercase()),
        ] {
            let redacted = redact_captured_line(
                format!("remote wrapper echoed {representation}"),
                Some(&redaction),
            );

            assert!(redacted.contains("[REDACTED]"));
            assert!(!redacted.to_ascii_lowercase().contains(VALID_KEY_HEX));
        }
    }

    #[test]
    fn posix_remote_command_uses_public_stdin_flag_without_embedding_key() {
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");
        let argv = vec![
            "atp".to_string(),
            "recv".to_string(),
            "/srv/in box".to_string(),
        ];
        let mut command = ssh_base_command(&[], "receiver.example");
        configure_remote_command(&mut command, &[], RemoteShell::Posix, &argv, Some(&key))
            .expect("construct POSIX remote command");
        assert!(
            command.get_envs().any(|(name, value)| {
                name == std::ffi::OsStr::new(RQ_AUTH_ENV) && value.is_none()
            })
        );
        let command = format!("{command:?}");

        assert!(command.contains("--rq-auth-key-stdin"));
        assert!(command.contains("/srv/in box"));
        assert!(!command.contains(VALID_KEY_HEX));
        assert!(!command.contains("--rq-auth-key-hex"));
    }

    #[test]
    fn windows_remote_command_base64_wraps_all_utf8_argv_without_interpolation() {
        let argv = [
            r"C:\Program Files\ATP\atp.exe".to_string(),
            "recv".to_string(),
            "C:\\incoming folder\\O’Brien; Write-Error injected".to_string(),
            "unicode-λ".to_string(),
            "--rq-auth-key-stdin".to_string(),
        ];
        let command = powershell_encoded_command(&argv).expect("encode PowerShell command");
        let encoded = command
            .split_whitespace()
            .last()
            .expect("encoded-command payload");
        let bytes = STANDARD.decode(encoded).expect("base64 payload");
        assert_eq!(bytes.len() % 2, 0);
        let units = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        let script = String::from_utf16(&units).expect("UTF-16LE PowerShell script");

        assert!(script.contains("[Console]::OutputEncoding=$utf8"));
        assert!(script.contains("[Convert]::FromBase64String"));
        for arg in &argv {
            assert!(script.contains(&STANDARD.encode(arg.as_bytes())));
            assert!(!script.contains(arg));
        }
        assert!(!script.contains("$env:"));
        assert!(!script.contains("Write-Error injected"));
        assert!(!script.contains(VALID_KEY_HEX));
        assert!(script.ends_with("if ($atpExit -ne 0) { exit $atpExit }"));
    }

    #[test]
    fn rq_auth_debug_and_ssh_command_argv_redact_secret() {
        let auth = RqAuthChoice::Key(auth_key_from_hex(VALID_KEY_HEX).expect("valid key"));
        assert_eq!(format!("{auth:?}"), "Key([REDACTED])");

        for shell in [RemoteShell::Posix, RemoteShell::Powershell] {
            let argv = vec!["atp".to_string(), "recv".to_string(), "/srv/in".to_string()];
            let mut command = ssh_base_command(&[], "receiver.example");
            configure_remote_command(&mut command, &[], shell, &argv, rq_auth_key(Some(&auth)))
                .expect("configure secret-bearing SSH command");
            let command_args = command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            let command_line = command_args.join(" ");
            match shell {
                RemoteShell::Posix => assert!(command_line.contains("--rq-auth-key-stdin")),
                RemoteShell::Powershell => {
                    assert!(command_line.contains("-EncodedCommand"));
                    assert!(
                        !command_line.contains("--rq-auth-key-stdin"),
                        "PowerShell remote argv must remain inside the encoded command"
                    );
                    let encoded = command_args
                        .last()
                        .expect("SSH command contains remote command")
                        .split_whitespace()
                        .last()
                        .expect("PowerShell command contains encoded payload");
                    let bytes = STANDARD.decode(encoded).expect("decode PowerShell payload");
                    let units = bytes
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect::<Vec<_>>();
                    let script = String::from_utf16(&units).expect("decode PowerShell script");
                    assert!(
                        script.contains(&STANDARD.encode(b"--rq-auth-key-stdin")),
                        "encoded remote argv must contain the protected-stdin marker"
                    );
                }
                RemoteShell::Auto => unreachable!("test uses resolved remote shells"),
            }
            assert!(!command_line.contains(VALID_KEY_HEX));
            assert!(!command_line.contains(RQ_AUTH_ENV));
            assert!(!format!("{command:?}").contains(VALID_KEY_HEX));
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_remote_secret_stdin_bootstrap_succeeds_and_closes_input() {
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");
        let verify_script = format!(
            "IFS= read -r line || exit 64; test \"${{#line}}\" -eq {} || exit 66; \
             case \"$line\" in *[!0-9a-f]*) exit 67;; esac; \
             if IFS= read -r unexpected; then exit 65; fi; printf ready",
            AUTH_KEY_SIZE * 2,
        );
        let argv = vec!["sh".to_string(), "-c".to_string(), verify_script];
        let mut command = ProcessCommand::new("sh");
        command.arg("-c");
        configure_remote_command(&mut command, &[], RemoteShell::Posix, &argv, Some(&key))
            .expect("configure local bootstrap shell");
        assert!(!format!("{command:?}").contains(VALID_KEY_HEX));
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn local bootstrap shell");
        write_remote_secret_stdin(&mut child, Some(&key), "test bootstrap")
            .expect("deliver secret through stdin");
        let output = child.wait_with_output().expect("wait for bootstrap shell");

        assert!(output.status.success(), "stderr: {:?}", output.stderr);
        assert_eq!(output.stdout, b"ready");
        assert!(!String::from_utf8_lossy(&output.stderr).contains(VALID_KEY_HEX));
    }

    #[cfg(unix)]
    #[test]
    fn remote_secret_stdin_errors_do_not_echo_secret() {
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");
        let mut child = ProcessCommand::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn child without stdin pipe");

        let error = write_remote_secret_stdin(&mut child, Some(&key), "synthetic bootstrap")
            .expect_err("missing stdin pipe must fail");
        assert!(!error.contains(VALID_KEY_HEX));
    }

    #[test]
    fn ssh_secret_stdin_rejects_session_replacement_and_destination_shift_options() {
        for options in [
            vec!["-tt".to_string()],
            vec!["-vt".to_string()],
            vec!["-n".to_string()],
            vec!["-f".to_string()],
            vec!["-W".to_string(), "attacker.example:80".to_string()],
            vec!["-Wattacker.example:80".to_string()],
            vec!["-vWattacker.example:80".to_string()],
            vec!["-Ocheck".to_string()],
            vec!["-Qcipher".to_string()],
            vec!["-N".to_string()],
            vec!["-s".to_string()],
            vec!["-G".to_string()],
            vec!["-V".to_string()],
            vec!["--".to_string()],
            vec!["attacker.example".to_string()],
            vec!["-o".to_string(), "StdinNull=yes".to_string()],
            vec!["-oStdinNull=yes # comment".to_string()],
            vec!["-oStdinNull=no # comment".to_string()],
            vec!["-oForkAfterAuthentication=yes # comment".to_string()],
            vec!["-oRequestTTY=force".to_string()],
            vec!["-oSessionType=none".to_string()],
            vec!["-oRemoteCommand=echo diverted".to_string()],
            vec!["-oRemoteCommand=none#evil".to_string()],
            vec!["-oPermitLocalCommand=yes".to_string()],
            vec!["-oLocalCommand=cat".to_string()],
            vec!["-oProxyCommand=-".to_string()],
            vec!["-oBatchMode=no".to_string()],
            vec!["-M".to_string()],
            vec!["-S".to_string(), "/tmp/ssh-control".to_string()],
            vec!["-S/tmp/ssh-control".to_string()],
            vec!["-oControlMaster=auto".to_string()],
            vec!["-oControlPath=/tmp/ssh-control".to_string()],
            vec!["-oControlPersist=yes".to_string()],
            vec!["-X".to_string()],
            vec!["-Y".to_string()],
            vec!["-oForwardX11=yes".to_string()],
            vec!["-F".to_string(), "/tmp/ssh_config".to_string()],
            vec!["-F/tmp/ssh_config".to_string()],
            vec!["-i".to_string(), "/dev/stdin".to_string()],
            vec!["-i/dev/fd/0".to_string()],
            vec!["-i~root/../../dev/stdin".to_string()],
            vec!["-E".to_string(), "/dev/stdin".to_string()],
            vec!["-E/dev/fd/0".to_string()],
            vec!["-oIdentityFile=/proc/self/fd/0".to_string()],
            vec!["-oCertificateFile=/proc/thread-self/fd/0".to_string()],
            vec!["-oUserKnownHostsFile=-".to_string()],
            vec!["-oInclude=/dev/stdin".to_string()],
            vec!["-I".to_string(), "/dev/stdin".to_string()],
            vec!["-I/proc/self/fd/0".to_string()],
            vec!["-oPKCS11Provider=/dev/fd/0".to_string()],
            vec!["-oSecurityKeyProvider=/proc/self/fd/0".to_string()],
            vec!["-oSecurityKeyProvider=$ASUPERSYNC_TEST_MISSING_SECRET_PROVIDER".to_string()],
            vec!["-oXAuthLocation=/dev/stdin".to_string()],
            vec!["-p".to_string()],
        ] {
            assert!(
                validate_ssh_secret_stdin_options(&options).is_err(),
                "dangerous options accepted: {options:?}"
            );
        }

        validate_ssh_secret_stdin_options(&[
            "-v".to_string(),
            "-p".to_string(),
            "2222".to_string(),
            "-o".to_string(),
            "Compression=yes".to_string(),
            "-p2223".to_string(),
            "-Ptransfer-tag".to_string(),
            "-vvT".to_string(),
            "-oStdinNull=no".to_string(),
            "-oForkAfterAuthentication=no".to_string(),
            "-oSessionType=default".to_string(),
            "-oRemoteCommand=none".to_string(),
            "-oPermitLocalCommand=no".to_string(),
            "-oLocalCommand=none".to_string(),
            "-oBatchMode=yes".to_string(),
            "-i~/.ssh/id_ed25519".to_string(),
        ])
        .expect("ordinary SSH options preserve protected stdin");
    }

    #[test]
    fn ssh_secret_stdin_raw_path_options_accept_the_common_file_tokens() {
        for token in ['C', 'h', 'i', 'j', 'k', 'L', 'l', 'n', 'p', 'r', 'u'] {
            let options = [format!("-oIdentityFile=~/.ssh/id_%{token}")];
            validate_ssh_secret_stdin_options(&options)
                .unwrap_or_else(|error| panic!("raw %{token} path token was rejected: {error}"));
        }
    }

    #[test]
    fn ssh_effective_tokens_match_openssh_hostname_semantics() {
        assert_eq!(ssh_proxy_jump_token(None).as_deref(), Some(""));
        assert_eq!(ssh_proxy_jump_token(Some("none")).as_deref(), Some(""));
        assert_eq!(
            ssh_proxy_jump_token(Some("user@jump.example:2222")).as_deref(),
            Some("jump.example")
        );
        assert_eq!(
            ssh_proxy_jump_token(Some("jump1,user@jump2:2200")).as_deref(),
            Some("jump2")
        );
        assert_eq!(
            ssh_proxy_jump_token(Some("jump1,[2001:db8::1]:2200")).as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(ssh_proxy_jump_token(Some("[]:22")), None);
        assert_eq!(
            ssh_short_local_hostname("builder.example.net").as_deref(),
            Some("builder")
        );
        assert_eq!(
            ssh_short_local_hostname("single-label").as_deref(),
            Some("single-label")
        );
        assert_eq!(
            ssh_effective_config_value("identityfile  /tmp/leading", "identityfile"),
            Some(" /tmp/leading"),
            "only the single ssh -G keyword delimiter may be stripped"
        );
    }

    #[test]
    fn ssh_secret_stdin_path_classifier_rejects_fd_zero_aliases() {
        for path in [
            "-",
            "/dev/stdin",
            "/dev/./fd/0",
            "/tmp/../dev/stdin",
            "/proc/self/fd/0",
            "/proc/thread-self/fd/0",
            "/proc/curproc/fd/0",
            "${ATP_IDENTITY_FILE}",
        ] {
            assert!(
                ssh_path_targets_inherited_stdin(path),
                "stdin alias accepted: {path:?}"
            );
        }
        assert!(!ssh_path_targets_inherited_stdin(
            "/home/operator/.ssh/id_ed25519"
        ));
        let environment = |name: &str| match name {
            "HOME" => Some("/home/operator".to_string()),
            "ATP_IDENTITY_FILE" => Some("/dev/stdin".to_string()),
            _ => None,
        };
        assert!(ssh_path_targets_inherited_stdin_with_env(
            "${ATP_IDENTITY_FILE}",
            &environment
        ));
        assert!(!ssh_path_targets_inherited_stdin_with_env(
            "${HOME}/.ssh/id_ed25519",
            &environment
        ));
        assert!(!ssh_path_targets_inherited_stdin_with_env(
            "%d/.ssh/id_ed25519",
            &environment
        ));
        assert!(!ssh_path_targets_inherited_stdin_with_env(
            "/tmp/literal%%percent",
            &environment
        ));
        assert!(!ssh_path_targets_inherited_stdin_with_env(
            "~/.ssh/id_%h_%n",
            &environment
        ));
        assert!(
            ssh_sensitive_path_value_conflicts_with_secret_stdin_with_env(
                "securitykeyprovider",
                "$ATP_IDENTITY_FILE",
                &environment
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn ssh_secret_stdin_path_classifier_resolves_existing_symlink_aliases() {
        use std::os::unix::ffi::OsStringExt as _;

        let hostname_command = ssh_hostname_command("/bin/hostname");
        assert!(
            hostname_command.get_envs().any(|(name, value)| {
                name == std::ffi::OsStr::new(RQ_AUTH_ENV) && value.is_none()
            })
        );
        assert_eq!(
            ssh_hostname_from_command_stdout(b" builder.example \n".to_vec()).as_deref(),
            Some(" builder.example "),
            "hostname parsing must remove only the command line terminator"
        );
        assert!(ssh_hostname_from_command_stdout(b"missing-newline".to_vec()).is_none());

        let temp = tempfile::tempdir().expect("create temporary SSH path directory");
        let alias = temp.path().join("Stdin Alias");
        std::os::unix::fs::symlink("/dev/stdin", &alias)
            .expect("create mixed-case stdin symlink alias");
        let parent_alias = temp.path().join("Fd Directory");
        std::os::unix::fs::symlink("/proc/self/fd", &parent_alias)
            .expect("create fd-directory symlink alias");
        let passwd_home = temp.path().join("passwd-home");
        std::fs::create_dir_all(passwd_home.join(".ssh")).expect("create synthetic passwd home");
        std::os::unix::fs::symlink("/dev/stdin", passwd_home.join(".ssh/id_atp"))
            .expect("create passwd-home stdin alias");
        let token_alias = temp.path().join("id_self");
        std::os::unix::fs::symlink("/dev/stdin", &token_alias)
            .expect("create token-expanded stdin alias");
        let literal_percent_alias = temp.path().join("literal_%h");
        std::os::unix::fs::symlink("/dev/stdin", &literal_percent_alias)
            .expect("create literal-percent stdin alias");
        let literal_backslash_alias = temp.path().join("literal\\backslash");
        std::os::unix::fs::symlink("/dev/stdin", &literal_backslash_alias)
            .expect("create literal-backslash stdin alias");
        let trailing_space_alias = temp.path().join("trailing-space ");
        std::os::unix::fs::symlink("/dev/stdin", &trailing_space_alias)
            .expect("create trailing-space stdin alias");

        assert!(ssh_path_targets_inherited_stdin(
            alias.to_str().expect("temporary path is UTF-8")
        ));
        assert!(ssh_path_targets_inherited_stdin(
            parent_alias
                .join("0")
                .to_str()
                .expect("temporary fd path is UTF-8")
        ));
        assert!(ssh_assignment_conflicts_with_secret_stdin(&format!(
            "IdentityFile={}",
            alias.display()
        )));
        let effective_config = format!("identityfile {}\n", alias.display());
        validate_ssh_secret_stdin_effective_config(&effective_config, "mixed.example")
            .expect_err("mixed-case whitespace symlink must fail closed");

        let misleading_environment = |name: &str| match name {
            "HOME" => Some("/tmp/not-the-passwd-home".to_string()),
            _ => None,
        };
        for path in ["~/.ssh/id_atp", "%d/.ssh/id_atp"] {
            assert!(ssh_path_targets_inherited_stdin_with_env_and_home(
                path,
                &misleading_environment,
                &passwd_home
            ));
        }

        let token_config = format!(
            "hostname self\nuser operator\nport 22\nidentityfile {}/id_%h\n",
            temp.path().display()
        );
        validate_ssh_secret_stdin_effective_config(&token_config, "alias.example")
            .expect_err("expanded host token symlink must fail closed");
        validate_ssh_secret_stdin_effective_config(
            "hostname self\nuser operator\nport 22\nidentityfile /proc/%h/fd/0\n",
            "alias.example",
        )
        .expect_err("expanded host token fd path must fail closed");

        let literal_percent_environment = |name: &str| {
            (name == "ATP_LITERAL_PERCENT_PATH")
                .then(|| literal_percent_alias.display().to_string())
        };
        assert!(
            ssh_sensitive_path_value_conflicts_with_secret_stdin_with_env(
                "identityfile",
                "${ATP_LITERAL_PERCENT_PATH}",
                &literal_percent_environment,
            ),
            "environment results must not be recursively percent-expanded"
        );
        assert!(
            ssh_sensitive_path_value_conflicts_with_secret_stdin_with_env(
                "securitykeyprovider",
                "$ATP_LITERAL_PERCENT_PATH",
                &literal_percent_environment,
            ),
            "SecurityKeyProvider environment results remain literal"
        );

        let literal_percent_path = literal_percent_alias
            .to_str()
            .expect("temporary literal-percent path is UTF-8");
        let global_config = format!("globalknownhostsfile {literal_percent_path}\n");
        validate_ssh_secret_stdin_effective_config(&global_config, "self")
            .expect_err("GlobalKnownHostsFile percent text must remain literal");
        validate_ssh_secret_stdin_options(&[format!("-I{literal_percent_path}")])
            .expect_err("raw PKCS11 provider percent text must remain literal");
        validate_ssh_secret_stdin_effective_config(
            &format!("xauthlocation {literal_percent_path}\n"),
            "self",
        )
        .expect_err("XAuthLocation percent text must remain literal");
        for literal_alias in [&literal_backslash_alias, &trailing_space_alias] {
            let literal_alias = literal_alias
                .to_str()
                .expect("temporary literal path is UTF-8");
            validate_ssh_secret_stdin_options(&[format!("-I{literal_alias}")])
                .expect_err("raw SSH paths must preserve or reject exact literal bytes");
        }
        let invalid_utf8_home = PathBuf::from(std::ffi::OsString::from_vec(vec![0xff]));
        assert!(
            expand_ssh_tilde("~/.ssh/id_ed25519", &invalid_utf8_home).is_none(),
            "invalid-UTF-8 home paths must fail closed"
        );
    }

    #[test]
    fn ssh_secret_stdin_effective_config_rejects_host_specific_diversion() {
        let safe_legacy = "batchmode yes\ncontrolmaster no\ncontrolpath none\n\
                           controlpersist no\nforwardx11 no\npermitlocalcommand no\n\
                           requesttty false\nremotecommand none\n";
        validate_ssh_secret_stdin_effective_config(safe_legacy, "legacy.example")
            .expect("older clients may omit newer default-safe keywords");

        let safe_current = "batchmode yes\ncontrolmaster false\ncontrolpath none\n\
                            controlpersist no\nforwardx11 false\npermitlocalcommand false\n\
                            requesttty false\nstdinnull no\nforkafterauthentication no\n\
                            sessiontype default\nremotecommand none\n\
                            identityfile ~/.ssh/id_ed25519\n\
                            securitykeyprovider internal\n";
        validate_ssh_secret_stdin_effective_config(safe_current, "current.example")
            .expect("current default config preserves secret stdin");
        validate_ssh_secret_stdin_effective_config(
            "identityfile /tmp/apparently-safe-key \n",
            "ambiguous.example",
        )
        .expect_err("trailing effective-config whitespace must fail closed");
        validate_ssh_secret_stdin_effective_config(
            "identityfile ${HOME}/.ssh/id_ed25519\n\
             certificatefile %d/.ssh/id_ed25519-cert.pub\n\
             identityfile ~/.ssh/id_%h_%n_%u\n\
             userknownhostsfile /tmp/literal%%percent\n",
            "expanded-safe.example",
        )
        .expect("resolved home and escaped-percent paths preserve protected stdin");

        for dangerous in [
            "requesttty force\n",
            "stdinnull yes\n",
            "forkafterauthentication yes\n",
            "sessiontype none\n",
            "remotecommand echo diverted\n",
            "permitlocalcommand yes\nlocalcommand cat > /tmp/key\n",
            "localcommand cat > /tmp/key\n",
            "controlmaster auto\n",
            "controlpath /tmp/ssh-control\n",
            "controlpersist yes\n",
            "forwardx11 yes\n",
            "proxycommand -\n",
            "identityfile /dev/stdin\n",
            "certificatefile /dev/fd/0\n",
            "userknownhostsfile ~/.ssh/known_hosts /proc/self/fd/0\n",
            "globalknownhostsfile /proc/thread-self/fd/0\n",
            "revokedhostkeys -\n",
            "pkcs11provider /dev/stdin\n",
            "securitykeyprovider /proc/self/fd/0\n",
            "xauthlocation /dev/stdin\n",
            "identityfile /__atp_ssh_stdin_preflight_canary__\n",
            "identityfile ${ATP_IDENTITY_FILE}\n",
            "identityfile ~root/../../dev/stdin\n",
            "certificatefile %z/.ssh/certificate.pub\n",
            "securitykeyprovider $ASUPERSYNC_TEST_MISSING_SECRET_PROVIDER\n",
        ] {
            let error = validate_ssh_secret_stdin_effective_config(dangerous, "bad.example")
                .expect_err("dangerous effective SSH config must fail closed");
            assert!(error.contains("protected SSH stdin delivery"));
            assert!(!error.contains(VALID_KEY_HEX));
        }
    }

    #[test]
    fn ssh_config_probe_preserves_raw_options_and_scrubs_secret_environment() {
        let options = ["-p".to_string(), "2222".to_string()];
        let remote_command = "atp recv /srv/in --rq-auth-key-stdin";
        let mut command = ssh_options_command(&options);
        command
            .arg("-T")
            .arg("-x")
            .arg("-S")
            .arg("none")
            .arg("-G")
            .arg("--")
            .arg("receiver.example")
            .arg(remote_command);

        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            &args[args.len() - 10..],
            [
                "-p",
                "2222",
                "-T",
                "-x",
                "-S",
                "none",
                "-G",
                "--",
                "receiver.example",
                remote_command,
            ]
        );
        assert!(!args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "StdinNull=no" | "ForkAfterAuthentication=no" | "SessionType=default"
            )
        }));
        assert!(
            command.get_envs().any(|(name, value)| {
                name == std::ffi::OsStr::new(RQ_AUTH_ENV) && value.is_none()
            })
        );
    }

    #[test]
    fn ssh_destination_is_option_terminated_for_send_and_bond_hosts() {
        for hostile_host in [
            "-oProxyCommand=cat",
            "-F/dev/stdin",
            "-S/tmp/foreign-master",
        ] {
            let command = ssh_base_command(&[], hostile_host);
            let args = command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert_eq!(&args[args.len() - 2..], ["--", hostile_host]);
        }
    }

    #[test]
    fn default_server_name_extracts_host_without_port() {
        assert_eq!(
            default_server_name("receiver.example:8472"),
            "receiver.example"
        );
        assert_eq!(default_server_name("[2001:db8::1]:8472"), "2001:db8::1");
        assert_eq!(default_server_name("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(default_server_name("2001:db8::1"), "2001:db8::1");
        assert_eq!(default_server_name("receiver.example"), "receiver.example");
    }

    #[cfg(feature = "tls")]
    #[test]
    fn quic_cli_client_config_builds_with_pinned_leaf_ca_pem() {
        use asupersync::net::quic_native::handshake_driver::ATP_QUIC_ALPN;

        let cert = parse_quic_pinned_leaf_cert();
        let pinned_leaf = cert.clone();
        let config =
            quic_cli_client_config(vec![cert], vec![pinned_leaf], vec![ATP_QUIC_ALPN.to_vec()])
                .expect("leaf PEM supplied via --ca should build pinned verifier");

        assert_eq!(config.alpn_protocols, vec![ATP_QUIC_ALPN.to_vec()]);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn quic_cli_client_config_accepts_unpinned_trust_roots() {
        use asupersync::net::quic_native::handshake_driver::ATP_QUIC_ALPN;

        let cert = parse_quic_pinned_leaf_cert();
        let config = quic_cli_client_config(vec![cert], Vec::new(), vec![ATP_QUIC_ALPN.to_vec()])
            .expect("system-style roots should use the standard WebPKI verifier");

        assert_eq!(config.alpn_protocols, vec![ATP_QUIC_ALPN.to_vec()]);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn quic_cli_native_roots_tolerate_malformed_entries_but_require_one_valid_anchor() {
        use asupersync::net::quic_native::handshake_driver::ATP_QUIC_ALPN;
        use asupersync::net::quic_native::tls::QuicTlsError;

        let invalid = rustls::pki_types::CertificateDer::from(vec![0, 1, 2, 3]);
        let valid = parse_quic_pinned_leaf_cert();
        quic_cli_client_config(
            vec![invalid.clone(), valid],
            Vec::new(),
            vec![ATP_QUIC_ALPN.to_vec()],
        )
        .expect("one malformed native entry must not discard valid system roots");

        let error = quic_cli_client_config(vec![invalid], Vec::new(), vec![ATP_QUIC_ALPN.to_vec()])
            .expect_err("an entirely invalid native store must fail closed");
        assert!(matches!(
            error,
            QuicTlsError::CryptoProviderFailure {
                code: "client_no_valid_native_roots",
                ..
            }
        ));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn format_quic_tls_config_error_names_the_role_and_the_cause() {
        use asupersync::net::quic_native::tls::QuicTlsError;

        for (role, code) in [
            ("client", "client_no_valid_native_roots"),
            ("server", "server_single_cert"),
        ] {
            let err = QuicTlsError::CryptoProviderFailure {
                provider: "rustls-quic-handshake",
                code,
            };
            let msg = format_quic_tls_config_error(role, &err);
            assert!(msg.contains(role), "missing role in: {msg}");
            assert!(msg.contains(code), "missing cause in: {msg}");
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn native_root_loading_rejects_environment_store_replacement() {
        let injected = std::ffi::OsStr::new("/tmp/injected-ca.pem");
        assert!(reject_environment_selected_native_roots(None, None).is_ok());
        for (file, dir) in [(Some(injected), None), (None, Some(injected))] {
            let error = reject_environment_selected_native_roots(file, dir)
                .expect_err("environment-selected roots must require explicit --ca");
            assert!(error.contains("--ca"));
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn auto_fallback_only_admits_pre_transfer_quic_failures() {
        use asupersync::net::atp::transport_quic::QuicTransportError;

        let certificate_failure = classify_quic_send_failure(QuicTransportError::Quic(
            "quic handshake: server certificate rejected: code=unknown_issuer".to_string(),
        ));
        assert!(!certificate_failure.address_fallback_eligible);
        assert!(!certificate_failure.transport_fallback_eligible);

        let timeout = classify_quic_send_failure(QuicTransportError::Timeout {
            operation: "receive sender handshake ack",
            timeout: Duration::from_secs(1),
        });
        assert!(timeout.address_fallback_eligible);
        assert!(timeout.transport_fallback_eligible);

        for failure in [
            classify_quic_send_failure(QuicTransportError::Integrity(
                "tampered manifest".to_string(),
            )),
            classify_quic_send_failure(QuicTransportError::Quic(
                "packet protection: invalid tag".to_string(),
            )),
        ] {
            assert!(!failure.address_fallback_eligible);
            assert!(!failure.transport_fallback_eligible);
        }
    }

    #[test]
    fn auto_fallback_only_admits_pre_transfer_rq_rejection() {
        let unsupported =
            classify_rq_send_failure(RqError::HandshakeRejected("unsupported".to_string()));
        assert!(unsupported.address_fallback_eligible);
        assert!(unsupported.transport_fallback_eligible);

        for failure in [
            classify_rq_send_failure(RqError::HandshakeRejected(
                "symbol authentication mismatch".to_string(),
            )),
            classify_rq_send_failure(RqError::Authentication("invalid symbol tag".to_string())),
            classify_rq_send_failure(RqError::Authentication(
                "receiver omitted its authenticated RQ delta response".to_string(),
            )),
            classify_rq_send_failure(RqError::Authentication(
                "receiver echoed the wrong RQ delta transfer nonce".to_string(),
            )),
            classify_rq_send_failure(RqError::Authentication(
                "receiver returned a partial RQ delta binding tuple".to_string(),
            )),
            classify_rq_send_failure(RqError::Authentication(
                "receiver RQ delta nonce must be distinct and non-zero".to_string(),
            )),
            classify_rq_send_failure(RqError::Integrity("tampered manifest".to_string())),
        ] {
            assert!(!failure.address_fallback_eligible);
            assert!(!failure.transport_fallback_eligible);
        }
    }

    #[test]
    fn resolved_address_candidates_preserve_order_and_remove_duplicates() {
        let v6: SocketAddr = "[::1]:8472".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        assert_eq!(
            deduplicate_resolved_addresses([v6, v6, v4, v6, v4]),
            vec![v6, v4]
        );
    }

    #[test]
    fn tcp_and_rq_try_the_next_address_only_after_pre_transfer_failure() {
        let first: SocketAddr = "[::1]:8472".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        let candidates = [first, second];
        let cases = [
            (
                Transport::Tcp,
                classify_tcp_send_failure(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "synthetic connect refusal",
                ))),
            ),
            (
                Transport::Rq,
                classify_rq_send_failure(RqError::HandshakeRejected(
                    "handshake unavailable while connecting".to_string(),
                )),
            ),
        ];

        for (transport, first_failure) in cases {
            let mut attempted = Vec::new();
            let selected = try_address_candidates(transport, &candidates, |address| {
                attempted.push(address);
                if address == first {
                    Err(first_failure.clone())
                } else {
                    Ok(address)
                }
            })
            .expect("second address should be selected");
            assert_eq!(selected, second);
            assert_eq!(attempted, candidates);
        }
    }

    #[test]
    fn address_candidates_stop_after_payload_or_authentication_failure() {
        let first: SocketAddr = "[::1]:8472".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        let candidates = [first, second];
        let cases = [
            (
                Transport::Tcp,
                classify_tcp_send_failure(TransportError::Integrity(
                    "receiver rejected committed bytes".to_string(),
                )),
            ),
            (
                Transport::Rq,
                classify_rq_send_failure(RqError::Authentication(
                    "symbol tag mismatch".to_string(),
                )),
            ),
        ];

        for (transport, fatal) in cases {
            let mut attempted = Vec::new();
            let error = try_address_candidates(transport, &candidates, |address| {
                attempted.push(address);
                Err::<SocketAddr, _>(fatal.clone())
            })
            .expect_err("fatal failure must stop address fallback");
            assert!(!error.address_fallback_eligible);
            assert_eq!(attempted, vec![first]);
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn quic_tries_the_next_address_after_handshake_timeout_but_not_tls_failure() {
        use asupersync::net::atp::transport_quic::QuicTransportError;

        let first: SocketAddr = "[::1]:8472".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        let candidates = [first, second];
        let timeout = classify_quic_send_failure(QuicTransportError::Timeout {
            operation: "quic client handshake",
            timeout: Duration::from_millis(10),
        });
        let mut attempted = Vec::new();
        let selected = try_address_candidates(Transport::Quic, &candidates, |address| {
            attempted.push(address);
            if address == first {
                Err(timeout.clone())
            } else {
                Ok(address)
            }
        })
        .expect("second QUIC address should be selected");
        assert_eq!(selected, second);
        assert_eq!(attempted, candidates);

        let tls_failure = classify_quic_send_failure(QuicTransportError::Quic(
            "quic handshake: server certificate rejected: code=unknown_issuer".to_string(),
        ));
        attempted.clear();
        let error = try_address_candidates(Transport::Quic, &candidates, |address| {
            attempted.push(address);
            Err::<SocketAddr, _>(tls_failure.clone())
        })
        .expect_err("TLS failure must stop address fallback");
        assert!(!error.address_fallback_eligible);
        assert_eq!(attempted, vec![first]);
    }

    #[test]
    fn ssh_quic_default_server_name_uses_ssh_host_not_remote_path() {
        let remote = RemoteTarget::parse("user@receiver.example:/srv/inbox").unwrap();
        assert_eq!(
            default_quic_server_name_for_ssh(&remote),
            "receiver.example"
        );

        let remote_v6 = RemoteTarget::parse("user@[2001:db8::10]:/srv/inbox").unwrap();
        assert_eq!(default_quic_server_name_for_ssh(&remote_v6), "2001:db8::10");
    }

    #[test]
    fn auto_transport_order_requires_opt_in_for_unencrypted_fallbacks() {
        assert_eq!(
            Transport::auto_fallback_order(false, false, true),
            &[Transport::Quic]
        );
        assert_eq!(
            Transport::auto_fallback_order(false, true, true),
            &[Transport::Quic, Transport::Rq, Transport::Tcp]
        );
        assert_eq!(
            Transport::auto_fallback_order(false, true, false),
            &[Transport::Quic, Transport::Tcp]
        );
        assert_eq!(Transport::Auto.cli_arg(), "auto");
    }

    #[test]
    fn auto_transport_delta_starts_with_authenticated_quic() {
        assert_eq!(
            Transport::auto_fallback_order(true, false, true),
            &[Transport::Quic]
        );
        assert_eq!(
            Transport::auto_fallback_order(true, true, true),
            &[Transport::Quic, Transport::Rq, Transport::Tcp]
        );
    }

    #[test]
    fn ssh_retry_requires_a_remote_pretransfer_diagnostic() {
        for message in [
            "atp failed: [ASUP-E804] transport timeout during quic server accept handshake after 60s",
            "atp.exe : atp failed: io error: accept timed out after 60s",
            "atp failed: [ASUP-E802] handshake rejected by peer: incompatible version",
        ] {
            assert!(ssh_receiver_failed_before_transfer(message), "{message}");
        }
        for message in [
            "atp failed: [ASUP-E802] handshake rejected by peer: certificate rejected",
            "atp failed: [ASUP-E804] transport timeout during send receipt after 60s",
            "atp failed: proof delivery failed",
            "atp failed: unknown error: atp failed: io error: accept timed out after 60s",
            "remote atp failed: io error: accept timed out after 60s",
            "ssh: Connection reset by peer",
            "<remote stderr unavailable>",
        ] {
            assert!(!ssh_receiver_failed_before_transfer(message), "{message}");
        }
    }

    #[test]
    fn auto_security_policy_allows_default_metadata_preserving_path() {
        let cli = Cli::parse_from([
            "atp",
            "send",
            "./src",
            "receiver.example:8472",
            "--transport",
            "auto",
        ]);
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };

        validate_auto_security_policy(&args)
            .expect("default metadata-preserving policy selects authenticated QUIC");
        assert_eq!(
            Transport::auto_fallback_order(
                cli_content_delta_enabled(args.no_delta),
                args.allow_plaintext_fallback,
                false,
            ),
            &[Transport::Quic]
        );
    }

    #[test]
    fn auto_security_policy_allows_explicit_plaintext_fallback() {
        let cli = Cli::parse_from([
            "atp",
            "send",
            "./src",
            "receiver.example:8472",
            "--transport",
            "auto",
            "--allow-plaintext-fallback",
        ]);
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };

        validate_auto_security_policy(&args).expect("operator explicitly allowed downgrade");
    }

    #[test]
    fn plaintext_fallback_flag_rejects_non_auto_transport() {
        let cli = Cli::parse_from([
            "atp",
            "send",
            "./src",
            "receiver.example:8472",
            "--transport",
            "tcp",
            "--allow-plaintext-fallback",
        ]);
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };

        assert!(validate_auto_security_policy(&args).is_err());
    }

    #[test]
    fn direct_delta_sidecar_is_disabled_without_explicit_lab_opt_in() {
        let cli = Cli::parse_from([
            "atp",
            "send",
            "./source-does-not-need-to-exist",
            "127.0.0.1:9",
            "--transport",
            "rq",
        ]);
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };

        assert!(
            prepare_direct_delta_send(&args, "127.0.0.1:9".parse().unwrap())
                .expect("disabled sidecar must not perform network I/O")
                .is_none()
        );
    }

    #[test]
    fn removed_plaintext_delta_sidecar_flag_is_rejected_before_network_io() {
        let cli = Cli::parse_from([
            "atp",
            "send",
            "./source-does-not-need-to-exist",
            "127.0.0.1:9",
            "--transport",
            "quic",
            "--allow-unauthenticated-delta-sidecar",
        ]);
        let Command::Send(args) = cli.command else {
            panic!("expected send command");
        };

        let error = run_send_to_addrs(args, &["127.0.0.1:9".parse().unwrap()], true, None, None)
            .expect_err("removed sidecar flag must fail before network I/O");
        assert!(error.contains("was removed"));
    }

    #[test]
    fn delta_tree_chunker_uses_smaller_content_defined_chunks() {
        // Deterministic high-entropy fixture data. Affine byte patterns like
        // `(idx * 31 + idx / 7) % 251` are short-periodic, so the whole
        // stream contains only ~1.7k distinct hash windows — far too few for
        // any content-defined boundary rule targeting 32 KiB averages.
        let data = delta_tree_fixture_bytes(512 * 1024, 0x5eed);

        let chunks = split_delta_tree_object_chunks(&data).expect("delta chunks");
        let rebuilt = chunks.concat();
        let min_chunk = DELTA_TREE_OBJECT_MIN_CHUNK_BYTES;
        let max_chunk = DELTA_TREE_OBJECT_MAX_CHUNK_BYTES;

        assert_eq!(rebuilt, data);
        assert!(
            chunks.len() > 2,
            "256 KiB chunks would produce only two chunks"
        );
        assert!(
            chunks
                .iter()
                .take(chunks.len().saturating_sub(1))
                .all(|chunk| chunk.len() >= min_chunk && chunk.len() <= max_chunk)
        );
        assert!(
            chunks.iter().any(|chunk| chunk.len() < max_chunk),
            "gear hash should find content boundaries before the hard cap"
        );
    }

    #[test]
    fn delta_tree_chunker_resynchronizes_after_insert() {
        let mut original = delta_tree_fixture_bytes(768 * 1024, 0xfeed);
        let original_chunks = split_delta_tree_object_chunks(&original).expect("original chunks");
        original.splice(96 * 1024..96 * 1024, [0xA5; 257]);
        let shifted_chunks = split_delta_tree_object_chunks(&original).expect("shifted chunks");

        let original_hashes = original_chunks
            .iter()
            .map(|chunk| hex::encode(Sha256::digest(chunk)))
            .collect::<std::collections::BTreeSet<_>>();
        let shared = shifted_chunks
            .iter()
            .map(|chunk| hex::encode(Sha256::digest(chunk)))
            .filter(|hash| original_hashes.contains(hash))
            .count();

        assert!(
            shared * 2 >= original_chunks.len(),
            "content-defined chunks should resynchronize after a small insert"
        );
    }

    #[test]
    fn delta_tree_chunker_localizes_same_length_edit() {
        let original = delta_tree_fixture_bytes(2 * 1024 * 1024, 0xabcd);
        let mut edited = original.clone();
        let edit_start = 1024 * 1024;
        let edit_len = 100 * 1024;
        for (offset, byte) in edited[edit_start..edit_start + edit_len]
            .iter_mut()
            .enumerate()
        {
            *byte = ((offset * 73 + 19) % 251) as u8;
        }

        let original_chunks = split_delta_tree_object_chunks(&original).expect("original chunks");
        let edited_chunks = split_delta_tree_object_chunks(&edited).expect("edited chunks");
        let original_hashes = original_chunks
            .iter()
            .map(|chunk| (hex::encode(Sha256::digest(chunk)), chunk.len()))
            .collect::<std::collections::BTreeSet<_>>();
        let edited_missing_bytes = edited_chunks
            .iter()
            .filter(|chunk| {
                !original_hashes.contains(&(hex::encode(Sha256::digest(chunk)), chunk.len()))
            })
            .map(Vec::len)
            .sum::<usize>();

        assert!(
            edited_missing_bytes <= 192 * 1024,
            "100KiB same-length edit should not dirty {} bytes of delta chunks",
            edited_missing_bytes
        );
    }

    fn delta_tree_fixture_bytes(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|idx| {
                state = state
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223)
                    .wrapping_add(u32::try_from(idx & 0xffff).expect("masked index fits"));
                (state >> 16) as u8
            })
            .collect()
    }

    fn sort_delta_tree_files(files: &mut [DeltaTreeFile]) {
        files.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    }

    #[test]
    fn delta_tree_object_move_keeps_payload_chunks_path_independent() {
        let payloads = (0..64)
            .map(|idx| delta_tree_fixture_bytes(24 * 1024 + (idx % 5) * 307, 97 + idx as u32))
            .collect::<Vec<_>>();

        let mut before = payloads
            .iter()
            .enumerate()
            .map(|(idx, bytes)| DeltaTreeFile {
                rel_path: format!("tree/a/file-{idx:02}.bin"),
                bytes: bytes.clone(),
            })
            .collect::<Vec<_>>();
        let mut after = payloads
            .iter()
            .enumerate()
            .map(|(idx, bytes)| DeltaTreeFile {
                rel_path: if idx == 0 {
                    "tree/z/file-00.bin".to_string()
                } else {
                    format!("tree/a/file-{idx:02}.bin")
                },
                bytes: bytes.clone(),
            })
            .collect::<Vec<_>>();
        sort_delta_tree_files(&mut before);
        sort_delta_tree_files(&mut after);

        let encoded = encode_delta_tree_object(&after).expect("encode moved tree object");
        let decoded = decode_delta_tree_object(&encoded, DEFAULT_MAX_TRANSFER_BYTES)
            .expect("decode moved tree object");
        assert_eq!(decoded.len(), after.len());
        for (observed, expected) in decoded.iter().zip(&after) {
            assert_eq!(observed.rel_path, expected.rel_path);
            assert_eq!(observed.bytes, expected.bytes);
        }

        let receiver = build_delta_snapshot_from_files(before, DEFAULT_MAX_TRANSFER_BYTES)
            .expect("receiver snapshot");
        let sender = build_delta_snapshot_from_files(after, DEFAULT_MAX_TRANSFER_BYTES)
            .expect("sender snapshot");
        let coverage = ReceiverCasCoverage::from_manifest(&receiver.manifest);
        let plan = plan_incremental_resync_with_receiver_coverage(
            &sender.manifest,
            Some(&receiver.manifest),
            &coverage,
        );

        assert_eq!(plan.mode, DeltaResyncMode::DeltaChunks);
        assert!(
            plan.missing_bytes < sender.manifest.total_size_bytes / 4,
            "tree move should not dirty the full payload table: missing={} total={}",
            plan.missing_bytes,
            sender.manifest.total_size_bytes
        );

        let package =
            build_delta_package(&sender, &plan, &receiver.manifest, &[]).expect("delta package");
        assert!(
            package.payload_bytes < sender.manifest.total_size_bytes / 4,
            "tree move package should stay proportional to path/index churn: payload={} total={}",
            package.payload_bytes,
            sender.manifest.total_size_bytes
        );
    }

    fn one_chunk_delta_snapshot(tree_id: &str, bytes: Vec<u8>) -> DeltaSourceSnapshot {
        let size_bytes = u64::try_from(bytes.len()).expect("test payload length");
        let chunk = CasChunkRef::from_bytes(0, 0, &bytes).expect("chunk ref");
        let manifest =
            PersistentChunkManifest::new(tree_id, vec![chunk.clone()]).expect("manifest");
        let object_sha256_hex = hex::encode(Sha256::digest(&bytes));
        let mut chunks_by_content = BTreeMap::new();
        chunks_by_content.insert(chunk.content_id.to_hex(), bytes);
        DeltaSourceSnapshot {
            manifest,
            chunks_by_content,
            object_sha256_hex,
            logical_file_bytes: size_bytes,
        }
    }

    #[test]
    fn delta_package_target_manifest_prefers_base64_metadata_when_smaller() {
        let mut chunks = Vec::new();
        let mut byte_offset = 0u64;
        for index in 0..512u32 {
            let size = 512 + usize::try_from(index % 17).expect("small modulus fits");
            let bytes = delta_tree_fixture_bytes(size, index);
            let chunk = CasChunkRef::from_bytes(index, byte_offset, &bytes).expect("chunk ref");
            byte_offset = byte_offset
                .checked_add(chunk.size_bytes)
                .expect("test manifest size fits");
            chunks.push(chunk);
        }
        let manifest =
            PersistentChunkManifest::new("large-package-manifest", chunks).expect("large manifest");
        let manifest_bytes = manifest.to_canonical_bytes();
        let legacy_hex = hex::encode(&manifest_bytes);

        let (target_manifest_hex, target_manifest_b64) =
            encode_delta_package_target_manifest(&manifest_bytes);

        assert!(target_manifest_hex.is_none());
        let encoded = target_manifest_b64.expect("base64 manifest metadata");
        assert!(
            encoded.len() * 4 < legacy_hex.len() * 3,
            "base64 manifest metadata should cut hex bloat: base64={} legacy_hex={}",
            encoded.len(),
            legacy_hex.len()
        );

        let metadata = DeltaPackageMetadata {
            schema: DELTA_PACKAGE_SCHEMA.to_string(),
            target_manifest_hex: None,
            target_manifest_b64: Some(encoded),
            object_sha256_hex: hex::encode(Sha256::digest(&manifest_bytes)),
            missing_chunks: Vec::new(),
            subdelta_chunks: Vec::new(),
            repeated_chunks: Vec::new(),
        };
        let decoded =
            decode_delta_package_target_manifest(&metadata).expect("decode base64 manifest");
        assert_eq!(decoded, manifest);

        let legacy = DeltaPackageMetadata {
            schema: DELTA_PACKAGE_SCHEMA.to_string(),
            target_manifest_hex: Some(legacy_hex),
            target_manifest_b64: None,
            object_sha256_hex: metadata.object_sha256_hex,
            missing_chunks: Vec::new(),
            subdelta_chunks: Vec::new(),
            repeated_chunks: Vec::new(),
        };
        let decoded_legacy =
            decode_delta_package_target_manifest(&legacy).expect("decode legacy hex manifest");
        assert_eq!(decoded_legacy, manifest);
    }

    #[test]
    fn delta_state_omits_eager_subchunk_signatures() {
        let receiver = one_chunk_delta_snapshot("tree-a", vec![7; 64 * 1024]);
        let state = delta_cli_state_from_snapshot(&receiver).expect("receiver state");
        let encoded = serde_json::to_string(&state).expect("state json");

        assert!(state.chunk_signatures.is_empty());
        assert!(
            !encoded.contains("chunk_signatures"),
            "compact sidecar state must not eagerly ship per-chunk subchunk signatures: {encoded}"
        );
    }

    #[test]
    fn lazy_signature_response_returns_only_requested_chunks() {
        let receiver = one_chunk_delta_snapshot("tree-a", vec![3; 64 * 1024]);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path();
        let state_dir = dest.join(DELTA_STATE_DIR);
        let chunk_dir = state_dir.join(DELTA_CHUNK_DIR);
        fs::create_dir_all(&chunk_dir).expect("state chunk dir");

        let state = delta_cli_state_from_snapshot(&receiver).expect("receiver state");
        let state_path = state_dir.join(DELTA_STATE_FILE);
        fs::write(&state_path, serde_json::to_vec(&state).expect("state json"))
            .expect("write state");
        for (content_id_hex, payload) in &receiver.chunks_by_content {
            fs::write(chunk_dir.join(format!("{content_id_hex}.chunk")), payload)
                .expect("write chunk");
        }

        let chunk = &receiver.manifest.chunks[0];
        let response = build_delta_subchunk_signature_response(
            dest,
            DeltaSubchunkSignatureRequest {
                schema: DELTA_SUBCHUNK_SIGNATURE_REQUEST_SCHEMA.to_string(),
                chunks: vec![
                    DeltaSubchunkSignatureRequestChunk {
                        content_id_hex: chunk.content_id.to_hex(),
                        size_bytes: chunk.size_bytes,
                    },
                    DeltaSubchunkSignatureRequestChunk {
                        content_id_hex: chunk.content_id.to_hex(),
                        size_bytes: chunk.size_bytes,
                    },
                ],
            },
        )
        .expect("signature response");

        assert_eq!(response.schema, DELTA_SUBCHUNK_SIGNATURE_RESPONSE_SCHEMA);
        assert_eq!(response.signatures.len(), 1);
        assert_eq!(
            response.signatures[0].content_id_hex,
            chunk.content_id.to_hex()
        );
        assert_eq!(response.signatures[0].size_bytes, chunk.size_bytes);
    }

    #[test]
    fn delta_package_build_uses_subdelta_when_whole_chunk_would_fallback() {
        let old = (0..(64 * 1024))
            .map(|idx| ((idx * 17 + idx / 5 + 41) % 251) as u8)
            .collect::<Vec<_>>();
        let mut new = old.clone();
        for byte in &mut new[24 * 1024..25 * 1024] {
            *byte ^= 0x5a;
        }

        let receiver = one_chunk_delta_snapshot("tree-a", old.clone());
        let sender = one_chunk_delta_snapshot("tree-a", new.clone());
        let receiver_coverage = ReceiverCasCoverage::from_manifest(&receiver.manifest);
        let plan = plan_incremental_resync_with_receiver_coverage(
            &sender.manifest,
            Some(&receiver.manifest),
            &receiver_coverage,
        );

        assert_eq!(plan.mode, DeltaResyncMode::FullObjectFallback);
        assert_eq!(plan.missing_bytes, sender.manifest.total_size_bytes);

        let receiver_signatures = vec![ReceiverSubchunkSignature {
            chunk: receiver.manifest.chunks[0].clone(),
            signature: delta_subchunk::signature(&old, delta_subchunk::DEFAULT_SUBBLOCK_BYTES),
        }];
        let package = build_delta_package(&sender, &plan, &receiver.manifest, &receiver_signatures)
            .expect("package");

        assert_eq!(package.whole_chunks.len(), 0);
        assert_eq!(package.subdelta_chunks.len(), 1);
        assert!(package.payload_bytes < sender.manifest.total_size_bytes);

        let subdelta = &package.subdelta_chunks[0];
        let ops = decode_subdelta_ops(&subdelta.encoded_ops).expect("sub-delta ops");
        let expected_sha256 =
            decode_sha256_hex(&subdelta.target_sha256_hex, "test target sha256").unwrap();
        let rebuilt = delta_subchunk::reconstruct_verified(&old, &ops, &expected_sha256)
            .expect("reconstruct target chunk");
        assert_eq!(rebuilt, new);
    }

    #[test]
    fn delta_package_build_fetches_overlapping_subdelta_base_after_cdc_drift() {
        let wrong_base = (0..(16 * 1024))
            .map(|idx| ((idx * 5 + 91) % 251) as u8)
            .collect::<Vec<_>>();
        let good_base = (0..(64 * 1024))
            .map(|idx| ((idx * 23 + idx / 7 + 11) % 253) as u8)
            .collect::<Vec<_>>();
        let mut target = good_base[..32 * 1024].to_vec();
        for byte in &mut target[12 * 1024..13 * 1024] {
            *byte ^= 0x63;
        }

        let sender = one_chunk_delta_snapshot("edited-file", target.clone());
        let wrong_chunk = CasChunkRef::from_bytes(0, 0, &wrong_base).expect("wrong chunk");
        let good_chunk = CasChunkRef::from_bytes(
            1,
            u64::try_from(wrong_base.len()).expect("wrong len"),
            &good_base,
        )
        .expect("good chunk");
        let receiver_manifest =
            PersistentChunkManifest::new("edited-file", vec![wrong_chunk, good_chunk.clone()])
                .expect("receiver manifest");
        let receiver_coverage = ReceiverCasCoverage::from_manifest(&receiver_manifest);
        let plan = plan_incremental_resync_with_receiver_coverage(
            &sender.manifest,
            Some(&receiver_manifest),
            &receiver_coverage,
        );
        assert_eq!(plan.mode, DeltaResyncMode::FullObjectFallback);

        let candidates =
            receiver_subchunk_signature_candidates(&plan, &receiver_manifest).expect("candidates");
        assert!(
            candidates
                .iter()
                .any(|chunk| delta_chunk_refs_match(chunk, &good_chunk)),
            "CLI sidecar must request overlapping bases, not only same-index bases"
        );

        let receiver_signatures = candidates
            .iter()
            .map(|chunk| {
                let payload = if delta_chunk_refs_match(chunk, &good_chunk) {
                    good_base.as_slice()
                } else {
                    wrong_base.as_slice()
                };
                ReceiverSubchunkSignature {
                    chunk: chunk.clone(),
                    signature: delta_subchunk::signature(
                        payload,
                        delta_subchunk::DEFAULT_SUBBLOCK_BYTES,
                    ),
                }
            })
            .collect::<Vec<_>>();
        let package = build_delta_package(&sender, &plan, &receiver_manifest, &receiver_signatures)
            .expect("package");

        assert_eq!(package.whole_chunks.len(), 0);
        assert_eq!(package.subdelta_chunks.len(), 1);
        assert!(package.payload_bytes < sender.manifest.total_size_bytes / 4);
        assert_eq!(
            package.subdelta_chunks[0].base_chunk.content_id,
            good_chunk.content_id
        );

        let subdelta = &package.subdelta_chunks[0];
        let ops = decode_subdelta_ops(&subdelta.encoded_ops).expect("sub-delta ops");
        let expected_sha256 =
            decode_sha256_hex(&subdelta.target_sha256_hex, "test target sha256").unwrap();
        let rebuilt = delta_subchunk::reconstruct_verified(&good_base, &ops, &expected_sha256)
            .expect("reconstruct target chunk");
        assert_eq!(rebuilt, target);
    }

    #[test]
    fn delta_package_build_dedupes_repeated_missing_chunks() {
        let repeated = (0..(8 * 1024))
            .map(|idx| ((idx * 31 + idx / 7 + 43) % 251) as u8)
            .collect::<Vec<_>>();
        let unique = (0..(2 * 1024))
            .map(|idx| ((idx * 11 + idx / 3 + 97) % 253) as u8)
            .collect::<Vec<_>>();
        let object_bytes = [repeated.as_slice(), unique.as_slice(), repeated.as_slice()].concat();
        let chunk0 = CasChunkRef::from_bytes(0, 0, &repeated).expect("chunk 0");
        let chunk1 = CasChunkRef::from_bytes(
            1,
            u64::try_from(repeated.len()).expect("repeat len"),
            &unique,
        )
        .expect("chunk 1");
        let chunk2 = CasChunkRef::from_bytes(
            2,
            u64::try_from(repeated.len() + unique.len()).expect("offset"),
            &repeated,
        )
        .expect("chunk 2");
        let manifest =
            PersistentChunkManifest::new("tree-a", vec![chunk0.clone(), chunk1.clone(), chunk2])
                .expect("manifest");
        let mut chunks_by_content = BTreeMap::new();
        chunks_by_content.insert(chunk0.content_id.to_hex(), repeated.clone());
        chunks_by_content.insert(chunk1.content_id.to_hex(), unique.clone());
        let sender = DeltaSourceSnapshot {
            manifest,
            chunks_by_content,
            object_sha256_hex: hex::encode(Sha256::digest(&object_bytes)),
            logical_file_bytes: u64::try_from(object_bytes.len()).expect("object len"),
        };
        let receiver_manifest =
            PersistentChunkManifest::new("tree-a", Vec::new()).expect("empty receiver manifest");
        let receiver_coverage = ReceiverCasCoverage::from_manifest(&receiver_manifest);
        let plan = plan_incremental_resync_with_receiver_coverage(
            &sender.manifest,
            Some(&receiver_manifest),
            &receiver_coverage,
        );

        let package =
            build_delta_package(&sender, &plan, &receiver_manifest, &[]).expect("package");

        assert_eq!(package.whole_chunks.len(), 2);
        assert_eq!(package.subdelta_chunks.len(), 0);
        assert_eq!(package.repeated_chunks.len(), 1);
        assert_eq!(
            package.payload_bytes,
            u64::try_from(repeated.len() + unique.len()).expect("payload len")
        );
        assert_eq!(
            package.repeated_chunks[0].chunk.content_id,
            package.whole_chunks[0].chunk.content_id
        );
    }

    #[test]
    fn delta_state_addr_uses_next_port_for_direct_sidecar() {
        let base: SocketAddr = "127.0.0.1:8472".parse().unwrap();
        assert_eq!(
            delta_state_addr(base).unwrap().to_string(),
            "127.0.0.1:8473"
        );

        let max: SocketAddr = "127.0.0.1:65535".parse().unwrap();
        assert!(delta_state_addr(max).is_none());
    }

    #[test]
    fn delta_sidecar_retry_filter_only_retries_transient_connect_failures() {
        use std::io::{Error, ErrorKind};

        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::AddrNotAvailable,
        ] {
            assert!(retryable_delta_state_connect_error(&Error::from(kind)));
        }
        assert!(!retryable_delta_state_connect_error(&Error::from(
            ErrorKind::PermissionDenied,
        )));
        assert!(!retryable_delta_state_connect_error(&Error::from(
            ErrorKind::InvalidInput,
        )));
    }

    #[test]
    fn delta_sidecar_reader_accepts_exact_limit_and_rejects_limit_plus_one() {
        let mut exact = std::io::Cursor::new(b"12345678".to_vec());
        assert_eq!(
            read_utf8_body_limited(&mut exact, 8).expect("exact limit should fit"),
            "12345678"
        );

        let mut oversized = std::io::Cursor::new(b"123456789".to_vec());
        let error =
            read_utf8_body_limited(&mut oversized, 8).expect_err("limit plus one must fail closed");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds 8 byte limit"));
    }

    #[test]
    fn delta_sidecar_json_encoder_stops_at_limit() {
        assert_eq!(
            encode_json_body_limited(&"1234", 6).expect("encoded JSON is exactly six bytes"),
            br#""1234""#
        );
        let error = encode_json_body_limited(&"1234", 5)
            .expect_err("bounded writer must reject an oversized response");
        assert!(error.contains("exceeds 5 byte limit"));
    }

    #[test]
    fn delta_sidecar_signature_work_budget_accepts_limit_and_rejects_limit_plus_one() {
        let mut used = 0;
        charge_delta_signature_blocks(&mut used, 8, 8).expect("exact work limit should fit");
        assert_eq!(used, 8);
        let error = charge_delta_signature_blocks(&mut used, 1, 8)
            .expect_err("work limit plus one must fail before signature allocation");
        assert!(error.contains("8 block work limit"));
        assert_eq!(used, 8);
    }

    #[test]
    fn delta_sidecar_request_enforces_absolute_deadline_against_trickle() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let writer = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).expect("connect loopback");
            for _ in 0..20 {
                if stream.write_all(b" ").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let (mut stream, _) = listener.accept().expect("accept loopback");
        let started = Instant::now();
        let error =
            read_delta_state_sidecar_request(&mut stream, started + Duration::from_millis(60))
                .expect_err("continuous trickle must not extend the absolute deadline");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
        writer.join().expect("join trickle writer");
    }

    #[test]
    fn delta_sidecar_client_read_enforces_absolute_deadline_against_trickle() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let writer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept loopback");
            for _ in 0..20 {
                if stream.write_all(b" ").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let mut stream = std::net::TcpStream::connect(addr).expect("connect loopback");
        let started = Instant::now();
        let error =
            read_utf8_body_before_deadline(&mut stream, 1024, started + Duration::from_millis(60))
                .expect_err("peer trickle must not reset the client deadline");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
        writer.join().expect("join trickle writer");
    }

    #[test]
    fn delta_sidecar_file_reader_rejects_limit_plus_one() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let path = temp.path().join("oversized-state.json");
        fs::write(&path, b"123456789").expect("write oversized fixture");
        let mut file = fs::File::open(&path).expect("open oversized fixture");

        let error = read_file_limited_before_deadline(&mut file, 8, None, "read test delta state")
            .expect_err("limit+1 file must reject before unbounded allocation");

        assert!(error.contains("exceeds 8 byte limit"));
    }

    #[test]
    fn delta_sidecar_json_parse_honors_expired_compute_deadline() {
        let deadline = Instant::now();
        let error = decode_json_body_before_deadline::<DeltaSubchunkSignatureRequest>(
            br#"{"schema":"ignored","chunks":[]}"#,
            deadline,
            "parse test request",
        )
        .expect_err("expired compute deadline must reject before parsing");

        assert!(error.contains("connection deadline"));
    }

    #[test]
    fn delta_sidecar_rejects_noncanonical_remote_signature_before_diff() {
        let payload = vec![0x5a; delta_subchunk::DEFAULT_SUBBLOCK_BYTES];
        let candidate = CasChunkRef::from_bytes(0, 0, &payload).expect("candidate chunk");
        let malformed: SubBlockSignature = serde_json::from_value(serde_json::json!({
            "block_size": 0,
            "total_len": payload.len(),
            "blocks": [{
                "weak": 0,
                "strong": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "offset": 0,
                "len": 0
            }]
        }))
        .expect("deserialize hostile signature fixture");
        let states = vec![DeltaChunkSignatureState {
            content_id_hex: candidate.content_id.to_hex(),
            size_bytes: candidate.size_bytes,
            signature: malformed,
        }];

        assert!(receiver_subchunk_signatures_from_states(&[candidate], &states).is_empty());
    }

    #[test]
    fn auto_selection_metadata_preserves_concrete_transport_and_attempts() {
        let report = serde_json::json!({
            "event": "atp_send",
            "transport": "tcp",
            "committed": true,
        });
        let attempts = vec![
            TransportAttempt {
                transport: Transport::Quic,
                status: TransportAttemptStatus::Failed("tls unavailable".to_string()),
            },
            TransportAttempt {
                transport: Transport::Rq,
                status: TransportAttemptStatus::Failed("auth missing".to_string()),
            },
            TransportAttempt {
                transport: Transport::Tcp,
                status: TransportAttemptStatus::Selected,
            },
        ];

        let annotated = add_auto_selection_metadata(report, &attempts);

        assert_eq!(annotated["transport"], "tcp");
        assert_eq!(annotated["requested_transport"], "auto");
        assert_eq!(annotated["selected_transport"], "tcp");
        assert_eq!(annotated["transport_attempts"][0]["transport"], "quic");
        assert_eq!(annotated["transport_attempts"][0]["status"], "failed");
        assert_eq!(
            annotated["transport_attempts"][0]["error"],
            "tls unavailable"
        );
        assert_eq!(annotated["transport_attempts"][2]["transport"], "tcp");
        assert_eq!(annotated["transport_attempts"][2]["status"], "selected");
        assert!(annotated["transport_attempts"][2]["error"].is_null());
    }

    #[test]
    fn auto_transport_exhausted_error_lists_failed_fallbacks() {
        let attempts = vec![
            TransportAttempt {
                transport: Transport::Quic,
                status: TransportAttemptStatus::Failed("quic refused".to_string()),
            },
            TransportAttempt {
                transport: Transport::Rq,
                status: TransportAttemptStatus::Failed("rq refused".to_string()),
            },
            TransportAttempt {
                transport: Transport::Tcp,
                status: TransportAttemptStatus::Failed("tcp refused".to_string()),
            },
        ];

        let error = auto_transport_exhausted_error(&attempts);

        assert!(error.contains("quic -> rq -> tcp"));
        assert!(error.contains("quic: quic refused"));
        assert!(error.contains("rq: rq refused"));
        assert!(error.contains("tcp: tcp refused"));
    }

    // ─── Channel bonding: donor leg (`atp bond-donate`) ───────────────────────

    #[test]
    fn bond_subcommands_parse_and_obsolete_static_assignment_flags_fail() {
        let donate = Cli::try_parse_from([
            "atp",
            "bond-donate",
            "/srv/source",
            "--to",
            "127.0.0.1:8473",
            "--rq-allow-unauthenticated-lab",
        ])
        .expect("parse bond-donate");
        assert!(matches!(donate.command, Command::BondDonate(_)));

        let recv = Cli::try_parse_from([
            "atp",
            "bond-recv",
            "/srv/dest",
            "/srv/source",
            "--expect-donors",
            "2",
            "--rq-allow-unauthenticated-lab",
            "--allow-special-files",
            "--sparse-files",
        ])
        .expect("parse bond-recv");
        let Command::BondRecv(recv) = recv.command else {
            panic!("expected bond-recv command");
        };
        assert!(recv.allow_special_files);
        assert!(recv.sparse_files);

        let recv_defaults = Cli::try_parse_from([
            "atp",
            "bond-recv",
            "/srv/dest",
            "/srv/source",
            "--expect-donors",
            "1",
            "--rq-allow-unauthenticated-lab",
        ])
        .expect("parse default bond-recv options");
        let Command::BondRecv(recv_defaults) = recv_defaults.command else {
            panic!("expected default bond-recv command");
        };
        assert!(!recv_defaults.allow_special_files);
        assert!(!recv_defaults.sparse_files);

        let pull = Cli::try_parse_from([
            "atp",
            "bond-pull",
            r"C:\shared\payload.bin",
            r"C:\incoming",
            "--donors",
            "wlap",
            "--advertise",
            "100.120.65.94:8473",
            "--remote-atp",
            r"C:\Users\jeffr\.local\bin\atp.exe",
            "--remote-shell",
            "powershell",
            "--rq-allow-unauthenticated-lab",
            "--allow-special-files",
            "--sparse-files",
        ])
        .expect("parse Windows bond-pull");
        let Command::BondPull(pull) = pull.command else {
            panic!("expected bond-pull command");
        };
        assert_eq!(pull.remote_shell, RemoteShell::Powershell);
        assert_eq!(pull.donors, vec!["wlap"]);
        assert!(pull.allow_special_files);
        assert!(pull.sparse_files);

        let descriptor = Cli::try_parse_from([
            "atp",
            "__bond-descriptor",
            "/srv/source",
            "--rq-allow-unauthenticated-lab",
        ])
        .expect("parse hidden descriptor command");
        assert!(matches!(descriptor.command, Command::BondDescriptor(_)));

        assert!(
            Cli::try_parse_from([
                "atp",
                "bond-donate",
                "/srv/source",
                "--to",
                "127.0.0.1:8473",
                "--donor-index",
                "0",
                "--donor-count",
                "1",
            ])
            .is_err(),
            "receiver-assigned donor identities must not regain obsolete CLI flags"
        );
    }

    fn bond_test_config() -> RqConfig {
        // Build the same fidelity policy used by the CLI while keeping these
        // descriptor-only tests independent of ATP_RQ_AUTH_KEY_HEX.
        RqConfig {
            symbol_size: DEFAULT_SYMBOL_SIZE,
            max_block_size: AUTO_MAX_BLOCK_SIZE,
            metadata_policy: selected_cli_metadata_policy(),
            preserve_hardlinks: true,
            ..RqConfig::default()
        }
    }

    fn bond_test_try_derive(
        runtime: &asupersync::runtime::Runtime,
        path: &Path,
    ) -> Result<BondTransferDescriptor, String> {
        let source = path.to_path_buf();
        let config = bond_test_config();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("bond test cx");
            derive_bond_transfer_descriptor(&cx, &source, &config, DEFAULT_MAX_TRANSFER_BYTES, None)
                .await
        }))
    }

    fn bond_test_derive(
        runtime: &asupersync::runtime::Runtime,
        path: &Path,
    ) -> BondTransferDescriptor {
        bond_test_try_derive(runtime, path).expect("derive bonded descriptor")
    }

    fn bond_test_prove_local_holding(
        runtime: &asupersync::runtime::Runtime,
        descriptor: &BondTransferDescriptor,
        path: &Path,
    ) -> Result<(), String> {
        let descriptor = descriptor.clone();
        let source = path.to_path_buf();
        runtime.block_on(runtime.handle().spawn(async move {
            descriptor
                .prove_local_holding(&source)
                .await
                .map_err(|error| error.to_string())
        }))
    }

    fn write_bond_payload(root: &Path, first: &[u8]) {
        fs::create_dir_all(root.join("sub")).expect("payload dirs");
        let paths = [root.join("a.bin"), root.join("sub/b.bin")];
        fs::write(&paths[0], first).expect("write a.bin");
        fs::write(&paths[1], b"second donor file").expect("write b.bin");
        let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for path in paths {
            fs::File::options()
                .write(true)
                .open(&path)
                .expect("open bond metadata fixture")
                .set_times(fs::FileTimes::new().set_modified(modified))
                .expect("set deterministic bond fixture mtime");
        }
    }

    #[test]
    fn pinned_bond_pull_requires_the_named_regular_file_even_for_an_empty_digest() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("artifact.bin");
        fs::write(&file, b"").unwrap();
        let runtime = build_runtime(2).unwrap();
        let descriptor = bond_test_derive(&runtime, &file);
        let digest = parse_bond_file_sha256(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
        )
        .unwrap();
        assert!(check_bond_file_identity(&descriptor, "/srv/artifact.bin", &digest).is_ok());
        assert!(check_bond_file_identity(&descriptor, "other.bin", &digest).is_err());
        assert!(check_bond_file_identity(&descriptor, "artifact.bin", &"0".repeat(64)).is_err());
        assert!(parse_bond_file_sha256(&"g".repeat(64)).is_err());
        assert!(parse_bond_file_sha256("abcd").is_err());
        let tree = bond_test_derive(&runtime, temp.path());
        assert!(check_bond_file_identity(&tree, "artifact.bin", &digest).is_err());
        #[cfg(unix)]
        {
            let link = temp.path().join("alias");
            std::os::unix::fs::symlink("artifact.bin", &link).unwrap();
            let alias = bond_test_derive(&runtime, &link);
            assert!(check_bond_file_identity(&alias, "alias", &digest).is_err());
        }
    }

    #[test]
    fn bond_descriptor_derivation_is_deterministic_and_content_addressed() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().join("payload");
        write_bond_payload(&root, b"hello bonded world");
        // A byte-identical copy at a different absolute path (a second donor's
        // disk) and a tampered copy (a drifted donor).
        let copy = temp.path().join("donor2").join("payload");
        write_bond_payload(&copy, b"hello bonded world");
        fs::File::options()
            .write(true)
            .open(copy.join("a.bin"))
            .expect("open donor with different metadata")
            .set_times(
                fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_800_000_000)),
            )
            .expect("set divergent donor mtime");
        let tampered = temp.path().join("donor3").join("payload");
        write_bond_payload(&tampered, b"HELLO bonded world");

        let runtime = build_runtime(2).expect("bond test runtime");
        let first = bond_test_derive(&runtime, &root);
        let second = bond_test_derive(&runtime, &root);
        let other_donor = bond_test_derive(&runtime, &copy);
        let drifted = bond_test_derive(&runtime, &tampered);

        assert_eq!(
            first, second,
            "same path twice must derive identical descriptors"
        );
        assert!(
            first.agrees_with(&other_donor),
            "byte-identical copies at different roots and with different platform metadata must agree"
        );
        assert_eq!(first.entry_object_id(0), second.entry_object_id(0));
        assert_eq!(first.entry_object_id(1), other_donor.entry_object_id(1));
        assert_eq!(
            first.transfer_id,
            channel_bonding::transfer_id_hex(
                &first.merkle_root_hex,
                first.total_bytes,
                first.entries.len(),
            ),
            "transfer id must be the rq merkle-derived id"
        );
        assert_eq!(first.entries.len(), 2);
        assert_eq!(first.symbol_size, DEFAULT_SYMBOL_SIZE);
        assert_eq!(first.max_block_size, AUTO_MAX_BLOCK_SIZE as u64);
        let metadata = first
            .metadata
            .as_ref()
            .expect("v4 metadata must be carried");
        assert!(metadata.entries.is_empty());
        assert!(metadata.directories.is_none());

        assert_ne!(
            first.transfer_id, drifted.transfer_id,
            "different bytes must produce a different transfer id"
        );
        assert!(!first.agrees_with(&drifted), "drifted copy must not agree");
        assert_ne!(first.entry_object_id(0), drifted.entry_object_id(0));
    }

    #[test]
    fn bond_descriptor_preserves_hardlinks_and_empty_directories() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let runtime = build_runtime(2).expect("bond test runtime");

        let hardlinks = temp.path().join("hardlinks");
        fs::create_dir(&hardlinks).expect("hardlink root");
        fs::write(hardlinks.join("a-primary.bin"), b"same inode").expect("hardlink primary");
        fs::hard_link(
            hardlinks.join("a-primary.bin"),
            hardlinks.join("b-alias.bin"),
        )
        .expect("hardlink alias");
        let descriptor = bond_test_try_derive(&runtime, &hardlinks)
            .expect("RQ bonding preserves hardlink topology");
        let metadata = descriptor
            .metadata
            .as_ref()
            .expect("bonded metadata commitment");
        let alias = metadata
            .entries
            .iter()
            .find(|entry| entry.rel_path == "b-alias.bin")
            .expect("hardlink alias metadata");
        assert_eq!(
            alias.metadata.hardlink_target.as_deref(),
            Some("a-primary.bin")
        );
        let alias_entry = descriptor
            .entries
            .iter()
            .find(|entry| entry.rel_path == "b-alias.bin")
            .expect("hardlink alias descriptor row");
        assert_eq!(alias_entry.size, 0);
        assert_eq!(
            alias_entry.sha256_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        bond_test_prove_local_holding(&runtime, &descriptor, &hardlinks)
            .expect("bonded hardlink donor proves local topology");

        let empty_tree = temp.path().join("empty-tree");
        fs::create_dir_all(empty_tree.join("nested-empty")).expect("nested empty directory");
        let empty_descriptor = bond_test_try_derive(&runtime, &empty_tree)
            .expect("RQ bonding preserves nested empty directories");
        let empty_entry = empty_descriptor
            .entries
            .iter()
            .find(|entry| entry.rel_path == "nested-empty")
            .expect("empty-directory descriptor row");
        assert_eq!(empty_entry.size, 0);
        assert_eq!(
            empty_entry.sha256_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let directory_metadata = empty_descriptor
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.directories.as_ref())
            .and_then(|directories| {
                directories
                    .entries
                    .iter()
                    .find(|entry| entry.rel_path == "nested-empty")
            })
            .expect("empty-directory metadata row");
        assert!(matches!(
            directory_metadata.metadata.file_kind,
            asupersync::net::atp::transport_common::FileKind::Directory
        ));
        bond_test_prove_local_holding(&runtime, &empty_descriptor, &empty_tree)
            .expect("bonded empty-directory donor proves local topology");
    }

    #[cfg(unix)]
    #[test]
    fn bond_descriptor_preserves_relative_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("temporary directory");
        let source = temp.path().join("source");
        fs::create_dir(&source).expect("source root");
        fs::write(source.join("a-target.bin"), b"target").expect("symlink target");
        symlink("a-target.bin", source.join("b-link.bin")).expect("source symlink");
        symlink("missing.bin", source.join("c-dangling.bin")).expect("source dangling symlink");
        let runtime = build_runtime(2).expect("bond test runtime");
        let descriptor = bond_test_try_derive(&runtime, &source)
            .expect("RQ bonding preserves portable symlink topology");
        let metadata = descriptor
            .metadata
            .as_ref()
            .expect("bonded metadata commitment");
        let link = metadata
            .entries
            .iter()
            .find(|entry| entry.rel_path == "b-link.bin")
            .expect("relative symlink metadata");
        assert_eq!(
            link.metadata.symlink_target.as_deref(),
            Some("a-target.bin")
        );
        let dangling = metadata
            .entries
            .iter()
            .find(|entry| entry.rel_path == "c-dangling.bin")
            .expect("dangling symlink metadata");
        assert_eq!(
            dangling.metadata.symlink_target.as_deref(),
            Some("missing.bin")
        );
        for rel_path in ["b-link.bin", "c-dangling.bin"] {
            let entry = descriptor
                .entries
                .iter()
                .find(|entry| entry.rel_path == rel_path)
                .expect("symlink descriptor row");
            assert_eq!(entry.size, 0);
            assert_eq!(
                entry.sha256_hex,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
        }
        assert_eq!(
            descriptor.transfer_id,
            channel_bonding::transfer_id_hex(
                &descriptor.merkle_root_hex,
                descriptor.total_bytes,
                descriptor.entries.len(),
            )
        );
        bond_test_prove_local_holding(&runtime, &descriptor, &source)
            .expect("bonded symlink donor proves local topology");
    }

    /// The CLI no longer constructs donor assignments — the receiver's
    /// enrollment welcome assigns index/count/UDP endpoints server-side — but
    /// the assignment validation the enrollment relies on must keep failing
    /// closed on the same shapes the old CLI flags used to catch.
    #[test]
    fn bond_donor_assignment_validates_index_count_and_auth() {
        use asupersync::net::atp::bonding::{BondAuthKeyRef, DonorAssignment};

        let receiver: SocketAddr = "127.0.0.1:9600".parse().expect("receiver addr");
        let assignment = DonorAssignment::new_static(
            2,
            3,
            vec![receiver],
            Some(BondAuthKeyRef::ControlPlane(
                "rq-auth-sha256:00ff".to_string(),
            )),
        );
        assignment.validate().expect("valid assignment");
        assert_eq!(assignment.donor_index, 2);
        assert_eq!(assignment.donor_count, 3);
        assert_eq!(assignment.receiver_udp_endpoints, vec![receiver]);
        assert!(assignment.requires_symbol_auth());
        assert!(assignment.owns_esi(2), "donor 2 of 3 owns esi 2");
        assert!(!assignment.owns_esi(1), "donor 2 of 3 must not own esi 1");

        let lab = DonorAssignment::new_static(0, 1, vec![receiver], None);
        lab.validate().expect("lab assignment");
        assert!(!lab.requires_symbol_auth());

        // index >= count, zero donors, and counts above the bonding ceiling
        // all fail closed before a single symbol can be sprayed.
        assert!(
            DonorAssignment::new_static(3, 3, vec![receiver], None)
                .validate()
                .is_err()
        );
        assert!(
            DonorAssignment::new_static(0, 0, vec![receiver], None)
                .validate()
                .is_err()
        );
        assert!(
            DonorAssignment::new_static(
                0,
                asupersync::net::atp::bonding::MAX_BONDING_DONORS + 1,
                vec![receiver],
                None,
            )
            .validate()
            .is_err()
        );
        // The same ceiling guards the CLI's --expect-donors surface.
        assert!(validate_bond_expected_donors(0).is_err());
        assert!(validate_bond_expected_donors(1).is_ok());
        assert!(
            validate_bond_expected_donors(asupersync::net::atp::bonding::MAX_BONDING_DONORS + 1)
                .is_err()
        );
    }

    #[test]
    fn bond_auth_key_id_is_a_stable_nonsecret_fingerprint() {
        // High-entropy fixed key (SHA-256 of "test") so AuthKey validation passes.
        let key_hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let upper = key_hex.to_ascii_uppercase();
        let id_a = bond_auth_key_id(Some(key_hex), false).expect("auth key id");
        let id_b =
            bond_auth_key_id(Some(upper.as_str()), false).expect("case-insensitive auth key id");
        assert_eq!(id_a, id_b, "same key bytes must fingerprint identically");

        let id = id_a.expect("authenticated key produces an id");
        assert!(id.starts_with("rq-auth-sha256:"));
        assert!(
            !id.contains(key_hex),
            "fingerprint must never embed the key material"
        );
    }

    #[test]
    fn bond_donate_json_reports_the_donor_leg() {
        let spray = transport_rq::BondedDonorSendReport {
            transfer_id: "tid-bond".to_string(),
            donor_index: 1,
            donor_count: 4,
            receiver_endpoints: vec!["127.0.0.1:9600".parse().expect("receiver addr")],
            entries: 2,
            blocks: 3,
            source_symbols_sent: 10,
            repair_symbols_sent: 5,
            symbols_sent: 15,
            pacing: transport_rq::BondedDonorPacingReport {
                initial_rate_bytes_per_sec: 1_000_000,
                final_rate_bytes_per_sec: 2_000_000,
                burst_symbols: 32,
                burst_bytes: 44_800,
                datagram_bytes: 1_400,
                clean_round0_ramp_enabled: true,
            },
            udp_send_acceleration: transport_rq::UdpSendAccelerationReport::default(),
        };
        // The donor leg now runs the full enrollment + feedback control loop,
        // so the report wraps the round-0 spray with the receiver-assigned
        // identity, served feedback rounds, and the fail-closed receipt.
        let report = transport_rq::BondedDonateReport {
            transfer_id: "tid-bond".to_string(),
            donor_index: 1,
            donor_count: 4,
            feedback_rounds: 2,
            symbols_sent: 21,
            spray,
            receipt: transport_rq::ReceiveReceipt {
                committed: true,
                bytes_received: 96_007,
                files: 1,
                sha_ok: true,
                merkle_ok: true,
                symbols_accepted: 90,
                feedback_rounds: 2,
                reason: None,
                committed_paths: vec!["/tmp/dst/payload.bin".to_string()],
            },
        };

        let json = bond_donate_json(&report, Some(Duration::from_millis(10)), false);

        assert_eq!(json["event"], "atp_bond_donate");
        assert_eq!(json["transport"], "rq");
        assert_eq!(json["symbol_transport"], "udp");
        assert_eq!(json["transfer_id"], "tid-bond");
        assert_eq!(json["donor_index"], 1);
        assert_eq!(json["donor_count"], 4);
        assert_eq!(json["feedback_rounds"], 2);
        assert_eq!(json["committed"], true);
        assert_eq!(json["sha_ok"], true);
        assert_eq!(json["merkle_ok"], true);
        assert_eq!(json["receiver_endpoints"][0], "127.0.0.1:9600");
        assert_eq!(json["source_symbols_sent"], 10);
        assert_eq!(json["repair_symbols_sent"], 5);
        assert_eq!(json["round0_symbols_sent"], 15);
        assert_eq!(json["symbols_sent"], 21);
        assert_eq!(json["pacing"]["burst_symbols"], 32);
        assert_eq!(json["pacing"]["clean_round0_ramp_enabled"], true);
        assert_eq!(json["metrics"]["chosen_fanout"], 1);
        assert_eq!(json["metrics"]["symbols_accepted"], 90);

        let mut stream_report = report.clone();
        stream_report.spray.receiver_endpoints.clear();
        let stream = bond_donate_json(&stream_report, Some(Duration::from_millis(10)), true);
        assert_eq!(stream["symbol_transport"], "control-stream");
        assert_eq!(stream["symbols_sent"], 21);
        assert_eq!(stream["metrics"]["chosen_fanout"], 1);
        assert!(stream["round0_payload_bytes"].is_null());
        assert!(stream["udp_send_acceleration"].is_null());
        assert!(stream["metrics"]["bytes"].is_null());
        assert!(stream["metrics"]["throughput_bytes_per_sec"].is_null());
    }

    #[test]
    fn bond_recv_json_reports_enrollment_ingress_and_reallocation() {
        use asupersync::net::atp::bonding::BondedDonorIngressStats;

        let report = transport_rq::BondedReceiveReport {
            transfer_id: "tid-bond".to_string(),
            bytes_received: 200_003,
            files: 1,
            committed: true,
            symbols_accepted: 180,
            feedback_rounds: 2,
            committed_paths: vec![PathBuf::from("/tmp/dst/payload.bin")],
            enrolled_donors: 2,
            reallocated_repair_windows: 7,
            donor_ingress: vec![
                (
                    0,
                    BondedDonorIngressStats {
                        symbols_received: 120,
                        symbols_accepted: 100,
                        duplicate_symbols: 20,
                        source_symbols_accepted: 90,
                        repair_symbols_accepted: 10,
                        symbols_rejected_by_retention: 0,
                    },
                ),
                (
                    1,
                    BondedDonorIngressStats {
                        symbols_received: 90,
                        symbols_accepted: 80,
                        duplicate_symbols: 10,
                        source_symbols_accepted: 60,
                        repair_symbols_accepted: 20,
                        symbols_rejected_by_retention: 0,
                    },
                ),
            ],
        };

        let json = bond_recv_json(&report, 4, Some(Duration::from_millis(25)));

        assert_eq!(json["event"], "atp_bond_receive");
        assert_eq!(json["transport"], "rq");
        assert_eq!(json["committed"], true);
        assert_eq!(json["bytes_received"], 200_003);
        assert_eq!(json["enrolled_donors"], 2);
        assert_eq!(json["reallocated_repair_windows"], 7);
        assert_eq!(json["donor_ingress"][0]["donor_index"], 0);
        assert_eq!(json["donor_ingress"][0]["symbols_accepted"], 100);
        assert_eq!(json["donor_ingress"][1]["donor_index"], 1);
        assert_eq!(json["donor_ingress"][1]["symbols_received"], 90);
        assert_eq!(json["metrics"]["chosen_fanout"], 4);
        assert_eq!(json["committed_paths"][0], "/tmp/dst/payload.bin");
    }

    // ─── Channel bonding: orchestrator (`atp bond-pull`) ──────────────────────

    #[test]
    fn bond_pull_reference_uses_only_a_usable_named_donor_and_preserves_strict_default() {
        let hosts = ["offline", "missing-source", "reference", "another"].map(str::to_owned);
        let mut skipped = Vec::new();
        let mut fetches = Vec::new();
        let (descriptor, host, selected) = bond_pull_reference(
            &hosts,
            2,
            |h| {
                if h == "offline" {
                    Err("SSH offline".into())
                } else {
                    Ok(())
                }
            },
            |h, _| {
                fetches.push(h.to_string());
                if h == "missing-source" {
                    Err("no payload".into())
                } else {
                    Ok(42)
                }
            },
            &mut skipped,
        )
        .unwrap();
        assert_eq!((descriptor, host.as_str()), (42, "reference"));
        assert_eq!(fetches, ["missing-source", "reference"]);
        assert_eq!(selected.len(), 2);
        assert_eq!(skipped.len(), 2);
        let strict = bond_minimum_donors(4, None).unwrap();
        assert_eq!(strict, 4);
        assert!(bond_minimum_donors(4, Some(5)).is_err());
        assert!(
            bond_pull_reference(
                &hosts,
                strict,
                |_| Err::<(), _>("offline".into()),
                |_, _| Ok(()),
                &mut Vec::new()
            )
            .is_err()
        );
    }

    fn bond_pull_test_args(advertise: Option<SocketAddr>, listen: SocketAddr) -> BondPullArgs {
        BondPullArgs {
            source: "/srv/data/payload.bin".to_string(),
            dest: PathBuf::from("/tmp/dst"),
            donors: vec!["donor@h1".to_string(), "donor@h2".to_string()],
            min_donors: None,
            expect_file_sha256: None,
            advertise,
            listen,
            udp_bind: None,
            remote_atp: "atp".to_string(),
            remote_shell: RemoteShell::Auto,
            transport: BondDialPreference::Auto,
            ssh_forward_port: None,
            udp_probe_timeout_ms: DEFAULT_BOND_UDP_PROBE_TIMEOUT_MS,
            ssh_options: Vec::new(),
            descriptor_timeout_secs: 300,
            peer_id: "atp-bond-pull".to_string(),
            max_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            bwlimit_bps: None,
            workers: 4,
            accept_timeout_secs: DEFAULT_RECV_ACCEPT_TIMEOUT_SECS,
            symbol_size: None,
            max_block_size: MaxBlockSizeArg::Auto,
            repair_overhead: DEFAULT_REPAIR_OVERHEAD,
            rq_auth_key_hex: None,
            rq_auth_key_stdin: false,
            rq_allow_unauthenticated_lab: true,
            allow_special_files: false,
            sparse_files: false,
        }
    }

    /// The control address donors dial is never inferred from SSH: explicit
    /// --advertise wins, a routable --listen IP is reused with the real bound
    /// port, and an unspecified listen IP without --advertise fails closed.
    #[test]
    fn bond_pull_control_advertise_is_explicit_and_fails_closed() {
        let explicit: SocketAddr = "192.0.2.7:8473".parse().expect("advertise addr");
        let routable_listen: SocketAddr = "192.0.2.9:0".parse().expect("listen addr");
        let wildcard_listen: SocketAddr = "0.0.0.0:8473".parse().expect("wildcard addr");

        assert_eq!(
            bond_pull_control_advertise(Some(explicit), wildcard_listen, 8473)
                .expect("explicit advertise"),
            explicit
        );
        // Routable --listen: reuse its IP with the actually-bound port
        // (--listen port 0 must still advertise the real port).
        assert_eq!(
            bond_pull_control_advertise(None, routable_listen, 45123)
                .expect("routable listen advertise"),
            "192.0.2.9:45123".parse::<SocketAddr>().expect("addr")
        );
        // Fail closed: wildcard listen with no --advertise.
        assert!(bond_pull_control_advertise(None, wildcard_listen, 8473).is_err());
        // Fail closed: unusable explicit advertise addresses.
        assert!(
            bond_pull_control_advertise(
                Some("0.0.0.0:8473".parse().expect("addr")),
                wildcard_listen,
                8473,
            )
            .is_err()
        );
        assert!(
            bond_pull_control_advertise(
                Some("192.0.2.7:0".parse().expect("addr")),
                wildcard_listen,
                8473,
            )
            .is_err()
        );
    }

    /// Pin the remote argv independently of the native data-path tests. An
    /// actual SSH server is required to prove forwarding across machines.
    #[test]
    fn bond_pull_remote_argv_carries_control_address_and_agreed_params() {
        let listen: SocketAddr = "0.0.0.0:0".parse().expect("listen addr");
        let control: SocketAddr = "192.0.2.7:8473".parse().expect("control addr");
        let mut args = bond_pull_test_args(Some(control), listen);
        args.symbol_size = Some(1200);
        args.max_block_size = MaxBlockSizeArg::Bytes(128 * 1024);
        args.remote_atp = "/usr/local/bin/atp".to_string();
        args.bwlimit_bps = Some(262_144);

        let donor = bond_pull_donor_argv(&args, control, false);
        assert_eq!(
            donor,
            vec![
                "/usr/local/bin/atp".to_string(),
                "bond-donate".to_string(),
                "/srv/data/payload.bin".to_string(),
                "--to".to_string(),
                "192.0.2.7:8473".to_string(),
                "--max-bytes".to_string(),
                DEFAULT_MAX_TRANSFER_BYTES.to_string(),
                "--workers".to_string(),
                "4".to_string(),
                "--max-block-size".to_string(),
                (128 * 1024).to_string(),
                "--repair-overhead".to_string(),
                DEFAULT_REPAIR_OVERHEAD.to_string(),
                "--bwlimit".to_string(),
                "262144".to_string(),
                "--symbol-size".to_string(),
                "1200".to_string(),
                "--rq-allow-unauthenticated-lab".to_string(),
            ]
        );

        let descriptor = bond_pull_descriptor_argv(&args);
        assert_eq!(
            descriptor,
            vec![
                "/usr/local/bin/atp".to_string(),
                "__bond-descriptor".to_string(),
                "/srv/data/payload.bin".to_string(),
                "--max-bytes".to_string(),
                DEFAULT_MAX_TRANSFER_BYTES.to_string(),
                "--max-block-size".to_string(),
                (128 * 1024).to_string(),
                "--symbol-size".to_string(),
                "1200".to_string(),
                "--rq-allow-unauthenticated-lab".to_string(),
            ]
        );

        // Default surface: no explicit symbol size, authenticated posture —
        // neither optional flag may appear.
        let default_args = bond_pull_test_args(Some(control), listen);
        let mut authed = default_args;
        authed.rq_allow_unauthenticated_lab = false;
        let default_donor = bond_pull_donor_argv(&authed, control, false);
        assert!(!default_donor.iter().any(|item| item == "--symbol-size"));
        assert!(!default_donor.iter().any(|item| item == "--bwlimit"));
        assert!(
            !default_donor
                .iter()
                .any(|item| item == "--rq-allow-unauthenticated-lab"),
            "authenticated pull must not downgrade its donors"
        );
        assert!(
            !default_donor
                .iter()
                .any(|arg| arg.contains("--rq-auth-key-hex")),
            "the auth key travels through protected SSH stdin, never argv"
        );
    }

    #[test]
    fn bonded_bwlimit_reaches_authenticated_udp_and_stream_donors_on_both_shells() {
        let control: SocketAddr = "127.0.0.1:8473".parse().unwrap();
        let mut args = bond_pull_test_args(Some(control), control);
        args.bwlimit_bps = Some(262_144);
        args.rq_allow_unauthenticated_lab = false;
        let key = auth_key_from_hex(VALID_KEY_HEX).expect("valid key");

        for symbols_over_control in [false, true] {
            let argv = bond_pull_donor_argv(&args, control, symbols_over_control);
            let parsed = Cli::try_parse_from(argv.iter().map(String::as_str))
                .expect("remote donor parses forwarded flags");
            let Command::BondDonate(donor) = parsed.command else {
                panic!("expected bond-donate");
            };
            assert_eq!(donor.bwlimit_bps, args.bwlimit_bps);
            assert_eq!(donor.symbols_over_control, symbols_over_control);
            assert!(!donor.rq_allow_unauthenticated_lab);

            for shell in [RemoteShell::Posix, RemoteShell::Powershell] {
                let mut command = ssh_base_command(&[], "donor@example.invalid");
                let remote = configure_remote_command(&mut command, &[], shell, &argv, Some(&key))
                    .expect("encode authenticated donor command");
                let body = match shell {
                    RemoteShell::Posix => {
                        assert!(remote.contains("'--bwlimit' '262144'"));
                        assert!(remote.contains("'--rq-auth-key-stdin'"));
                        remote
                    }
                    RemoteShell::Powershell => {
                        let encoded = remote.split_whitespace().last().unwrap();
                        let bytes = STANDARD.decode(encoded).expect("PowerShell payload");
                        let units = bytes
                            .chunks_exact(2)
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect::<Vec<_>>();
                        let script = String::from_utf16(&units).expect("PowerShell script");
                        for expected in ["--bwlimit", "262144", "--rq-auth-key-stdin"] {
                            assert!(script.contains(&STANDARD.encode(expected.as_bytes())));
                        }
                        script
                    }
                    RemoteShell::Auto => unreachable!("test uses resolved shells"),
                };
                assert!(!body.contains(VALID_KEY_HEX));
                assert!(!body.contains(&STANDARD.encode(VALID_KEY_HEX.as_bytes())));
            }
        }
    }

    /// `--transport` parses all four dial preferences and defaults to `auto`.
    #[test]
    fn bond_pull_transport_flag_parses_all_values() {
        for (arg, expected) in [
            ("auto", BondDialPreference::Auto),
            ("tailscale", BondDialPreference::Tailscale),
            ("ssh", BondDialPreference::Ssh),
            ("ip", BondDialPreference::Ip),
        ] {
            let parsed = Cli::try_parse_from([
                "atp",
                "bond-pull",
                "/srv/payload.bin",
                "/tmp/dst",
                "--donors",
                "donor@h1",
                "--advertise",
                "192.0.2.7:8473",
                "--transport",
                arg,
                "--rq-allow-unauthenticated-lab",
            ])
            .unwrap_or_else(|err| panic!("parse --transport {arg}: {err}"));
            let Command::BondPull(pull) = parsed.command else {
                panic!("expected bond-pull command");
            };
            assert_eq!(pull.transport, expected);
        }

        // Omitted flag defaults to auto.
        let default = Cli::try_parse_from([
            "atp",
            "bond-pull",
            "/srv/payload.bin",
            "/tmp/dst",
            "--donors",
            "donor@h1",
            "--advertise",
            "192.0.2.7:8473",
            "--rq-allow-unauthenticated-lab",
        ])
        .expect("parse default bond-pull");
        let Command::BondPull(pull) = default.command else {
            panic!("expected bond-pull command");
        };
        assert_eq!(pull.transport, BondDialPreference::Auto);
    }

    /// The CLI dial preference maps onto the pure [`select_donor_path`] matrix
    /// across receiver-endpoint shapes and donor tailnet membership.
    #[test]
    fn bond_pull_transport_preference_maps_to_selection() {
        let direct: SocketAddr = "192.0.2.7:8473".parse().expect("direct addr");
        let tailnet: SocketAddr = "100.101.102.103:8473".parse().expect("tailnet addr");
        let both = ReceiverEndpoints {
            direct: Some(direct),
            tailnet: Some(tailnet),
        };
        let direct_only = ReceiverEndpoints {
            direct: Some(direct),
            tailnet: None,
        };
        let choose = |pref: BondDialPreference, ep: &ReceiverEndpoints, on_tailnet: bool| {
            select_donor_path(pref.into(), ep, on_tailnet).expect("usable path")
        };

        // Auto: shared tailnet -> tailscale; off-tailnet donor -> direct.
        let c = choose(BondDialPreference::Auto, &both, true);
        assert_eq!(c.transport, BondTransport::Tailscale);
        assert_eq!(c.dial, tailnet);
        let c = choose(BondDialPreference::Auto, &both, false);
        assert_eq!(c.transport, BondTransport::DirectIp);
        assert_eq!(c.dial, direct);

        // Ip forces direct even with a shared tailnet endpoint available.
        let c = choose(BondDialPreference::Ip, &both, true);
        assert_eq!(c.transport, BondTransport::DirectIp);
        assert_eq!(c.dial, direct);

        // Tailscale prefers the tailnet when shared, else falls back to direct.
        let c = choose(BondDialPreference::Tailscale, &both, true);
        assert_eq!(c.transport, BondTransport::Tailscale);
        assert_eq!(c.dial, tailnet);
        let c = choose(BondDialPreference::Tailscale, &both, false);
        assert_eq!(c.transport, BondTransport::DirectIp);
        assert_eq!(c.dial, direct);

        // Ssh always bootstraps a tunnel over the best reachable endpoint.
        let c = choose(BondDialPreference::Ssh, &both, true);
        assert_eq!(c.transport, BondTransport::Ssh);
        assert_eq!(c.dial, direct);

        // With only a direct endpoint, even a tailscale preference lands direct.
        let c = choose(BondDialPreference::Tailscale, &direct_only, true);
        assert_eq!(c.transport, BondTransport::DirectIp);
        assert_eq!(c.dial, direct);

        // No usable endpoint at all -> None.
        let empty = ReceiverEndpoints {
            direct: None,
            tailnet: None,
        };
        assert!(select_donor_path(BondDialPreference::Auto.into(), &empty, true).is_none());
    }

    /// Under `Auto`, two donors with different tailnet membership dial
    /// different receiver endpoints, and the auth key is never in either argv.
    #[test]
    fn bond_pull_per_donor_argv_diverges_by_tailnet_membership() {
        let direct: SocketAddr = "192.0.2.7:8473".parse().expect("direct addr");
        let tailnet: SocketAddr = "100.101.102.103:8473".parse().expect("tailnet addr");
        let endpoints = ReceiverEndpoints {
            direct: Some(direct),
            tailnet: Some(tailnet),
        };
        let args = bond_pull_test_args(Some(direct), "0.0.0.0:0".parse().expect("listen"));

        // Donor A shares the tailnet; donor B does not.
        let choice_a =
            select_donor_path(args.transport.into(), &endpoints, true).expect("donor a path");
        let choice_b =
            select_donor_path(args.transport.into(), &endpoints, false).expect("donor b path");
        assert_eq!(choice_a.transport, BondTransport::Tailscale);
        assert_eq!(choice_b.transport, BondTransport::DirectIp);

        let argv_a = bond_pull_donor_argv(&args, choice_a.dial, false);
        let argv_b = bond_pull_donor_argv(&args, choice_b.dial, false);
        let to_of = |argv: &[String]| {
            let idx = argv.iter().position(|a| a == "--to").expect("--to present");
            argv[idx + 1].clone()
        };
        assert_eq!(to_of(&argv_a), tailnet.to_string());
        assert_eq!(to_of(&argv_b), direct.to_string());
        assert_ne!(to_of(&argv_a), to_of(&argv_b));

        for argv in [&argv_a, &argv_b] {
            assert!(
                !argv.iter().any(|a| a.contains("--rq-auth-key-hex")),
                "auth key must travel through protected SSH stdin, never argv"
            );
        }
    }

    /// The SSH-tunnel plan redirects the donor dial to a loopback forward, and
    /// transport labels round-trip to their JSON strings.
    #[test]
    fn bond_pull_ssh_tunnel_plan_redirects_dial_to_loopback() {
        let control: SocketAddr = "192.0.2.7:8473".parse().expect("control addr");
        let plan = bond_pull_ssh_tunnel_plan(control, 18473);
        assert_eq!(plan.local_port, 18473);
        assert_eq!(plan.receiver_endpoint, control);
        assert_eq!(
            plan.donor_dial,
            "127.0.0.1:18473".parse::<SocketAddr>().expect("loopback")
        );
        assert_eq!(plan.forward_arg, "-R 127.0.0.1:18473:192.0.2.7:8473");
        assert_eq!(plan.forward_spec, "127.0.0.1:18473:192.0.2.7:8473");

        // IPv6 control endpoints must be bracketed in the `-R` forward spec, else
        // the colon-delimited spec is ambiguous to ssh.
        let control_v6: SocketAddr = "[2001:db8::1]:8473".parse().expect("v6 control addr");
        let plan_v6 = bond_pull_ssh_tunnel_plan(control_v6, 8473);
        assert_eq!(plan_v6.forward_arg, "-R 127.0.0.1:8473:[2001:db8::1]:8473");
        assert_eq!(
            plan_v6.donor_dial,
            "127.0.0.1:8473".parse::<SocketAddr>().expect("loopback")
        );

        assert_eq!(bond_transport_label(BondTransport::DirectIp), "direct");
        assert_eq!(bond_transport_label(BondTransport::Ssh), "ssh");
        assert_eq!(bond_transport_label(BondTransport::Tailscale), "tailscale");
    }

    #[test]
    fn bond_pull_ssh_targets_the_local_listener_without_advertisement() {
        for (listen, expected) in [
            ("0.0.0.0:0", "127.0.0.1:45123"),
            ("[::]:0", "[::1]:45123"),
            ("192.0.2.9:0", "192.0.2.9:45123"),
        ] {
            let listen = listen.parse().expect("listen address");
            let mut args = bond_pull_test_args(None, listen);
            args.transport = BondDialPreference::Ssh;
            let expected: SocketAddr = expected.parse().expect("local target");
            assert_eq!(bond_pull_control_endpoint(&args, 45123).unwrap(), expected);

            // A public/NAT advertisement must not replace the local target
            // of a reverse forward initiated on this receiver host.
            args.advertise = Some("203.0.113.7:8473".parse().unwrap());
            assert_eq!(bond_pull_control_endpoint(&args, 45123).unwrap(), expected);
        }
    }

    #[test]
    fn bond_pull_ssh_installs_the_forward_before_the_remote_command() {
        let mut args = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
        args.transport = BondDialPreference::Ssh;
        let tunnel = bond_pull_ssh_tunnel_plan("127.0.0.1:45123".parse().unwrap(), 18473);
        let options = bond_pull_ssh_session_options(&[
            "-o".to_string(),
            "ExitOnForwardFailure=no".to_string(),
            "-o".to_string(),
            "ClearAllForwardings=yes".to_string(),
        ]);
        let options = bond_pull_ssh_forward_options(&options, &tunnel);
        validate_ssh_secret_stdin_options(&options).expect("generated SSH options are safe");
        let donor_argv = bond_pull_donor_argv(&args, tunnel.donor_dial, true);
        assert!(donor_argv.iter().any(|arg| arg == "--symbols-over-control"));
        assert!(
            !bond_pull_descriptor_argv(&args)
                .iter()
                .any(|arg| arg == "--symbols-over-control")
        );

        let remote = remote_shell_command(RemoteShell::Posix, &donor_argv).unwrap();
        let mut command = ssh_base_command(&options, "donor@example.test");
        command.arg(&remote);
        let argv: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let position = |value: &str| argv.iter().position(|arg| arg == value).unwrap();
        let forward = position("-R");
        assert_eq!(argv[forward + 1], "127.0.0.1:18473:127.0.0.1:45123");
        assert!(forward < position("--"));
        assert!(position("--") < position("donor@example.test"));
        assert_eq!(argv.last(), Some(&remote));
        assert!(position("ExitOnForwardFailure=yes") < position("ExitOnForwardFailure=no"));
        assert!(position("ClearAllForwardings=no") < position("ClearAllForwardings=yes"));
        for required in [
            "ForkAfterAuthentication=no",
            "StdinNull=no",
            "SessionType=default",
        ] {
            assert!(position(required) < position("--"));
        }
        assert!(
            !argv
                .iter()
                .any(|arg| arg == "-L" || arg == "-f" || arg == "-N")
        );
    }

    #[test]
    fn bond_pull_ssh_lab_mode_rejects_detached_sessions_before_probes() {
        for transport in [
            BondDialPreference::Auto,
            BondDialPreference::Tailscale,
            BondDialPreference::Ssh,
        ] {
            for option in [
                "-f",
                "-N",
                "-n",
                "-oForkAfterAuthentication=yes",
                "-oSessionType=none",
            ] {
                let mut args = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
                args.transport = transport;
                args.ssh_options = vec![option.to_string()];
                let expected = validate_ssh_secret_stdin_options(&args.ssh_options)
                    .expect_err("unsafe option");
                assert_eq!(
                    run_bond_pull(args).unwrap_err(),
                    expected,
                    "{option} must fail before any SSH command or receiver starts"
                );
            }
        }
    }

    #[test]
    fn bond_control_stream_flags_parse_and_reject_zero_forward_port() {
        let parsed = Cli::try_parse_from([
            "atp",
            "bond-donate",
            "/srv/payload.bin",
            "--to",
            "127.0.0.1:18473",
            "--symbols-over-control",
            "--rq-allow-unauthenticated-lab",
        ])
        .expect("explicit stream donor");
        let Command::BondDonate(donor) = parsed.command else {
            panic!("expected bond-donate");
        };
        assert!(donor.symbols_over_control);

        let parse_pull = |port| {
            Cli::try_parse_from([
                "atp",
                "bond-pull",
                "/srv/payload.bin",
                "/tmp/dst",
                "--donors",
                "donor@h1",
                "--transport",
                "ssh",
                "--ssh-forward-port",
                port,
                "--rq-allow-unauthenticated-lab",
            ])
        };
        let parsed = parse_pull("18473").expect("SSH pull without public advertisement");
        let Command::BondPull(pull) = parsed.command else {
            panic!("expected bond-pull");
        };
        assert_eq!(pull.ssh_forward_port, Some(18473));
        assert!(pull.advertise.is_none());
        assert!(parse_pull("0").is_err());

        let mut direct = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
        direct.transport = BondDialPreference::Ip;
        direct.ssh_forward_port = Some(18473);
        assert_eq!(
            run_bond_pull(direct).unwrap_err(),
            "--ssh-forward-port requires --transport auto, tailscale, or ssh"
        );
    }

    #[test]
    fn bond_auto_candidates_prefer_tailnet_and_never_invent_a_direct_address() {
        let direct: SocketAddr = "203.0.113.7:8473".parse().unwrap();
        let tailnet: SocketAddr = "100.100.1.2:8473".parse().unwrap();
        let endpoints = ReceiverEndpoints {
            direct: Some(direct),
            tailnet: Some(tailnet),
        };
        let candidates = bond_pull_probe_candidates(&endpoints, true);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].transport, BondTransport::Tailscale);
        assert_eq!(candidates[0].dial, tailnet);
        assert_eq!(candidates[1].dial, direct);
        assert_eq!(bond_pull_probe_candidates(&endpoints, false).len(), 1);
        assert_eq!(
            bond_pull_probe_candidates(&endpoints, false)[0].dial,
            direct
        );
        assert_eq!(
            bond_pull_probe_candidates(
                &ReceiverEndpoints {
                    direct: Some(tailnet),
                    tailnet: Some(tailnet)
                },
                true,
            )
            .len(),
            1
        );

        let mut args = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
        assert_eq!(bond_pull_direct_endpoint(&args, 45123).unwrap(), None);
        assert_eq!(
            bond_pull_control_endpoint(&args, 45123).unwrap(),
            "127.0.0.1:45123".parse::<SocketAddr>().unwrap()
        );
        assert!(
            bond_pull_probe_candidates(
                &ReceiverEndpoints {
                    direct: None,
                    tailnet: None
                },
                true
            )
            .is_empty()
        );
        args.transport = BondDialPreference::Ip;
        assert!(bond_pull_direct_endpoint(&args, 45123).is_err());
    }

    #[test]
    fn bond_auto_fallback_sets_stream_mode_per_donor() {
        let control: SocketAddr = "127.0.0.1:18473".parse().unwrap();
        let args = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
        assert_eq!(args.transport, BondDialPreference::Auto);
        let stream = bond_pull_donor_argv(&args, control, true);
        let udp = bond_pull_donor_argv(&args, control, false);
        assert!(stream.iter().any(|arg| arg == "--symbols-over-control"));
        assert!(!udp.iter().any(|arg| arg == "--symbols-over-control"));
        let probe = bond_pull_probe_argv(&args, "agreed-transfer-id", control);
        assert_eq!(probe[1], "__bond-probe");
        assert!(probe.iter().any(|arg| arg == "agreed-transfer-id"));
        assert!(!probe.iter().any(|arg| arg.contains("--rq-auth-key-hex")));
        assert!(!probe.iter().any(|arg| arg == "--symbols-over-control"));
    }

    #[test]
    fn bond_probe_fallback_is_limited_to_routing_failures() {
        use std::io::ErrorKind;
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::AddrNotAvailable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
        ] {
            assert!(bond_probe_routing_failure(&RqError::Io(
                std::io::Error::from(kind)
            )));
        }
        for error in [
            RqError::Authentication("wrong key".to_string()),
            RqError::HandshakeRejected("wrong transfer".to_string()),
            RqError::Frame("invalid signed reply".to_string()),
            RqError::Source("invalid geometry".to_string()),
            RqError::Cancelled,
            RqError::Io(std::io::Error::from(ErrorKind::UnexpectedEof)),
            RqError::Io(std::io::Error::from(ErrorKind::PermissionDenied)),
        ] {
            assert!(
                !bond_probe_routing_failure(&error),
                "must not fall back for {error}"
            );
        }
    }

    #[test]
    fn bond_probe_receipts_bind_the_transfer_endpoint_and_all_ports() {
        let control: SocketAddr = "192.0.2.7:8473".parse().unwrap();
        let envelope = serde_json::json!({
            "event": BOND_PATH_PROBE_EVENT,
            "transfer_id": "agreed-transfer",
            "control_addr": control,
            "probe": {
                "udp_reachable": true,
                "receiver_endpoints": ["192.0.2.7:9000", "192.0.2.7:9001"],
                "confirmed_endpoints": 2,
                "reason": null,
            },
        });
        let parse = |value: &serde_json::Value| {
            bond_pull_parse_probe(&value.to_string(), "agreed-transfer", control)
        };
        assert!(parse(&envelope).unwrap().udp_reachable);
        let mut invalid = envelope.clone();
        invalid["transfer_id"] = serde_json::json!("another-transfer");
        assert!(parse(&invalid).is_err());
        invalid = envelope.clone();
        invalid["control_addr"] = serde_json::json!("192.0.2.8:8473");
        assert!(parse(&invalid).is_err());
        for endpoints in [
            serde_json::json!(["192.0.2.8:9000", "192.0.2.7:9001"]),
            serde_json::json!(["192.0.2.7:9000", "192.0.2.7:9000"]),
            serde_json::json!(["192.0.2.7:0", "192.0.2.7:9001"]),
            serde_json::json!([]),
        ] {
            invalid = envelope.clone();
            invalid["probe"]["receiver_endpoints"] = endpoints;
            assert!(parse(&invalid).is_err());
        }
        invalid = envelope.clone();
        invalid["probe"]["confirmed_endpoints"] = serde_json::json!(1);
        assert!(
            parse(&invalid).is_err(),
            "partial fanout cannot claim success"
        );
        invalid["probe"]["udp_reachable"] = serde_json::json!(false);
        assert!(!parse(&invalid).unwrap().udp_reachable);
    }

    #[test]
    fn bond_auto_preflight_budget_covers_a_large_blocked_fleet() {
        let mut args = bond_pull_test_args(None, "0.0.0.0:0".parse().unwrap());
        let admission = Duration::from_secs(args.accept_timeout_secs);
        let donors = asupersync::net::atp::bonding::MAX_BONDING_DONORS;
        let budget = bond_pull_preflight_timeout(&args, donors).unwrap();
        let candidate_work = Duration::from_millis(args.udp_probe_timeout_ms)
            .saturating_add(BOND_PROBE_SSH_STARTUP_ALLOWANCE)
            .saturating_add(SSH_CONFIG_INSPECTION_TIMEOUT)
            .saturating_mul(donors.saturating_mul(2));
        assert!(budget >= admission.saturating_add(candidate_work));
        assert_eq!(args.accept_timeout_secs, DEFAULT_RECV_ACCEPT_TIMEOUT_SECS);
        args.transport = BondDialPreference::Ip;
        assert_eq!(bond_pull_preflight_timeout(&args, donors), None);
        args.transport = BondDialPreference::Ssh;
        assert_eq!(bond_pull_preflight_timeout(&args, donors), None);
    }

    #[test]
    fn bond_probe_hidden_cli_rejects_unbounded_deadlines() {
        let parse = |timeout| {
            Cli::try_parse_from([
                "atp",
                "__bond-probe",
                "--to",
                "192.0.2.7:8473",
                "--transfer-id",
                "agreed-transfer",
                "--timeout-ms",
                timeout,
                "--rq-allow-unauthenticated-lab",
            ])
        };
        let parsed = parse("1500").unwrap();
        let Command::BondProbe(probe) = parsed.command else {
            panic!("expected path probe")
        };
        assert_eq!(probe.timeout_ms, 1500);
        assert!(parse("0").is_err());
        assert!(parse("10001").is_err());
    }

    #[test]
    fn ssh_config_capture_preserves_raw_bytes_and_rejects_excess_output() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"identityfile invalid-utf8-\xff\n").unwrap();
        let bytes = read_ssh_preflight_output(file, "test").unwrap();
        assert!(
            String::from_utf8(bytes).is_err(),
            "never normalize invalid UTF-8 before validation"
        );
        let oversized = tempfile::tempfile().unwrap();
        oversized
            .set_len(SSH_PREFLIGHT_MAX_OUTPUT_BYTES + 1)
            .unwrap();
        assert!(read_ssh_preflight_output(oversized, "test").is_err());
    }

    /// MANDATORY trio e2e: two in-process donor legs (the exact
    /// `bond_donate_transfer` body `atp bond-donate` runs) feed one in-process
    /// bonded receiver (the exact `bond_recv_serve` body `atp bond-recv` and
    /// `atp bond-pull` run), all on loopback. The commit must be
    /// byte-identical, with BOTH donors enrolled and contributing accepted
    /// symbols. The receiver derives its descriptor from a separate
    /// byte-identical copy, proving the content-addressed agreement the CLI
    /// relies on.
    #[test]
    fn bond_cli_two_donor_loopback_commits() {
        bond_cli_two_donor_loopback_case(false);
    }

    /// Unix receivers opt in to sparse reconstruction and FIFO recreation
    /// without replacing the portable bonded CLI proof above.
    #[cfg(unix)]
    #[test]
    fn bond_cli_two_donor_loopback_reconstructs_opted_in_topology() {
        bond_cli_two_donor_loopback_case(true);
    }

    fn bond_cli_two_donor_loopback_case(reconstruct_opted_in_topology: bool) {
        #[cfg(unix)]
        use nix::sys::stat::Mode;
        #[cfg(unix)]
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

        let temp = tempfile::tempdir().expect("temporary directory");
        let payload: Vec<u8> = (0..200_003u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        #[cfg(unix)]
        let sparse_len = 262_144u64;
        #[cfg(unix)]
        let sparse_marker = b"bonded-cli-sparse";
        let donor_a_dir = temp.path().join("donor-a");
        let donor_b_dir = temp.path().join("donor-b");
        let recv_copy_dir = temp.path().join("receiver-copy");
        let dst_dir = temp.path().join("dst");
        let donor_a_source = donor_a_dir.join("project");
        let donor_b_source = donor_b_dir.join("project");
        let recv_copy_source = recv_copy_dir.join("project");
        for dir in [
            &donor_a_source,
            &donor_b_source,
            &recv_copy_source,
            &dst_dir,
        ] {
            fs::create_dir_all(dir).expect("create e2e dir");
        }
        // Give each replica a stable timestamp even though bonded descriptors
        // intentionally exclude platform metadata: enrollment identity is
        // content/path based so Windows and Unix donors can agree.
        let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for dir in [&donor_a_source, &donor_b_source, &recv_copy_source] {
            let path = dir.join("payload.bin");
            fs::write(&path, &payload).expect("write e2e payload");
            fs::File::options()
                .write(true)
                .open(&path)
                .expect("open e2e payload")
                .set_times(fs::FileTimes::new().set_modified(modified))
                .expect("set deterministic e2e mtime");

            #[cfg(unix)]
            if reconstruct_opted_in_topology {
                let sparse_path = dir.join("sparse.bin");
                let mut sparse = fs::File::create(&sparse_path).expect("create sparse fixture");
                sparse.set_len(sparse_len).expect("size sparse fixture");
                sparse
                    .write_all(sparse_marker)
                    .expect("write sparse fixture prefix");
                sparse.sync_all().expect("sync sparse fixture");
                nix::unistd::mkfifo(&dir.join("events.pipe"), Mode::from_bits_truncate(0o620))
                    .expect("create bonded CLI FIFO fixture");
            }
        }
        #[cfg(unix)]
        if reconstruct_opted_in_topology {
            let source_sparse_metadata =
                fs::metadata(donor_a_source.join("sparse.bin")).expect("source sparse metadata");
            assert!(
                source_sparse_metadata.blocks().saturating_mul(512) < sparse_len / 2,
                "source fixture must expose sparse allocation"
            );
        }

        // The exact CLI config plumbing (`rq_config`) with small blocks so
        // debug-build RaptorQ decode stays fast, tightened drain/accept
        // windows for a loopback lab run.
        let mut config = rq_config(
            DEFAULT_MAX_TRANSFER_BYTES,
            DEFAULT_SYMBOL_SIZE,
            1,
            64 * 1024,
            1.0,
            0.0,
            5,
            None,
            true,
        )
        .expect("bond e2e config");
        config.accept_timeout = Duration::from_secs(30);

        let (ready_tx, ready_rx) = mpsc::channel::<(SocketAddr, Cx)>();
        let receiver = {
            let source = recv_copy_source;
            let dest = dst_dir.clone();
            let config = config.clone();
            thread::spawn(
                move || -> Result<transport_rq::BondedReceiveReport, String> {
                    let runtime = build_runtime(2)?;
                    runtime.block_on(runtime.handle().spawn(async move {
                        let cx = Cx::current().expect("bond e2e receiver cx");
                        let descriptor = derive_bond_transfer_descriptor(
                            &cx,
                            &source,
                            &config,
                            DEFAULT_MAX_TRANSFER_BYTES,
                            None,
                        )
                        .await?;
                        bond_recv_serve(
                            &cx,
                            &descriptor,
                            &dest,
                            "127.0.0.1:0".parse().expect("listen addr"),
                            "127.0.0.1",
                            &[],
                            2..=2,
                            config,
                            rq_receive_options(
                                reconstruct_opted_in_topology,
                                reconstruct_opted_in_topology,
                            ),
                            "bond-e2e-receiver",
                            Some(ready_tx),
                            None,
                        )
                        .await
                    }))
                },
            )
        };
        let (control, _receiver_cx) = ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("bonded receiver bound its control listener");

        let spawn_donor = |source: PathBuf| {
            let config = config.clone();
            thread::spawn(
                move || -> Result<transport_rq::BondedDonateReport, String> {
                    let runtime = build_runtime(2)?;
                    runtime.block_on(runtime.handle().spawn(async move {
                        let cx = Cx::current().expect("bond e2e donor cx");
                        bond_donate_transfer(
                            &cx,
                            &source,
                            control,
                            config,
                            DEFAULT_MAX_TRANSFER_BYTES,
                            None,
                        )
                        .await
                    }))
                },
            )
        };
        let donor_a = spawn_donor(donor_a_source);
        let donor_b = spawn_donor(donor_b_source);

        let report_a = donor_a
            .join()
            .expect("donor A thread")
            .expect("donor A succeeds");
        let report_b = donor_b
            .join()
            .expect("donor B thread")
            .expect("donor B succeeds");
        let report = receiver
            .join()
            .expect("receiver thread")
            .expect("bonded receive commits");

        assert!(report.committed, "bonded receive must commit: {report:?}");
        let expected_bytes = payload.len() as u64;
        #[cfg(unix)]
        let expected_bytes = if reconstruct_opted_in_topology {
            expected_bytes.saturating_add(sparse_len)
        } else {
            expected_bytes
        };
        assert_eq!(report.bytes_received, expected_bytes);
        assert_eq!(
            report.files,
            if reconstruct_opted_in_topology { 3 } else { 1 }
        );
        assert_eq!(report.enrolled_donors, 2);
        let committed_root = dst_dir.join("project");
        let received = fs::read(committed_root.join("payload.bin")).expect("read committed file");
        assert_eq!(received, payload, "commit must be byte-identical");
        #[cfg(unix)]
        if reconstruct_opted_in_topology {
            let mut expected_sparse = vec![0u8; usize::try_from(sparse_len).expect("sparse size")];
            expected_sparse[..sparse_marker.len()].copy_from_slice(sparse_marker);
            let committed_sparse = committed_root.join("sparse.bin");
            assert_eq!(
                fs::read(&committed_sparse).expect("read committed sparse file"),
                expected_sparse,
                "sparse logical bytes must be exact"
            );
            let committed_sparse_metadata =
                fs::metadata(&committed_sparse).expect("committed sparse metadata");
            assert!(
                committed_sparse_metadata.blocks().saturating_mul(512) < sparse_len / 2,
                "--sparse-files must reconstruct long zero runs as holes"
            );
            assert!(
                fs::symlink_metadata(committed_root.join("events.pipe"))
                    .expect("committed FIFO metadata")
                    .file_type()
                    .is_fifo(),
                "--allow-special-files must materialize the bonded FIFO"
            );
        }

        // BOTH donors enrolled with distinct receiver-assigned identities and
        // contributed accepted (novel, post-dedup) symbols.
        assert_ne!(report_a.donor_index, report_b.donor_index);
        assert_eq!(report_a.donor_count, 2);
        assert_eq!(report_b.donor_count, 2);
        assert!(report_a.symbols_sent > 0);
        assert!(report_b.symbols_sent > 0);
        assert_eq!(
            report.donor_ingress.len(),
            2,
            "both donors must appear in ingress stats: {:?}",
            report.donor_ingress
        );
        for (donor_index, stats) in &report.donor_ingress {
            assert!(
                stats.symbols_accepted > 0,
                "donor {donor_index} must contribute accepted symbols: {stats:?}"
            );
        }

        // Both donors saw the same fail-closed commit receipt the CLI reports.
        for donor in [&report_a, &report_b] {
            assert!(donor.receipt.committed);
            assert!(donor.receipt.sha_ok && donor.receipt.merkle_ok);
            let json = bond_donate_json(donor, Some(Duration::from_millis(1)), false);
            assert_eq!(json["committed"], true);
            assert_eq!(json["donor_count"], 2);
        }
        let recv_json = bond_recv_json(&report, 1, Some(Duration::from_millis(1)));
        assert_eq!(recv_json["enrolled_donors"], 2);
        assert_eq!(
            recv_json["donor_ingress"]
                .as_array()
                .expect("ingress array")
                .len(),
            2
        );
    }

    #[test]
    fn bond_source_root_uses_parent_for_files_and_self_for_dirs() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let dir = temp.path().join("tree");
        fs::create_dir_all(&dir).expect("tree dir");
        let file = dir.join("payload.bin");
        fs::write(&file, b"bytes").expect("payload file");

        assert_eq!(bond_source_root(&dir).expect("dir root"), dir);
        assert_eq!(bond_source_root(&file).expect("file root"), dir);
    }
}

/// Raise the soft open-file-descriptor limit to the hard limit at startup.
///
/// The RaptorQ receiver opens one staging file per manifest entry and keeps it
/// open while the transfer is in flight, so a directory transfer with thousands
/// of files would otherwise exceed the default soft limit (commonly 1024) and
/// fail with EMFILE ("Too many open files") — see bead
/// `asupersync-atp-dataplane-redesign-317hxr.26` (E-14). Raising the soft limit
/// to the hard limit is the standard stopgap; the complete fix is a bounded FD
/// pool in the receiver. Best-effort: any error is ignored.
#[allow(unsafe_code)]
#[cfg(unix)]
fn raise_fd_limit() {
    // SAFETY: `getrlimit`/`setrlimit` are invoked with the valid `RLIMIT_NOFILE`
    // resource identifier and a fully-initialized, non-aliased `rlimit` value
    // that lives for the duration of each call; the kernel only reads/writes
    // through the supplied pointer, and both return codes are checked before the
    // struct is used or written back.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            lim.rlim_cur = lim.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim);
        }
    }
}

#[cfg(not(unix))]
fn raise_fd_limit() {}

fn main() -> ExitCode {
    raise_fd_limit();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Send(args) => run_send(args),
        Command::Pull(args) => pull::run(args),
        #[cfg(unix)]
        Command::StdioReceiver(args) => stdio_receiver::run(args),
        #[cfg(unix)]
        Command::StdioSender(args) => stdio_sender::run(args),
        Command::Recv(args) => run_recv(args, false),
        Command::Serve(args) => run_recv(args, true),
        Command::Checkpoint(args) => checkpoint::run(args),
        #[cfg(feature = "atp-local")]
        Command::Local(command) => return local::run(&command),
        #[cfg(all(unix, feature = "tls", not(target_arch = "wasm32")))]
        Command::Live(args) => live::run_cli(args).map_err(|error| error.to_string()),
        Command::BondDonate(args) => run_bond_donate(args),
        Command::BondRecv(args) => run_bond_recv(args),
        Command::BondPull(args) => run_bond_pull(args),
        Command::BondDescriptor(args) => run_bond_descriptor(args),
        Command::BondProbe(args) => run_bond_probe(args),
        Command::RqKeygen => generate_rq_auth_key_hex().map(|key| {
            println!("{key}");
        }),
        Command::DeltaStateExport { dest } => export_delta_state(&dest),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("atp failed: {}", failure_text(&err));
            ExitCode::FAILURE
        }
    }
}

// ─── Text of a peer on stderr (br-asupersync-nnm3gw) ─────────────────────────
//
// These items and those of the next section live after `main` so that
// `raise_fd_limit`'s unsafe-ledger line locators above stay where they are.

/// `eprintln!` for a line that can quote a peer: it stays one line, and the
/// peer's text cannot control the terminal.
macro_rules! stderrln {
    ($($arg:tt)*) => {
        eprintln!("{}", printable_line(&format!($($arg)*)))
    };
}
use asupersync::net::atp::transport_common::printable_line;
use stderrln;

/// The error that ends a command. It can quote a peer's reason, or the stderr of
/// a remote command with several lines: those after the first are indented, so
/// that none looks like a message of this program.
fn failure_text(error: &str) -> String {
    let lines: Vec<_> = error.lines().map(printable_line).collect();
    lines.join("\n  ")
}

#[test]
fn a_peers_line_does_not_look_like_one_of_this_program() {
    assert_eq!(
        failure_text("refused: x\u{1b}[2J\r\natp: committed transfer 1\n"),
        "refused: x\\u{1b}[2J\n  atp: committed transfer 1"
    );
}

// ─── Stopping a persistent receive loop (br-asupersync-vlf155) ───────────────

/// Hands a stop request to a persistent `atp recv`/`atp serve` loop.
///
/// SIGINT or SIGTERM cancels the loop task's context, and the loop ends through
/// its own cancellation path: an in-flight receive is aborted, its staging
/// directory is removed and its failure is reported, and a final
/// `atp_serve_stopped` status follows. The context and the stop-requested flag
/// share one lock, so a request that arrives before the loop attaches is
/// applied when it does (br-asupersync-vlf155).
#[derive(Default)]
struct AtpServeStop {
    state: Mutex<AtpServeStopState>,
}

#[derive(Default)]
struct AtpServeStopState {
    serve_cx: Option<Cx>,
    requested: bool,
    /// Receives that the stop aborted.
    ///
    /// They are the receives reported as failed after the stop request.
    aborted: u64,
}

impl AtpServeStop {
    /// Creates the stop handle for one `atp recv` or `atp serve` run.
    ///
    /// On Unix a persistent loop also gets SIGINT and SIGTERM handlers. They are
    /// installed before the loop announces that it is listening, so a
    /// supervisor that signals as soon as it reads that line reaches the drain.
    /// A one-shot receive keeps the default dispositions. Bind the returned
    /// thread before building the runtime: the runtime is then dropped first,
    /// and a second signal still ends a teardown that hangs.
    fn for_receive(one_shot: bool) -> Result<(Arc<Self>, Option<AtpServeSignalThread>), String> {
        let stop = Arc::new(Self::default());
        let signals = if one_shot {
            None
        } else {
            Some(AtpServeSignalThread::start(Arc::clone(&stop))?)
        };
        Ok((stop, signals))
    }

    /// Records the loop task's context until the returned guard is dropped.
    ///
    /// The context is cancelled at once if a stop was requested first.
    #[must_use = "the loop task's context stays attached only while the guard lives"]
    fn attach(&self, cx: &Cx) -> AtpServeAttached<'_> {
        let requested = {
            let mut state = self.lock();
            state.serve_cx = Some(cx.clone());
            state.requested
        };
        if requested {
            cancel_atp_serve(cx);
        }
        AtpServeAttached(self)
    }

    /// Cancels the attached loop task's context, or has [`Self::attach`] do it.
    fn request(&self) {
        let serve_cx = {
            let mut state = self.lock();
            state.requested = true;
            state.serve_cx.clone()
        };
        if let Some(cx) = serve_cx {
            cancel_atp_serve(&cx);
        }
    }

    fn requested(&self) -> bool {
        self.lock().requested
    }

    /// Reports a failed receive. After a stop request it counts as aborted.
    fn report_failed(&self, error: &impl std::fmt::Display) {
        {
            let mut state = self.lock();
            if state.requested {
                state.aborted += 1;
            }
        }
        stderrln!("atp: transfer failed: {error}");
    }

    /// Reports a failed QUIC receive, unless a stop ended an idle accept.
    ///
    /// A stop cancels the receive whether or not a sender has reached it. A
    /// receive whose endpoint never got a datagram was still waiting for a
    /// client, so it was not a transfer and is not reported.
    #[cfg(feature = "tls")]
    fn report_failed_unless_idle(
        &self,
        error: &impl std::fmt::Display,
        heard: &asupersync::net::quic_native::EndpointMetrics,
    ) {
        if self.requested() && heard.packets_received.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.report_failed(error);
    }

    /// Treats the error that ends an idle RQ loop on a stop as a clean stop.
    ///
    /// `serve_with_options` receives one transfer at a time. A stop during a
    /// receive aborts it in place (its staging guard removes the staging
    /// directory), the failure is reported, and the loop returns `Ok`. A stop
    /// while the loop waits in `accept` instead surfaces as that accept's
    /// `Interrupted` error, which the loop propagates rather than returning `Ok`.
    fn rq_accept_stopped(&self, cx: &Cx, error: &RqError) -> Result<(), String> {
        match error {
            RqError::Io(io)
                if io.kind() == std::io::ErrorKind::Interrupted
                    && self.requested()
                    && cx.is_cancel_requested() =>
            {
                Ok(())
            }
            other => Err(other.to_string()),
        }
    }

    /// Returns the endpoint for the next QUIC receive, or `None` after a stop.
    ///
    /// Each accepted transfer consumes its endpoint. The loop uses the bound
    /// `first` endpoint, then rebinds that exact address for every later
    /// transfer. A rebind that a stop interrupted ends the loop instead of
    /// failing it.
    #[cfg(feature = "tls")]
    async fn next_quic_endpoint(
        &self,
        cx: &Cx,
        first: &mut Option<asupersync::net::quic_native::QuicUdpEndpoint>,
        bound: SocketAddr,
    ) -> Result<Option<asupersync::net::quic_native::QuicUdpEndpoint>, String> {
        use asupersync::net::atp::transport_quic::native_link::bind_server_endpoint;

        if self.requested() {
            return Ok(None);
        }
        if let Some(endpoint) = first.take() {
            return Ok(Some(endpoint));
        }
        match bind_server_endpoint(cx, bound).await {
            Ok(endpoint) => Ok(Some(endpoint)),
            Err(_) if self.requested() => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Prints the final status of a loop that a stop request ended.
    ///
    /// stderr gets a line beside the `listening` one. stdout gets an
    /// `atp_serve_stopped` event that counts the receives the stop aborted. A
    /// loop that ended without a stop request (another canceller) is an error.
    fn stopped(&self, transport: Transport, bound: SocketAddr) -> Result<(), String> {
        let (requested, aborted) = {
            let state = self.lock();
            (state.requested, state.aborted)
        };
        if !requested {
            return Err(format!(
                "{} receive loop on {bound} ended without a stop request",
                transport.cli_arg()
            ));
        }
        eprintln!(
            "atp: {} serve stopped on {bound}; aborted {aborted} in-flight receive(s)",
            transport.cli_arg()
        );
        print_json(&serde_json::json!({
            "event": "atp_serve_stopped",
            "transport": transport.cli_arg(),
            "listen_address": bound.to_string(),
            "aborted_receives": aborted,
        }));
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AtpServeStopState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Keeps a loop task's context attached to its [`AtpServeStop`].
struct AtpServeAttached<'a>(&'a AtpServeStop);

impl Drop for AtpServeAttached<'_> {
    fn drop(&mut self) {
        self.0.lock().serve_cx = None;
    }
}

/// Cancels a persistent loop task's context.
///
/// The loop observes it at its next checkpoint; a pending accept or read is
/// woken.
fn cancel_atp_serve(cx: &Cx) {
    cx.cancel_with(
        asupersync::types::CancelKind::User,
        Some("atp serve stop requested (SIGINT or SIGTERM)"),
    );
}

/// Forwards SIGINT and SIGTERM to a persistent receive loop.
///
/// The first signal stops the loop through [`AtpServeStop`]. A second one stops
/// waiting for that drain: the process ends by the signal's default action, as
/// it would with no handler (shell status 130 or 143).
#[cfg(unix)]
struct AtpServeSignalThread {
    handle: signal_hook::iterator::Handle,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl AtpServeSignalThread {
    fn start(stop: Arc<AtpServeStop>) -> Result<Self, String> {
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
        ])
        .map_err(|err| format!("install SIGINT/SIGTERM handlers: {err}"))?;
        let handle = signals.handle();
        let join = thread::Builder::new()
            .name("atp-serve-signals".to_string())
            .spawn(move || {
                let mut stopping = false;
                for signal in signals.forever() {
                    if stopping {
                        // Second signal: give up on the drain.
                        if signal_hook::low_level::emulate_default_handler(signal).is_err() {
                            std::process::exit(128 + signal);
                        }
                    } else {
                        stopping = true;
                        stop.request();
                    }
                }
            })
            .map_err(|err| {
                handle.close();
                format!("start the SIGINT/SIGTERM thread: {err}")
            })?;
        Ok(Self {
            handle,
            join: Some(join),
        })
    }
}

#[cfg(unix)]
impl Drop for AtpServeSignalThread {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Off Unix a persistent loop keeps the default console-interrupt behavior.
#[cfg(not(unix))]
struct AtpServeSignalThread;

#[cfg(not(unix))]
impl AtpServeSignalThread {
    fn start(_stop: Arc<AtpServeStop>) -> Result<Self, String> {
        Ok(Self)
    }
}

#[cfg(test)]
mod serve_stop_tests {
    use super::*;

    /// A context owned by a real runtime task, as the receive loops have.
    fn task_cx(runtime: &asupersync::runtime::Runtime) -> Cx {
        runtime.block_on(
            runtime
                .handle()
                .spawn(async { Cx::current().expect("stop test task cx") }),
        )
    }

    #[test]
    fn a_stop_requested_before_attach_cancels_the_context_when_it_attaches() {
        let runtime = build_runtime(1).expect("stop test runtime");
        let cx = task_cx(&runtime);
        let stop = AtpServeStop::default();
        stop.request();
        assert!(stop.requested());
        assert!(!cx.is_cancel_requested(), "nothing is attached yet");

        let attached = stop.attach(&cx);
        assert!(cx.is_cancel_requested(), "attach applies the earlier stop");
        drop(attached);
        let still_attached = stop.lock().serve_cx.is_some();
        assert!(!still_attached, "the guard detaches");
    }

    #[test]
    fn only_failures_after_the_stop_request_count_as_aborted_receives() {
        let runtime = build_runtime(1).expect("stop test runtime");
        let cx = task_cx(&runtime);
        let stop = AtpServeStop::default();
        let bound: SocketAddr = "127.0.0.1:8472".parse().expect("loopback address");
        let _attached = stop.attach(&cx);

        stop.report_failed(&"probe closed before its handshake");
        assert!(!cx.is_cancel_requested());
        let early = stop.stopped(Transport::Tcp, bound);
        assert!(
            early.is_err(),
            "a loop that ends without a stop request is an error: {early:?}"
        );

        stop.request();
        assert!(cx.is_cancel_requested(), "the stop cancels the task");
        stop.report_failed(&"receive aborted by the stop");
        let aborted = stop.lock().aborted;
        assert_eq!(aborted, 1);
        assert_eq!(stop.stopped(Transport::Tcp, bound), Ok(()));
    }

    #[test]
    fn an_interrupted_rq_accept_is_a_clean_stop_only_after_a_stop_request() {
        let runtime = build_runtime(1).expect("stop test runtime");
        let cx = task_cx(&runtime);
        let stop = AtpServeStop::default();
        let interrupted = || {
            RqError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ))
        };
        let _attached = stop.attach(&cx);
        assert!(stop.rq_accept_stopped(&cx, &interrupted()).is_err());

        stop.request();
        assert_eq!(stop.rq_accept_stopped(&cx, &interrupted()), Ok(()));
        let reset = RqError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(stop.rq_accept_stopped(&cx, &reset).is_err());
        let frame = RqError::Frame("bad frame".to_string());
        assert!(stop.rq_accept_stopped(&cx, &frame).is_err());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_stopped_quic_accept_that_heard_no_datagram_is_not_a_failed_transfer() {
        let stop = AtpServeStop::default();
        let idle = asupersync::net::quic_native::EndpointMetrics::default();
        let contacted = asupersync::net::quic_native::EndpointMetrics::default();
        contacted.packets_received.store(3, Ordering::Relaxed);

        stop.report_failed_unless_idle(&"accept timed out", &idle);
        stop.request();
        stop.report_failed_unless_idle(&"cancelled", &idle);
        let after_idle = stop.lock().aborted;
        assert_eq!(after_idle, 0, "an idle accept is not a transfer");
        stop.report_failed_unless_idle(&"cancelled", &contacted);
        let after_contact = stop.lock().aborted;
        assert_eq!(after_contact, 1, "a contacted endpoint was a transfer");
    }

    /// The stop wakes a task parked in a plain `accept`.
    ///
    /// The idle RQ loop parks this way; the accept then fails with `Interrupted`.
    #[test]
    fn a_stop_request_wakes_a_task_parked_in_accept() {
        let stop = Arc::new(AtpServeStop::default());
        let task_stop = Arc::clone(&stop);
        let (bound_tx, bound_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let runtime = build_runtime(1).expect("stop test runtime");
            let accepted = runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("stop test task cx");
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind loopback listener");
                let _attached = task_stop.attach(&cx);
                let _ = bound_tx.send(listener.local_addr().expect("bound address"));
                listener
                    .accept()
                    .await
                    .map(|_| ())
                    .map_err(|error| error.kind())
            }));
            let _ = done_tx.send(accepted);
        });
        bound_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the task bound its listener");
        // The accept is parked: nothing connects to the listener.
        assert!(
            done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "accept returned before any stop request"
        );

        stop.request();
        let accepted = done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the stop ends the parked accept within 20 s");
        assert_eq!(accepted, Err(std::io::ErrorKind::Interrupted));
    }
}

#[cfg(test)]
#[path = "atp/source_filter_tests.rs"]
mod source_filter_tests;
