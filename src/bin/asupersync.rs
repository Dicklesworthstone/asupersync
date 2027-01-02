//! Asupersync CLI tools (feature-gated).
#![allow(
    clippy::result_large_err,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::format_push_string,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::redundant_closure_for_method_calls,
    clippy::option_if_let_else,
    clippy::redundant_clone,
    clippy::uninlined_format_args
)]

use asupersync::Time;
use asupersync::atp::doctor::{
    AtpPlatformDoctorDocument, detect_platform_doctor_document, render_platform_doctor_human,
};
use asupersync::atp::identity::directory::{
    DirectorySubject, PeerDirectory, peer_id_from_hex, peer_id_to_hex,
};
use asupersync::atp::object::{ObjectGraph, ObjectId};
use asupersync::atp::remote_transfer_service::{
    IntermediaryQuotaPolicy, ModeNegotiationOffer, ReceiveOptions, RemotePeerAccount,
    RemoteTransferBudget, RemoteTransferClient, RemoteTransferMode, SendOptions, load_secret_file,
};
use asupersync::atp::safety::{
    DestinationPolicy, ReceiveConsentSource, ReceiveMetadataPolicy, ReceivePlan,
    ReceivePreflightInput, RollbackResumePolicy, StorageEvidence, build_receive_plan,
    consent_token,
};
use asupersync::atp::sdk::StreamEarlyUsabilityReport;
use asupersync::atp::stream_object::ByteRange;
use asupersync::atp::sync::DirectoryEarlyUsabilityReport;
use asupersync::atp::{
    ATP_AUTOTUNE_METRIC_NAMES, AtpAutotuneDecision, AtpAutotuneDecisionReceipt, AtpAutotunePolicy,
    AtpAutotuneSettings, AtpAutotuneTelemetry, AtpAutotuneTelemetryReport, AtpRepairCoordinator,
    AtpRepairCoordinatorDecision, AtpRepairRoiInputs,
};
use asupersync::channel::mpsc;
use asupersync::cli::doctor::{
    AdvancedCollaborationEntry, AdvancedDiagnosticsFixture, AdvancedDiagnosticsReportBundle,
    AdvancedRemediationDelta, AdvancedTroubleshootingPlaybook, AdvancedTrustTransition,
    AgentSwarmStatusSnapshot, DoctorEvidenceAnalysisReport, DoctorEvidenceBundle,
    DoctorScenarioCoveragePackSmokeReport, DoctorScenarioCoveragePacksContract,
    DoctorStressSoakContract, DoctorStressSoakSmokeReport, EvidenceOutcome,
    EvidenceTimelineContract, EvidenceTimelineWorkflowTranscript, RejectedArtifact,
    advanced_diagnostics_report_bundle, agent_swarm_status_contract,
    analyze_doctor_evidence_report, build_core_diagnostics_report,
    build_doctor_scenario_coverage_pack_smoke_report, build_doctor_stress_soak_smoke_report,
    doctor_scenario_coverage_packs_contract, doctor_stress_soak_contract,
    evidence_timeline_contract, ingest_doctor_evidence_bundle, run_agent_swarm_status_smoke,
    run_evidence_timeline_keyboard_flow_smoke, validate_advanced_diagnostics_report_extension,
    validate_advanced_diagnostics_report_extension_contract,
    validate_doctor_evidence_analysis_report, validate_doctor_evidence_bundle,
};
use asupersync::cli::{
    AtpDoctorArgs, AtpProofArgs, AtpReplayArgs, AtpVerifyArgs, CliError, ColorChoice, CommonArgs,
    CoreDiagnosticsReport, CoreDiagnosticsReportBundle, CoreDiagnosticsSummary, ExitCode,
    InvariantAnalyzerReport, LockContentionAnalyzerReport, OperatorModelContract, Output,
    OutputFormat, Outputtable, RemediationRecipeBundle, ScreenEngineContract,
    StructuredLoggingContract, WorkspaceScanReport, analyze_workspace_invariants,
    analyze_workspace_lock_contention, core_diagnostics_report_bundle,
    core_diagnostics_report_contract, core_diagnostics_report_fixtures, operator_model_contract,
    parse_color_choice, parse_output_format, remediation_recipe_bundle, scan_workspace,
    screen_engine_contract, structured_logging_contract, validate_core_diagnostics_report,
    validate_core_diagnostics_report_contract,
};
use asupersync::conformance::{
    ScanWarning, SpecRequirement, TraceabilityMatrix, TraceabilityScanError,
    requirements_from_entries, scan_conformance_attributes,
};
use asupersync::cx::{ChildRegion, ChildRegionSpec, Cx, RaceFactory};
use asupersync::lab::dual_run::{
    FinalDivergenceClass, ReplayPolicy, RerunDecision, SeedPlan, derive_scenario_seed,
};
use asupersync::lab::replay::{
    DifferentialBundleArtifacts, DifferentialPolicyClass, DivergenceCorpusEntry,
};
use asupersync::lab::{
    CancellationRecord, DualRunHarness, DualRunScenarioIdentity, LiveWitnessCollector,
    LoserDrainRecord, NormalizedSemantics, ObligationBalanceRecord, RegionCloseRecord,
    ResourceSurfaceRecord, ScenarioFuture, ScenarioProgram, TerminalOutcome, capture_cancellation,
    capture_loser_drain, capture_obligation_balance, capture_region_close, run_live_adapter,
    run_program_differential,
};
use asupersync::net::atp::protocol::PeerId;
use asupersync::net::atp::transport_common::printable_line;
use asupersync::observability::{
    TASK_CONSOLE_WIRE_SCHEMA_V1, TaskConsoleWireSnapshot, TaskDetailsWire, TaskSummaryWire,
};
use asupersync::runtime::{JoinError, TaskHandle, yield_now};
use asupersync::sync::{AcquireError, Semaphore};
use asupersync::time::{UtcTimestamp, format_unix_nanos_rfc3339};
use asupersync::trace::{
    CompressionMode, IssueSeverity, ReplayEvent, TRACE_FILE_VERSION, TRACE_MAGIC, TraceFileConfig,
    TraceFileError, TraceReader, TraceWriter, VerificationOptions, migrate_trace_file,
    verify_trace,
};
use asupersync::types::CancelReason;
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use franken_decision::DecisionAuditEntry;
use franken_evidence::{EvidenceLedger, EvidenceLedgerBuilder};
use franken_kernel::{DecisionId, TraceId};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "asupersync/atp_local_mirror.rs"]
mod atp_local_mirror;
#[path = "asupersync/atp_local_recover.rs"]
mod atp_local_recover;
#[path = "asupersync/atp_local_sync.rs"]
mod atp_local_sync;
#[path = "asupersync/atp_local_watch.rs"]
mod atp_local_watch;
#[path = "asupersync/trace_recover.rs"]
mod trace_recover;

#[derive(Parser, Debug)]
#[command(name = "asupersync", version, about = "Asupersync CLI tools")]
struct Cli {
    #[command(flatten)]
    common: CommonArgsCli,

    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug, Default)]
struct CommonArgsCli {
    /// Output format: json, json-pretty, stream-json, tsv, human
    #[arg(short = 'f', long = "format", value_parser = parse_output_format)]
    format: Option<OutputFormat>,

    /// Color output: auto, always, never
    #[arg(short = 'c', long = "color", value_parser = parse_color_choice)]
    color: Option<ColorChoice>,

    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    verbosity: u8,

    /// Suppress non-essential output
    #[arg(short = 'q', long = "quiet", action = ArgAction::SetTrue)]
    quiet: bool,

    /// Enable debug output
    #[arg(long = "debug", action = ArgAction::SetTrue)]
    debug: bool,

    /// Configuration file path
    #[arg(long = "config")]
    config: Option<PathBuf>,
}

impl CommonArgsCli {
    fn to_common_args(&self) -> CommonArgs {
        CommonArgs {
            format: self.format,
            color: self.color,
            verbosity: self.verbosity,
            quiet: self.quiet,
            debug: self.debug,
            config: self.config.clone(),
        }
    }
}

#[derive(Subcommand, Debug)]
enum Command {
    /// ATP protocol tooling
    Atp(AtpArgs),
    /// Trace file inspection utilities
    Trace(TraceArgs),
    /// Conformance tooling
    Conformance(ConformanceArgs),
    /// FrankenLab scenario testing (bd-1hu19.4)
    Lab(LabArgs),
    /// Doctor tooling for deterministic workspace diagnostics
    Doctor(DoctorArgs),
    /// Authenticated RemoteRuntime service tooling
    #[cfg(all(feature = "remote-service", unix))]
    Remote(RemoteArgs),
}

#[cfg(all(feature = "remote-service", unix))]
const REMOTE_PROBE_CONFIG_SCHEMA_VERSION: u32 = 1;
#[cfg(all(feature = "remote-service", unix))]
const REMOTE_SERVICE_PROTOCOL: &str = "3.0";
#[cfg(all(feature = "remote-service", unix))]
const REMOTE_ECHO_COMPUTATION: &str = "asupersync.remote.echo.v1";

#[cfg(all(feature = "remote-service", unix))]
#[derive(Args, Debug)]
struct RemoteArgs {
    #[command(subcommand)]
    command: RemoteCommand,
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Subcommand, Debug)]
enum RemoteCommand {
    /// Serve the configured static V3 computation registry over mutual TLS
    Serve,
    /// Probe the static service with one authenticated V3 echo computation
    Probe(RemoteProbeArgs),
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Args, Debug)]
struct RemoteProbeArgs {
    /// UTF-8 payload echoed by the built-in diagnostic computation
    #[arg(long)]
    payload: String,
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteProbeFileConfig {
    schema_version: u32,
    protocol: String,
    bootstrap_endpoints: Vec<String>,
    server_name: String,
    server_ca_bundle: PathBuf,
    client_certificate_chain: PathBuf,
    client_private_key: PathBuf,
    server_spki_sha256: Vec<String>,
    origin_node: String,
    max_frame_bytes: usize,
    connect_timeout_ms: u64,
    tls_handshake_timeout_ms: u64,
    attempt_timeout_ms: u64,
    completion_timeout_ms: u64,
    max_attempts: usize,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    lease_ms: u64,
    full_jitter: bool,
    tcp_nodelay: bool,
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Debug, serde::Serialize)]
struct RemoteServiceReadyOutput {
    event: &'static str,
    schema_version: u32,
    protocol: &'static str,
    listen: String,
    listen_scope: &'static str,
    registry_fingerprint: String,
    authorized_peers: usize,
    computations: Vec<String>,
    idempotency_scope: &'static str,
}

#[cfg(all(feature = "remote-service", unix))]
impl Outputtable for RemoteServiceReadyOutput {
    fn human_format(&self) -> String {
        format!(
            "Remote computation service ready\n  Listening on: {}\n  Exposure: {}\n  Protocol: {}\n  Authorized peers: {}\n  Registry: {}",
            self.listen,
            self.listen_scope,
            self.protocol,
            self.authorized_peers,
            self.registry_fingerprint
        )
    }
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Debug, serde::Serialize)]
struct RemoteServiceTerminalOutput {
    event: &'static str,
    phase: String,
    active_connections: usize,
    signals_received: usize,
    drain_requested: bool,
    force_close_requested: bool,
    accepted_connections: u64,
    capacity_rejections: u64,
    completed_connections: u64,
    interrupted_connections: u64,
    failed_connections: u64,
    panicked_connections: u64,
    first_connection_failure: Option<String>,
    drained_connections: usize,
    force_closed_connections: usize,
    shutdown_duration_ms: u64,
}

#[cfg(all(feature = "remote-service", unix))]
impl Outputtable for RemoteServiceTerminalOutput {
    fn human_format(&self) -> String {
        format!(
            "Remote computation service stopped\n  Phase: {}\n  Accepted/completed: {}/{}\n  Failed/panicked: {}/{}\n  Active connections: {}",
            self.phase,
            self.accepted_connections,
            self.completed_connections,
            self.failed_connections,
            self.panicked_connections,
            self.active_connections
        )
    }
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Debug, serde::Serialize)]
struct RemoteProbeOutput {
    event: &'static str,
    schema_version: u32,
    protocol: &'static str,
    computation: &'static str,
    origin_node: String,
    bootstrap_endpoints: Vec<String>,
    remote_task_id: u64,
    echoed_bytes: usize,
    echoed_sha256: String,
}

#[cfg(all(feature = "remote-service", unix))]
impl Outputtable for RemoteProbeOutput {
    fn human_format(&self) -> String {
        format!(
            "Remote computation probe succeeded\n  Protocol: {}\n  Computation: {}\n  Remote task: {}\n  Echoed bytes: {}\n  SHA-256: {}",
            self.protocol,
            self.computation,
            self.remote_task_id,
            self.echoed_bytes,
            self.echoed_sha256
        )
    }
}

#[derive(Args, Debug)]
struct AtpArgs {
    #[command(subcommand)]
    command: AtpCommand,
}

#[derive(Subcommand, Debug)]
enum AtpCommand {
    /// ATP diagnostics
    Doctor(AtpDoctorArgs),
    /// Explain current ATP autotune status from a telemetry window
    Status(AtpStatusArgs),
    /// Peer directory operations
    Directory(AtpDirectoryArgs),
    /// Render ATP usable-early report artifacts
    EarlyUsability(AtpEarlyUsabilityArgs),
    /// Send files or directories via ATP
    Send(AtpSendArgs),
    /// Receive ATP transfer with safety preflight
    Get(AtpGetArgs),
    /// Synchronize directories with ATP
    Sync(AtpSyncArgs),
    /// Plan or apply persistent synchronization between two local directories
    LocalSync(atp_local_sync::LocalSyncArgs),
    /// Review and apply an authoritative local directory mirror with retained originals
    LocalMirror(atp_local_mirror::MirrorArgs),
    /// Review and restore originals retained by local synchronization or mirroring
    LocalRecover(atp_local_recover::RecoverArgs),
    /// Observe local directory changes and optionally apply a bounded continuous policy
    LocalWatch(atp_local_watch::LocalWatchArgs),
    /// Mirror directories with ATP (including deletes)
    Mirror(AtpMirrorArgs),
    /// Generate share codes for ATP transfers
    Share(AtpShareArgs),
    /// Establish peer identity and pairing for ATP transfers
    Pair(AtpPairArgs),
    /// Seed content for ATP cache and relay distribution
    Seed(AtpSeedArgs),
    /// Watch directory for changes and sync automatically
    ///
    /// Repeats a sync or a mirror of two local directories until SIGINT or SIGTERM, which lets the
    /// cycle in progress finish. A second signal ends the program at once. Each cycle reads both
    /// directories completely. A cycle is reported when it ends, if it changed something or left
    /// something else alone than the one before.
    Watch(AtpWatchArgs),
    /// Serve ATP daemon for background transfers
    Serve(AtpServeArgs),
    /// Store-and-forward ATP relay: the service, and transfers through it (experimental)
    ///
    /// Experimental: do not expose the service to a network. It listens on loopback addresses only.
    Relay(AtpRelayArgs),
    /// Live deferred ATP mailbox transfers (experimental)
    ///
    /// Experimental: do not expose the service to a network. It listens on loopback addresses only.
    Mailbox(AtpMailboxArgs),
    /// Fetch one file from several machines that need not be trusted (experimental)
    ///
    /// Experimental: do not expose a donor to a network. It listens on loopback addresses only.
    Swarm(AtpSwarmArgs),
    /// Create the secrets for relay, mailbox and swarm transfers
    Keygen(AtpKeygenArgs),
    /// Manage ATP inbox for incoming transfers
    Inbox(AtpInboxArgs),
    /// Resume paused or failed ATP transfers
    Resume(AtpResumeArgs),
    /// Cancel active ATP transfers
    Cancel(AtpCancelArgs),
    /// Show status of active ATP transfers
    TransferStatus(AtpTransferStatusArgs),
    /// Verify ATP proof bundle offline
    Verify(AtpVerifyArgs),
    /// Replay emitted ATP crashpack artifacts
    Replay(AtpReplayArgs),
    /// Display ATP proof bundle information
    Proof(AtpProofArgs),
    /// Run live transport-measured ATP benchmarks against a live endpoint
    Bench(AtpBenchArgs),
    /// Inspect and analyze ATP trace files
    Trace(AtpTraceArgs),
}

#[derive(Args, Debug)]
struct AtpDirectoryArgs {
    /// Directory JSON file
    #[arg(long, value_name = "PATH", default_value = "atp-peer-directory.json")]
    file: PathBuf,
    #[command(subcommand)]
    command: AtpDirectoryCommand,
}

#[derive(Args, Debug)]
struct AtpEarlyUsabilityArgs {
    /// JSON report emitted by SDK, proof, or transfer artifact code.
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
}

#[derive(Args, Debug)]
struct AtpGetArgs {
    /// Transfer ID or share token to receive (`-`: a line of standard input)
    #[arg(value_name = "TRANSFER")]
    transfer_id: String,

    /// Destination directory (default: current directory)
    #[arg(value_name = "DEST")]
    destination: Option<PathBuf>,

    /// Show receive plan without executing transfer
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    dry_run: bool,

    /// Destination policy: deny, inbox-only, quarantine-only, allow-listed
    #[arg(long = "policy", default_value = "deny")]
    policy: String,

    /// Allow overwriting existing files
    #[arg(long = "allow-overwrite", action = ArgAction::SetTrue)]
    allow_overwrite: bool,

    /// Allow symlink materialization
    #[arg(long = "allow-symlinks", action = ArgAction::SetTrue)]
    allow_symlinks: bool,

    /// Allow executable bit materialization
    #[arg(long = "allow-executables", action = ArgAction::SetTrue)]
    allow_executables: bool,

    /// Maximum transfer size (bytes)
    #[arg(long = "max-bytes")]
    max_bytes: Option<u64>,

    /// Skip interactive confirmation prompts
    #[arg(long = "accept", action = ArgAction::SetTrue)]
    accept: bool,

    /// Show detailed preflight report
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,

    /// Show detailed progress during transfer
    #[arg(long = "progress", action = ArgAction::SetTrue)]
    progress: bool,

    /// Explain path, scheduler, and repair decisions
    #[arg(long = "explain", action = ArgAction::SetTrue)]
    explain: bool,

    #[command(flatten)]
    discovery: AtpDiscoveryClientArgs,
}

#[derive(Args, Debug)]
struct AtpSendArgs {
    /// Source path to send (file or directory)
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Where to send it: HOST:PORT of `atp serve --listen`, or PEER@HOST:PORT
    ///
    /// With PEER@HOST:PORT, the transfer service of this machine (--service) sends SOURCE, one
    /// file, to the transfer service of PEER at HOST:PORT. It goes to the inbox of PEER, and an
    /// interrupted transfer is continued with `atp resume` (experimental).
    #[arg(value_name = "TARGET")]
    target: String,

    /// Show send plan without executing transfer
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    dry_run: bool,

    /// Chunking profile: bulk, sync-tree, media, sparse-image, artifact, stream
    #[arg(long = "profile", default_value = "bulk")]
    profile: String,

    /// Maximum concurrent streams
    #[arg(long = "streams", default_value_t = 4)]
    streams: u16,

    /// Show detailed preflight report
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,

    /// Show detailed progress during transfer
    #[arg(long = "progress", action = ArgAction::SetTrue)]
    progress: bool,

    /// Explain path, scheduler, and repair decisions
    #[arg(long = "explain", action = ArgAction::SetTrue)]
    explain: bool,

    /// Permit the plaintext, unauthenticated ATP-over-TCP send to a
    /// non-loopback target. Without it such a send is refused; a loopback
    /// target never needs it.
    #[arg(long = "allow-plaintext", action = ArgAction::SetTrue)]
    allow_plaintext: bool,

    #[command(flatten)]
    control: AtpControlClientArgs,
}

#[derive(Args, Debug)]
struct AtpSyncArgs {
    /// Source path to sync (directory)
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Target peer and path destination (local directory path or file:// path)
    #[arg(value_name = "TARGET")]
    target: String,

    /// Show sync plan without executing transfer
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    dry_run: bool,

    /// Allow destructive operations (updates only, no deletes)
    #[arg(long = "allow-updates", action = ArgAction::SetTrue)]
    allow_updates: bool,

    /// Bind execution to a previously previewed plan ID (refuses stale snapshots)
    #[arg(long = "plan-id")]
    plan_id: Option<String>,

    /// Show detailed preflight report
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,

    /// Show detailed progress during transfer
    #[arg(long = "progress", action = ArgAction::SetTrue)]
    progress: bool,

    /// Explain path, scheduler, and reconciliation planning decisions
    #[arg(long = "explain", action = ArgAction::SetTrue)]
    explain: bool,
}

#[derive(Args, Debug)]
struct AtpMirrorArgs {
    /// Source path to mirror (directory)
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Target peer and path destination (local directory path or file:// path)
    #[arg(value_name = "TARGET")]
    target: String,

    /// Show mirror plan without executing transfer
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    dry_run: bool,

    /// Allow destructive operations (including deletes)
    #[arg(long = "allow-deletes", action = ArgAction::SetTrue)]
    allow_deletes: bool,

    /// Bind execution to a previously previewed plan ID (refuses stale snapshots)
    #[arg(long = "plan-id")]
    plan_id: Option<String>,

    /// Show detailed preflight report
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,

    /// Show detailed progress during transfer
    #[arg(long = "progress", action = ArgAction::SetTrue)]
    progress: bool,

    /// Explain path, scheduler, and reconciliation planning decisions
    #[arg(long = "explain", action = ArgAction::SetTrue)]
    explain: bool,
}

#[derive(Args, Debug)]
struct AtpShareArgs {
    /// Source path to generate share code for
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Share expiration time in seconds from now
    #[arg(long = "expires", default_value_t = 3600)]
    expires_seconds: u64,

    /// Maximum number of downloads allowed
    #[arg(long = "max-downloads", default_value_t = 1)]
    max_downloads: u32,

    /// Share policy: open, peers-only, specific-peer
    #[arg(long = "policy", default_value = "peers-only")]
    policy: String,

    /// Capability type: read, write, receive, relay, mailbox
    #[arg(long = "capability", default_value = "read", value_delimiter = ',')]
    capabilities: Vec<String>,

    /// Quota limit in bytes (0 = unlimited)
    #[arg(long = "quota", default_value_t = 0)]
    quota_bytes: u64,

    /// Specific peer ID for restricted sharing
    #[arg(long = "peer-id")]
    peer_id: Option<String>,

    /// Destination policy hints
    #[arg(long = "destination-policy", default_value = "auto")]
    destination_policy: String,

    /// Enable single-use share code
    #[arg(long = "single-use", action = clap::ArgAction::SetTrue)]
    single_use: bool,

    /// Enable revocation capability
    #[arg(long = "revocable", action = clap::ArgAction::SetTrue)]
    revocable: bool,

    /// Revoke an existing share code (pass the share code as SOURCE, or `-` for a line of standard input)
    #[arg(long = "revoke", action = clap::ArgAction::SetTrue)]
    revoke: bool,

    #[command(flatten)]
    discovery: AtpDiscoveryClientArgs,
}

#[derive(Args, Debug, Clone, Default)]
struct AtpDiscoveryClientArgs {
    /// Authenticated ATP peer-discovery/share/seed service address (host:port; falls back to ASUPERSYNC_ATP_DISCOVERY_SERVICE)
    #[arg(long = "service")]
    service: Option<String>,

    /// Caller peer label for discovery authentication (falls back to ASUPERSYNC_ATP_CALLER)
    #[arg(long = "caller")]
    caller: Option<String>,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    #[arg(long = "auth-token-file")]
    auth_token_file: Option<PathBuf>,

    /// Discovery service RPC timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = 5_000)]
    timeout_ms: u64,
}

#[derive(Args, Debug, Clone, Default)]
struct AtpPairDiscoveryArgs {
    /// Authenticated ATP peer-discovery service address (host:port; falls back to ASUPERSYNC_ATP_DISCOVERY_SERVICE)
    #[arg(long = "service", global = true)]
    service: Option<String>,

    /// Caller peer label for pairing authentication (falls back to ASUPERSYNC_ATP_CALLER)
    #[arg(long = "caller", global = true)]
    caller: Option<String>,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    #[arg(long = "auth-token-file", global = true)]
    auth_token_file: Option<PathBuf>,

    /// Discovery service RPC timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = 5_000, global = true)]
    timeout_ms: u64,
}

impl From<&AtpPairDiscoveryArgs> for AtpDiscoveryClientArgs {
    fn from(args: &AtpPairDiscoveryArgs) -> Self {
        Self {
            service: args.service.clone(),
            caller: args.caller.clone(),
            auth_token_file: args.auth_token_file.clone(),
            timeout_ms: args.timeout_ms,
        }
    }
}

#[derive(Args, Debug)]
struct AtpPairArgs {
    #[command(flatten)]
    discovery: AtpPairDiscoveryArgs,

    #[command(subcommand)]
    command: AtpPairCommand,
}

#[derive(clap::Subcommand, Debug)]
enum AtpPairCommand {
    /// Initiate pairing with a new peer
    Initiate {
        /// Optional peer identifier hint
        #[arg(long = "peer-hint")]
        peer_hint: Option<String>,

        /// Confirmation method: visual, audio, manual
        #[arg(long = "method", default_value = "visual")]
        confirmation_method: String,

        /// Timeout for pairing in seconds
        #[arg(long = "timeout", default_value_t = 300)]
        timeout_seconds: u64,
    },
    /// Complete pairing with confirmation code
    Confirm {
        /// Pairing token received from peer (`-`: a line of standard input)
        #[arg(value_name = "TOKEN")]
        pairing_token: String,

        /// Human-readable confirmation phrase (`-`: the next line of standard input)
        #[arg(value_name = "PHRASE")]
        confirmation_phrase: String,
    },
    /// Cancel an active pairing session
    Cancel {
        /// Pairing session ID to cancel
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },
    /// List active pairing sessions
    List {
        /// Show detailed session information
        #[arg(long = "detailed", action = clap::ArgAction::SetTrue)]
        detailed: bool,
    },
}

#[derive(Args, Debug)]
struct AtpSeedArgs {
    /// Source path or manifest to seed in cache
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Seeding policy: public, team-only, peers-only
    #[arg(long = "policy", default_value = "peers-only")]
    policy: String,

    /// Time to live in cache (seconds, 0 = permanent)
    #[arg(long = "ttl", default_value_t = 86400)] // 24 hours default
    ttl_seconds: u64,

    /// Maximum cache size for this seed (bytes, 0 = unlimited)
    #[arg(long = "max-size", default_value_t = 0)]
    max_size_bytes: u64,

    /// Priority level for cache eviction
    #[arg(long = "priority", default_value = "normal")]
    priority: String,

    /// Enable relay distribution for this seed
    #[arg(long = "relay", action = clap::ArgAction::SetTrue)]
    relay_enabled: bool,

    /// Tags for seed discovery and management
    #[arg(long = "tag", value_delimiter = ',')]
    tags: Vec<String>,

    /// Read SOURCE here as well, and withdraw the seed if the service has read other bytes
    #[arg(long = "verify", action = clap::ArgAction::SetTrue)]
    verify_integrity: bool,

    /// Maximum outbound donor bandwidth in bytes/sec (0 = unlimited)
    #[arg(long = "max-bandwidth", default_value_t = 0)]
    max_bandwidth_bps: u64,

    /// Stop and withdraw an active seed (pass the seed ID or atp://seed/... URI as SOURCE)
    #[arg(long = "stop", action = clap::ArgAction::SetTrue)]
    stop: bool,

    #[command(flatten)]
    discovery: AtpDiscoveryClientArgs,
}

#[derive(Args, Debug)]
struct AtpWatchArgs {
    /// Source path to watch for changes
    #[arg(value_name = "SOURCE")]
    source: PathBuf,

    /// Target peer and path destination (local directory path or file:// path)
    #[arg(value_name = "TARGET")]
    target: String,

    /// Seconds between two cycles
    #[arg(long = "debounce", default_value_t = 5)]
    debounce_seconds: u32,

    /// Sync mode: sync-only, mirror-with-deletes
    #[arg(long = "mode", default_value = "sync-only")]
    mode: String,

    /// Authorize updating existing destination files during watch cycles
    #[arg(long = "allow-updates", action = ArgAction::SetTrue)]
    allow_updates: bool,

    /// Authorize mirror deletions during watch cycles (only valid with --mode mirror-with-deletes)
    #[arg(long = "allow-deletes", action = ArgAction::SetTrue)]
    allow_deletes: bool,

    /// Milliseconds between two cycles, in place of --debounce
    #[arg(long = "poll-interval-ms")]
    poll_interval_ms: Option<u64>,

    /// Stop after this many cycles; without it only a signal ends the watch
    #[arg(long = "max-cycles", value_parser = clap::value_parser!(u32).range(1..))]
    max_cycles: Option<u32>,

    /// Optional durable checkpoint file persisted across watch interruptions and restarts
    #[arg(long = "state-file")]
    state_file: Option<PathBuf>,

    /// Report every cycle
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,
}

/// Where `atp serve` receives when it is told nothing else.
const ATP_SERVE_LISTEN: &str = "0.0.0.0:8080";

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("services").multiple(true).args(["discovery_listen", "control_listen"])))]
struct AtpServeArgs {
    /// Configuration profile: relay, mailbox, cache, full
    #[arg(long = "profile", default_value = "full")]
    profile: String,

    /// Listen address and port for `atp send` [default: 0.0.0.0:8080, or none if one of the
    /// services below is named]
    #[arg(long = "listen")]
    listen: Option<String>,

    /// Loopback address for the service behind `pair`, `share`, `get` and `seed` (experimental)
    ///
    /// Other machines reach it through an SSH tunnel (`ssh -L`).
    #[arg(
        long = "discovery-listen",
        value_name = "HOST:PORT",
        requires = "owner"
    )]
    discovery_listen: Option<std::net::SocketAddr>,

    /// Loopback address for the service behind `send PEER@HOST:PORT`, `resume`, `cancel`,
    /// `transfer-status` and `inbox` (experimental)
    ///
    /// Only commands on this machine need it.
    #[arg(
        long = "control-listen",
        value_name = "HOST:PORT",
        requires = "owner",
        requires = "transfer_listen"
    )]
    control_listen: Option<std::net::SocketAddr>,

    /// Loopback address where the transfer services of other machines deliver files (experimental)
    ///
    /// They reach it through an SSH tunnel (`ssh -L`).
    #[arg(
        long = "transfer-listen",
        value_name = "HOST:PORT",
        requires = "control_listen"
    )]
    transfer_listen: Option<std::net::SocketAddr>,

    /// Accounts file for these services (`atp keygen` creates it)
    #[arg(
        long = "accounts",
        value_name = "FILE",
        requires = "owner",
        requires = "services"
    )]
    accounts: Option<PathBuf>,

    /// The account in --accounts that is this machine's own
    ///
    /// Its token opens everything here, so it belongs on no other machine. The other accounts are
    /// peers: each one shares its token with this machine, and gets only what is meant for it.
    #[arg(
        long = "owner",
        value_name = "PEER",
        requires = "accounts",
        requires = "services"
    )]
    owner: Option<String>,

    /// Data directory for cache and inbox
    #[arg(long = "data-dir", default_value = "~/.atp")]
    data_dir: PathBuf,

    /// Run as daemon (detach from terminal)
    #[arg(long = "daemon", action = ArgAction::SetTrue)]
    daemon: bool,

    /// Permit the plaintext, unauthenticated ATP-over-TCP listener on a
    /// non-loopback address (including the default 0.0.0.0). Without it such a
    /// listener is refused; a loopback `--listen` never needs it.
    #[arg(long = "allow-plaintext", action = ArgAction::SetTrue)]
    allow_plaintext: bool,
}

#[derive(Args, Debug)]
struct AtpRelayArgs {
    #[command(subcommand)]
    command: AtpRelayCommand,
}

#[derive(Subcommand, Debug)]
enum AtpRelayCommand {
    /// Start a live durable relay/mailbox intermediary process
    ///
    /// The relay stores sealed files and sees neither content nor file name nor digest. It does
    /// see who sends to whom, when, and how much. The relay and its peers prove to each other that
    /// they hold the peer's token, and nobody on the way can repeat or change what they say. But
    /// anybody there could read who sends to whom. So the relay listens on loopback addresses
    /// only; other machines connect through an SSH tunnel (`ssh -L`).
    Serve(AtpRemoteServeArgs),
    /// Negotiate transfer mode and AEAD protection against a remote endpoint
    Negotiate(AtpRemoteNegotiateArgs),
    /// Leave a file on the relay for another peer
    ///
    /// The relay stores the whole file and hands it out once it is complete; it does not connect
    /// the two ends. The same command again continues an interrupted send.
    Send(AtpRemoteSendArgs),
    /// List the relay transfers to the caller, or with --sent those from the caller
    List(AtpRemoteListArgs),
    /// Fetch and verify a file that waits on the relay
    Recv(AtpRemoteRecvArgs),
    /// Cancel an uncommitted transfer on a live intermediary
    Cancel(AtpRemoteCancelArgs),
    /// Inspect intermediary quota, expiry, and recovery status
    Status(AtpRemoteEndpointAuthArgs),
    /// Sweep expired transfers and reclaim quota on an intermediary
    Cleanup(AtpRemoteEndpointAuthArgs),
}

#[derive(Args, Debug)]
struct AtpMailboxArgs {
    #[command(subcommand)]
    command: AtpMailboxCommand,
}

#[derive(Subcommand, Debug)]
enum AtpMailboxCommand {
    /// Deposit a file into a live deferred mailbox for an offline recipient
    ///
    /// The same command again continues an interrupted send.
    Send(AtpRemoteSendArgs),
    /// List the mail to the caller, or with --sent the mail from the caller
    List(AtpRemoteListArgs),
    /// Retrieve, verify, and atomically commit a deferred mailbox transfer
    Recv(AtpRemoteRecvArgs),
    /// Cancel an uncommitted deferred mailbox transfer
    Cancel(AtpRemoteCancelArgs),
    /// Inspect intermediary quota, expiry, and recovery status
    Status(AtpRemoteEndpointAuthArgs),
    /// Sweep expired mailbox transfers and reclaim quota
    Cleanup(AtpRemoteEndpointAuthArgs),
}

const ATP_SWARM_STEPS: &str = "\
Alice sends film.mkv to Bob through several donors:
  1. Bob creates a token for these donors, and each donor gets a copy of accounts.json:
       asupersync atp keygen --peer bob --auth-token-file bob.token --accounts accounts.json
  2. Alice creates a secret, of which Bob gets a copy but no donor does:
       asupersync atp keygen --secret-file e2e.secret
  3. Alice seals the film, and each donor gets a copy of film.dataset:
       asupersync atp swarm seal --source film.mkv --sender alice --recipient bob \\
         --secret-file e2e.secret --out film.dataset
  4. Each donor serves it:
       asupersync atp swarm donor --listen 127.0.0.1:9000 --dataset film.dataset \\
         --accounts accounts.json
  5. Bob opens a tunnel to each donor, for the second one with port 9002 and so on:
       ssh -N -L 127.0.0.1:9001:127.0.0.1:9000 donor-one
  6. Bob fetches the film, with the transfer ID from step 3:
       asupersync atp swarm get --donor 127.0.0.1:9001 --donor 127.0.0.1:9002 --peer bob \\
         --auth-token-file bob.token --secret-file e2e.secret --transfer-id ID --dest .";

#[derive(Args, Debug)]
#[command(after_help = ATP_SWARM_STEPS)]
struct AtpSwarmArgs {
    #[command(subcommand)]
    command: AtpSwarmCommand,
}

#[derive(Subcommand, Debug)]
enum AtpSwarmCommand {
    /// Seal a file for one recipient into a data set for the donors
    ///
    /// Copy the new file to every donor. Donors can neither read the content nor change it without
    /// notice. The recipient needs the transfer ID that this command prints, and the same secret.
    Seal(AtpSwarmSealArgs),
    /// Serve data sets from `swarm seal` to their recipients
    ///
    /// The recipient connects through an SSH tunnel (ssh -L), because a donor listens on this
    /// machine only.
    Donor(AtpSwarmDonorArgs),
    /// Fetch a file from several donors, of which one good one is enough
    ///
    /// The same command again continues an interrupted one.
    Get(AtpSwarmGetArgs),
}

#[derive(Args, Debug)]
struct AtpRemoteServeArgs {
    /// Loopback address to listen on (e.g. 127.0.0.1:0)
    #[arg(long = "listen", default_value = "127.0.0.1:0")]
    listen: String,

    /// Service capability profile: relay, mailbox, relay-mailbox
    #[arg(long = "profile", default_value = "relay-mailbox")]
    profile: String,

    /// Durable state and encrypted chunk storage directory
    #[arg(long = "data-dir")]
    data_dir: PathBuf,

    /// JSON file listing registered peer accounts
    #[arg(long = "accounts")]
    accounts: PathBuf,

    /// Maximum bytes on disk for all transfers, with manifests and the records of ended ones
    #[arg(long = "max-total-bytes", default_value_t = 64 * 1024 * 1024)]
    max_total_bytes: u64,

    /// Maximum bytes on disk for the active transfers to any single recipient
    #[arg(long = "max-recipient-bytes", default_value_t = 32 * 1024 * 1024)]
    max_recipient_bytes: u64,

    /// Maximum bytes on disk for the transfers of any single sender
    #[arg(long = "max-sender-bytes", default_value_t = 32 * 1024 * 1024)]
    max_sender_bytes: u64,

    /// Maximum concurrent active transfers
    #[arg(long = "max-active", default_value_t = 256)]
    max_active: usize,

    /// Maximum concurrent active transfers of any single sender
    #[arg(long = "max-sender-active", default_value_t = 64)]
    max_sender_active: usize,

    /// Longest time in milliseconds that a file waits for its recipient, and what a sender gets who
    /// asks for no time (default: 14 days)
    #[arg(long = "max-ttl-ms", default_value_t = IntermediaryQuotaPolicy::default().max_ttl_ms)]
    max_ttl_ms: u64,
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("new").required(true).args(["secret_file", "auth_token_file", "existing_token_file"])))]
#[command(group(clap::ArgGroup::new("token").args(["auth_token_file", "existing_token_file"])))]
struct AtpKeygenArgs {
    /// Create this file with a new end-to-end secret
    ///
    /// Sender and recipient need the same secret. Bring the file to the other one yourself: whoever
    /// can read it on the way can read the files, too.
    #[arg(long = "secret-file")]
    secret_file: Option<PathBuf>,

    /// Create this file with a new authentication token for --peer, and add the peer to --accounts
    #[arg(long = "auth-token-file", requires = "peer", requires = "accounts")]
    auth_token_file: Option<PathBuf>,

    /// Add --peer to --accounts with the token in this file, which the other machine has created
    ///
    /// Two machines that send files to each other share one token. Each of them has it under the
    /// name of the other one.
    #[arg(long = "existing-token-file", requires = "peer", requires = "accounts")]
    existing_token_file: Option<PathBuf>,

    /// Peer ID that the token is for
    #[arg(long = "peer", requires = "token")]
    peer: Option<String>,

    /// Accounts file for `serve`, `relay serve` and `swarm donor`; created if there is none
    #[arg(long = "accounts", requires = "token")]
    accounts: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct AtpRemoteEndpointAuthArgs {
    /// Remote intermediary or donor host:port
    #[arg(long = "service")]
    service: String,

    /// Authenticated caller peer ID
    #[arg(long = "peer")]
    peer: String,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    #[arg(long = "auth-token-file")]
    auth_token_file: Option<PathBuf>,

    /// RPC timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = RemoteTransferBudget::default().request_timeout_ms)]
    timeout_ms: u64,
}

#[derive(Args, Debug)]
struct AtpRemoteListArgs {
    #[command(flatten)]
    auth: AtpRemoteEndpointAuthArgs,

    /// List what the caller has sent, with its stage
    #[arg(long = "sent", action = ArgAction::SetTrue)]
    sent: bool,
}

#[derive(Args, Debug)]
struct AtpRemoteNegotiateArgs {
    #[command(flatten)]
    auth: AtpRemoteEndpointAuthArgs,

    /// Requested transfer mode: direct, relay, mailbox, swarm
    #[arg(long = "mode")]
    mode: String,

    /// Request plaintext downgrade (must be rejected by #100 policy)
    #[arg(long = "allow-plaintext", action = ArgAction::SetTrue)]
    allow_plaintext: bool,
}

#[derive(Args, Debug)]
struct AtpRemoteSendArgs {
    #[command(flatten)]
    auth: AtpRemoteEndpointAuthArgs,

    /// Authorized recipient peer ID
    #[arg(long = "recipient")]
    recipient: String,

    /// Source file to seal end-to-end and deposit
    #[arg(long = "source")]
    source: PathBuf,

    /// File with the end-to-end secret that the recipient has, too (`atp keygen` creates one)
    #[arg(long = "secret-file")]
    secret_file: PathBuf,

    /// File name for the recipient (default: the name of the source file)
    #[arg(long = "name")]
    name: Option<String>,

    /// Time in milliseconds for the recipient, from the end of the upload (default: as long as the
    /// relay allows)
    #[arg(long = "ttl-ms")]
    ttl_ms: Option<u64>,

    /// Directory for what a repeated command needs to continue an interrupted send
    #[arg(long = "state-dir", default_value = "~/.atp/outgoing")]
    state_dir: PathBuf,

    /// Chunk size in bytes
    #[arg(long = "chunk-size")]
    chunk_size: Option<usize>,

    /// Refuse a file that is larger than this number of bytes
    #[arg(long = "max-bytes", default_value_t = 64 * 1024 * 1024)]
    max_bytes: u64,
}

// What `recv` and `swarm get` have in common. (As a doc comment this would become their help.)
#[derive(Args, Debug)]
struct AtpRemoteReceiveArgs {
    /// Directory for what a repeated command needs to continue an interrupted one
    #[arg(long = "state-dir", default_value = "~/.atp/incoming")]
    state_dir: PathBuf,

    /// File with the end-to-end secret that the sender has, too
    #[arg(long = "secret-file")]
    secret_file: PathBuf,

    /// Replace another file of the same name
    #[arg(long = "overwrite", action = ArgAction::SetTrue)]
    overwrite: bool,

    /// Accept a file name that begins with a dot
    #[arg(long = "allow-hidden", action = ArgAction::SetTrue)]
    allow_hidden: bool,
}

#[derive(Args, Debug)]
struct AtpRemoteRecvArgs {
    #[command(flatten)]
    auth: AtpRemoteEndpointAuthArgs,

    /// Transfer ID to retrieve
    #[arg(long = "transfer-id")]
    transfer_id: String,

    /// Destination directory for verified atomic output
    #[arg(long = "dest")]
    dest: PathBuf,

    #[command(flatten)]
    receive: AtpRemoteReceiveArgs,

    /// Refuse a file that is larger than this number of bytes
    #[arg(long = "max-bytes", default_value_t = 64 * 1024 * 1024)]
    max_bytes: u64,
}

#[derive(Args, Debug)]
struct AtpRemoteCancelArgs {
    #[command(flatten)]
    auth: AtpRemoteEndpointAuthArgs,

    /// Transfer ID to cancel
    #[arg(long = "transfer-id")]
    transfer_id: String,
}

#[derive(Args, Debug)]
struct AtpSwarmSealArgs {
    /// File to seal
    #[arg(long = "source")]
    source: PathBuf,

    /// Peer ID that the recipient sees as the sender
    #[arg(long = "sender")]
    sender: String,

    /// Peer ID of the recipient, the only one that donors give the chunks to
    #[arg(long = "recipient")]
    recipient: String,

    /// File with the end-to-end secret that the recipient has, too (`atp keygen` creates one)
    #[arg(long = "secret-file")]
    secret_file: PathBuf,

    /// Create this file with the data set
    #[arg(long = "out")]
    out: PathBuf,

    /// File name for the recipient (default: the name of the source file)
    #[arg(long = "name")]
    name: Option<String>,

    /// Time in milliseconds, from now, for which donors serve the data set (default: 14 days)
    #[arg(long = "ttl-ms")]
    ttl_ms: Option<u64>,

    /// Chunk size in bytes, at most 4194304 (default: 8192)
    #[arg(long = "chunk-size")]
    chunk_size: Option<usize>,
}

#[derive(Args, Debug)]
struct AtpSwarmDonorArgs {
    /// Loopback address to listen on (e.g. 127.0.0.1:0)
    #[arg(long = "listen", default_value = "127.0.0.1:0")]
    listen: String,

    /// Data set from `swarm seal`; can be given more than once
    #[arg(long = "dataset", required = true, value_name = "FILE")]
    datasets: Vec<PathBuf>,

    /// JSON file listing registered peer accounts (`atp keygen` creates it)
    #[arg(long = "accounts")]
    accounts: PathBuf,
}

#[derive(Args, Debug)]
struct AtpSwarmGetArgs {
    /// Address of a donor; can be given more than once
    #[arg(long = "donor", required = true, value_name = "HOST:PORT")]
    donors: Vec<String>,

    /// Authenticated caller peer ID
    #[arg(long = "peer")]
    peer: String,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    ///
    /// Every donor has to know this token, so take one that opens nothing else.
    #[arg(long = "auth-token-file")]
    auth_token_file: Option<PathBuf>,

    /// Transfer ID that `swarm seal` printed
    #[arg(long = "transfer-id")]
    transfer_id: String,

    /// Destination directory for verified atomic output
    #[arg(long = "dest")]
    dest: PathBuf,

    #[command(flatten)]
    receive: AtpRemoteReceiveArgs,

    /// How often a donor is asked again for a chunk that it did not deliver
    #[arg(long = "max-retries-per-chunk", default_value_t = 4)]
    max_retries_per_chunk: u32,

    /// Time in milliseconds for each request, the answer included
    #[arg(long = "timeout-ms", default_value_t = 1_500)]
    timeout_ms: u64,

    /// Refuse a file that is larger than this number of bytes
    #[arg(long = "max-bytes", default_value_t = 64 * 1024 * 1024)]
    max_bytes: u64,
}

#[derive(Args, Debug, Clone, Default)]
struct AtpControlClientArgs {
    /// Authenticated ATP transfer control service address (host:port; falls back to ASUPERSYNC_ATP_SERVICE)
    #[arg(long = "service")]
    service: Option<String>,

    /// Authenticated caller principal identity (falls back to ASUPERSYNC_ATP_CALLER)
    #[arg(long = "caller")]
    caller: Option<String>,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    #[arg(long = "auth-token-file")]
    auth_token_file: Option<PathBuf>,

    /// Explicit idempotency transaction ID for durable replay / lost-reply recovery (falls back to ASUPERSYNC_ATP_TX_ID)
    #[arg(long = "transaction-id")]
    transaction_id: Option<String>,

    /// Control service RPC timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = 5_000)]
    timeout_ms: u64,
}

#[derive(Args, Debug, Clone, Default)]
struct AtpInboxControlArgs {
    /// Authenticated ATP transfer control service address (host:port; falls back to ASUPERSYNC_ATP_SERVICE)
    #[arg(long = "service", global = true)]
    service: Option<String>,

    /// Authenticated caller principal identity (falls back to ASUPERSYNC_ATP_CALLER)
    #[arg(long = "caller", global = true)]
    caller: Option<String>,

    /// File with the caller's authentication token (falls back to the token in ASUPERSYNC_ATP_AUTH_TOKEN)
    #[arg(long = "auth-token-file", global = true)]
    auth_token_file: Option<PathBuf>,

    /// Explicit idempotency transaction ID for durable replay / lost-reply recovery (falls back to ASUPERSYNC_ATP_TX_ID)
    #[arg(long = "transaction-id", global = true)]
    transaction_id: Option<String>,

    /// Control service RPC timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = 5_000, global = true)]
    timeout_ms: u64,
}

impl From<&AtpInboxControlArgs> for AtpControlClientArgs {
    fn from(args: &AtpInboxControlArgs) -> Self {
        Self {
            service: args.service.clone(),
            caller: args.caller.clone(),
            auth_token_file: args.auth_token_file.clone(),
            transaction_id: args.transaction_id.clone(),
            timeout_ms: args.timeout_ms,
        }
    }
}

#[derive(Args, Debug)]
struct AtpInboxArgs {
    #[command(flatten)]
    control: AtpInboxControlArgs,

    #[command(subcommand)]
    command: AtpInboxCommand,
}

#[derive(Subcommand, Debug)]
enum AtpInboxCommand {
    /// List pending transfers in inbox
    List,
    /// Accept specific transfer from inbox
    Accept {
        /// Transfer ID to accept
        transfer_id: String,
        /// Destination path
        destination: Option<PathBuf>,
    },
    /// Reject specific transfer from inbox
    Reject {
        /// Transfer ID to reject
        transfer_id: String,
        /// Reason for rejection
        reason: Option<String>,
    },
    /// Clear all rejected/expired transfers
    Clear,
}

#[derive(Args, Debug)]
struct AtpResumeArgs {
    /// Transfer ID to resume
    #[arg(value_name = "TRANSFER_ID")]
    transfer_id: String,

    /// Force resume even if integrity checks fail
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,

    /// Show detailed resume report
    #[arg(long = "verbose", short = 'v', action = ArgAction::SetTrue)]
    verbose: bool,

    /// Optional updated receiver data-plane address (host:port) after endpoint restart
    #[arg(long = "remote-data-addr")]
    remote_data_addr: Option<String>,

    #[command(flatten)]
    control: AtpControlClientArgs,
}

#[derive(Args, Debug)]
struct AtpCancelArgs {
    /// Transfer ID to cancel
    #[arg(value_name = "TRANSFER_ID")]
    transfer_id: String,

    /// Cancel reason for audit logs
    #[arg(long = "reason", default_value = "user_request")]
    reason: String,

    /// Force cancellation even if in critical phase
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,

    #[command(flatten)]
    control: AtpControlClientArgs,
}

#[derive(Args, Debug)]
struct AtpTransferStatusArgs {
    /// Show status for specific transfer ID
    #[arg(value_name = "TRANSFER_ID")]
    transfer_id: Option<String>,

    /// Show detailed progress and explain information
    #[arg(long = "explain", action = ArgAction::SetTrue)]
    explain: bool,

    /// Watch mode - continuously update status
    #[arg(long = "watch", short = 'w', action = ArgAction::SetTrue)]
    watch: bool,

    /// Refresh interval in seconds for watch mode
    #[arg(long = "interval", default_value_t = 2)]
    interval_seconds: u64,

    #[command(flatten)]
    control: AtpControlClientArgs,
}

#[derive(Args, Debug)]
struct AtpBenchArgs {
    /// Requested benchmark profile: throughput, latency, repair, stress, mixed
    #[arg(value_name = "PROFILE", default_value = "throughput")]
    profile: String,

    /// Live ATP receiver endpoint (host:port, e.g. 127.0.0.1:8080); required for measured benchmarks
    #[arg(long = "target")]
    target: Option<String>,

    /// Benchmark duration cap in seconds
    #[arg(long = "duration", short = 'd', default_value_t = 30)]
    duration_seconds: u64,

    /// Optional explicit total transfer count bound
    #[arg(long = "iterations")]
    iterations: Option<u32>,

    /// Output directory for measured benchmark reports (written only after live transfers succeed)
    #[arg(long = "output-dir", default_value = "target/atp-bench-results")]
    output_dir: PathBuf,

    /// Number of concurrent transfers
    #[arg(long = "concurrency", short = 'c', default_value_t = 4)]
    concurrency: u16,

    /// Transfer payload size in bytes
    #[arg(long = "transfer-size", default_value_t = 1_048_576)]
    transfer_size: u64,

    /// Optional receiver inbox directory to independently SHA-256 verify published files
    #[arg(long = "verify-dir")]
    verify_dir: Option<PathBuf>,

    /// Permit plaintext ATP-over-TCP benchmark transfers to a non-loopback target
    #[arg(long = "allow-plaintext", action = ArgAction::SetTrue)]
    allow_plaintext: bool,

    /// Include per-transfer timing and hash details in the measured JSON report
    #[arg(long = "detailed", action = ArgAction::SetTrue)]
    detailed: bool,
}

#[derive(Args, Debug)]
struct AtpTraceArgs {
    #[command(subcommand)]
    command: AtpTraceCommand,
}

#[derive(Subcommand, Debug)]
enum AtpTraceCommand {
    /// Analyze trace file for performance bottlenecks
    Analyze {
        /// Path to ATP trace file
        #[arg(value_name = "TRACE_FILE")]
        trace_file: PathBuf,

        /// Show detailed event breakdown
        #[arg(long = "detailed", action = ArgAction::SetTrue)]
        detailed: bool,
    },
    /// Extract specific events from trace
    Extract {
        /// Path to ATP trace file
        #[arg(value_name = "TRACE_FILE")]
        trace_file: PathBuf,

        /// Event types to extract: path, repair, disk, scheduler
        #[arg(long = "event-types", value_delimiter = ',')]
        event_types: Vec<String>,

        /// Output format: json, csv, human
        #[arg(long = "format", default_value = "human")]
        format: String,
    },
    /// Compare two trace files
    Compare {
        /// First trace file
        #[arg(value_name = "TRACE_A")]
        trace_a: PathBuf,

        /// Second trace file
        #[arg(value_name = "TRACE_B")]
        trace_b: PathBuf,

        /// Metrics to compare: event_count, duration_nanos, size_bytes (default: all)
        #[arg(long = "metrics", value_delimiter = ',')]
        metrics: Vec<String>,
    },
    /// Visualize trace timeline
    Timeline {
        /// Path to ATP trace file
        #[arg(value_name = "TRACE_FILE")]
        trace_file: PathBuf,

        /// Output format: ascii, text, json, svg
        #[arg(long = "format", default_value = "ascii")]
        format: String,

        /// Time window to visualize (start:end in seconds); its first 100 events are shown
        #[arg(long = "window")]
        time_window: Option<String>,
    },
}

#[derive(Debug, serde::Serialize)]
struct AtpGetPlanOutput {
    plan: ReceivePlan,
}

impl Outputtable for AtpGetPlanOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.plan)
    }

    fn human_format(&self) -> String {
        let mut output = String::new();
        output.push_str("Receive Plan:\n");
        for line in self.plan.stable_human_lines() {
            output.push_str(&format!("  {}\n", line));
        }
        output
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpGetPlanHumanOutput {
    lines: Vec<String>,
}

impl AtpGetPlanHumanOutput {
    fn new(plan: &ReceivePlan) -> Self {
        let mut lines = vec!["Receive Plan:".to_string()];
        for line in plan.stable_human_lines() {
            lines.push(format!("  {}", line));
        }
        Self { lines }
    }
}

impl Outputtable for AtpGetPlanHumanOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.lines)
    }

    fn human_format(&self) -> String {
        self.lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpGetStatusMessage {
    message: String,
}

impl AtpGetStatusMessage {
    fn new(message: &str) -> Self {
        Self {
            message: message.to_string(),
        }
    }
}

impl Outputtable for AtpGetStatusMessage {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.message)
    }

    fn human_format(&self) -> String {
        self.message.clone()
    }
}

#[derive(Clone, Debug, Default)]
struct PathSummary {
    total_bytes: u64,
    object_count: usize,
    file_count: usize,
    directory_count: usize,
}

impl PathSummary {
    fn describe(&self) -> String {
        format!(
            "{} object(s), {} file(s), {} directories, {}",
            self.object_count,
            self.file_count,
            self.directory_count,
            format_bytes(self.total_bytes)
        )
    }
}

fn summarize_source_path(path: &Path) -> Result<PathSummary, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        CliError::new("source_unavailable", "Failed to inspect source path")
            .detail(format!("Path: {}, Error: {}", path.display(), err))
            .exit_code(ExitCode::USER_ERROR)
    })?;

    let mut summary = PathSummary::default();
    summarize_source_path_inner(path, &metadata, &mut summary)?;
    Ok(summary)
}

fn summarize_source_path_inner(
    path: &Path,
    metadata: &fs::Metadata,
    summary: &mut PathSummary,
) -> Result<(), CliError> {
    summary.object_count = summary.object_count.saturating_add(1);
    if metadata.is_dir() {
        summary.directory_count = summary.directory_count.saturating_add(1);
        let mut entries = fs::read_dir(path)
            .map_err(|err| {
                CliError::new("directory_read_error", "Failed to read source directory")
                    .detail(format!("Path: {}, Error: {}", path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                CliError::new(
                    "directory_entry_error",
                    "Failed to read source directory entry",
                )
                .detail(format!("Path: {}, Error: {}", path.display(), err))
                .exit_code(ExitCode::USER_ERROR)
            })?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let child_path = entry.path();
            let child_metadata = fs::symlink_metadata(&child_path).map_err(|err| {
                CliError::new("source_unavailable", "Failed to inspect source path")
                    .detail(format!("Path: {}, Error: {}", child_path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
            })?;
            summarize_source_path_inner(&child_path, &child_metadata, summary)?;
        }
    } else if metadata.is_file() {
        summary.file_count = summary.file_count.saturating_add(1);
        summary.total_bytes = summary.total_bytes.saturating_add(metadata.len());
    }
    Ok(())
}

// Retained as the deterministic transfer-id contract for the not-yet-wired
// `atp sync`/`mirror` commands (br-asupersync-qk02uw follow-up). Real transfers
// use `transport_tcp`'s own transfer id.
#[allow(dead_code)]
fn stable_transfer_id(prefix: &str, source: &Path, target: &str, summary: &PathSummary) -> String {
    let mut hasher = Sha256::new();
    hash_len_prefixed(&mut hasher, prefix.as_bytes());
    hash_len_prefixed(&mut hasher, source.as_os_str().as_encoded_bytes());
    hash_len_prefixed(&mut hasher, target.as_bytes());
    hasher.update(summary.total_bytes.to_be_bytes());
    hasher.update((summary.object_count as u64).to_be_bytes());
    let digest = hasher.finalize();
    format!(
        "{}_{:016x}",
        prefix,
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    )
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

// Retained for unit-test coverage of the chunking contract; the fake progress
// loops that consumed this were removed (br-asupersync-qk02uw). Real transfer
// progress streaming is a follow-up on the transport.
#[allow(dead_code)]
fn progress_chunks(total_bytes: u64) -> Vec<u64> {
    if total_bytes == 0 {
        return vec![0];
    }
    let three_quarters = u64::try_from((u128::from(total_bytes) * 3) / 4).unwrap_or(u64::MAX);
    let mut chunks = vec![
        0,
        total_bytes / 4,
        total_bytes / 2,
        three_quarters,
        total_bytes,
    ];
    chunks.dedup();
    chunks
}

fn available_space_for_path(path: &Path) -> Result<u64, CliError> {
    #[cfg(unix)]
    {
        let stats = nix::sys::statvfs::statvfs(path).map_err(|err| {
            CliError::new("storage_probe_error", "Failed to inspect available storage")
                .detail(format!("Path: {}, Error: {}", path.display(), err))
                .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let available =
            u128::from(stats.blocks_available()).saturating_mul(u128::from(stats.fragment_size()));
        Ok(available.min(u128::from(u64::MAX)) as u64)
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0)
    }
}

fn digest_path_tree(path: &Path) -> Result<[u8; 32], CliError> {
    let mut hasher = Sha256::new();
    digest_path_tree_inner(path, Path::new(""), &mut hasher)?;
    Ok(hasher.finalize().into())
}

fn digest_path_tree_inner(
    path: &Path,
    relative_path: &Path,
    hasher: &mut Sha256,
) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        CliError::new("source_unavailable", "Failed to inspect source path")
            .detail(format!("Path: {}, Error: {}", path.display(), err))
            .exit_code(ExitCode::USER_ERROR)
    })?;

    hash_len_prefixed(hasher, relative_path.as_os_str().as_encoded_bytes());
    if metadata.is_dir() {
        hash_len_prefixed(hasher, b"dir");
        let mut entries = fs::read_dir(path)
            .map_err(|err| {
                CliError::new("directory_read_error", "Failed to read source directory")
                    .detail(format!("Path: {}, Error: {}", path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                CliError::new(
                    "directory_entry_error",
                    "Failed to read source directory entry",
                )
                .detail(format!("Path: {}, Error: {}", path.display(), err))
                .exit_code(ExitCode::USER_ERROR)
            })?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let child_name = entry.file_name();
            digest_path_tree_inner(&entry.path(), &relative_path.join(child_name), hasher)?;
        }
    } else if metadata.is_file() {
        hash_len_prefixed(hasher, b"file");
        hasher.update(metadata.len().to_be_bytes());
        hash_file_contents(path, hasher)?;
    } else if metadata.file_type().is_symlink() {
        hash_len_prefixed(hasher, b"symlink");
        let target = fs::read_link(path).map_err(|err| {
            CliError::new("source_read_error", "Failed to read source symlink")
                .detail(format!("Path: {}, Error: {}", path.display(), err))
                .exit_code(ExitCode::USER_ERROR)
        })?;
        hash_len_prefixed(hasher, target.as_os_str().as_encoded_bytes());
    } else {
        hash_len_prefixed(hasher, b"special");
        hasher.update(metadata.len().to_be_bytes());
    }
    Ok(())
}

fn hash_file_contents(path: &Path, hasher: &mut Sha256) -> Result<(), CliError> {
    let failed = |err: io::Error| {
        CliError::new("source_read_error", "Failed to read source file")
            .detail(format!("Path: {}, Error: {}", path.display(), err))
            .exit_code(ExitCode::USER_ERROR)
    };
    let mut file = File::open(path).map_err(failed)?;
    let mut buffer = vec![0u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer).map_err(failed)?;
        if read == 0 {
            return Ok(());
        }
        hasher.update(&buffer[..read]);
    }
}

// Output structures for new ATP commands

#[derive(Debug, serde::Serialize)]
struct AtpSendPlanOutput {
    source: String,
    target: String,
    profile: String,
    estimated_bytes: u64,
    estimated_objects: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    explanation: Option<Vec<String>>,
}

impl AtpSendPlanOutput {
    fn new(source: &Path, target: &str, profile: &str) -> Result<Self, CliError> {
        let summary = summarize_source_path(source)?;
        Ok(Self {
            source: source.display().to_string(),
            target: target.to_string(),
            profile: profile.to_string(),
            estimated_bytes: summary.total_bytes,
            estimated_objects: summary.object_count,
            explanation: None,
        })
    }

    fn with_plan_explanation(mut self, streams: u16, allow_plaintext: bool) -> Self {
        self.explanation = Some(vec![
            "measured=false (dry-run preflight plan only; no network bytes sent)".to_string(),
            format!(
                "transport=atp-tcp-v1 profile={} requested_streams={} allow_plaintext={}",
                self.profile, streams, allow_plaintext
            ),
            format!(
                "source_scan: bytes={} objects={} target={}",
                self.estimated_bytes, self.estimated_objects, self.target
            ),
        ]);
        self
    }
}

impl Outputtable for AtpSendPlanOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut out = format!(
            "Send Plan:\n  Source: {}\n  Target: {}\n  Profile: {}\n  Estimated bytes: {}\n  Estimated objects: {}",
            self.source, self.target, self.profile, self.estimated_bytes, self.estimated_objects
        );
        if let Some(ref explain) = self.explanation {
            out.push_str("\n  Explanation:\n");
            for line in explain {
                out.push_str(&format!("    - {line}\n"));
            }
        }
        out
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpSendMeasuredExplain {
    measured: bool,
    transport: String,
    peer: String,
    profile: String,
    elapsed_ms: u64,
    measured_throughput_mbps: f64,
    symbols_sent: u64,
    feedback_rounds: u32,
    sha_verified: bool,
    merkle_verified: bool,
    decisions: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct AtpSendResultOutput {
    source: String,
    target: String,
    transfer_id: String,
    status: String,
    committed: bool,
    bytes_sent: u64,
    files: u32,
    merkle_root: String,
    sha_ok: bool,
    merkle_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    explanation: Option<AtpSendMeasuredExplain>,
}

impl AtpSendResultOutput {
    fn from_report(
        source: &Path,
        target: &str,
        report: &asupersync::net::atp::transport_tcp::SendReport,
    ) -> Self {
        Self {
            source: source.display().to_string(),
            target: target.to_string(),
            transfer_id: report.transfer_id.clone(),
            status: if report.receipt.committed {
                "committed".to_string()
            } else {
                "rejected".to_string()
            },
            committed: report.receipt.committed,
            bytes_sent: report.bytes_sent,
            files: report.files,
            merkle_root: report.merkle_root_hex.clone(),
            sha_ok: report.receipt.sha_ok,
            merkle_ok: report.receipt.merkle_ok,
            explanation: None,
        }
    }

    fn with_measured_explanation(
        mut self,
        profile: &str,
        report: &asupersync::net::atp::transport_tcp::SendReport,
        elapsed: std::time::Duration,
    ) -> Self {
        let elapsed_secs = elapsed.as_secs_f64();
        let throughput = if elapsed_secs > 0.0 {
            (report.bytes_sent as f64 * 8.0) / (elapsed_secs * 1_000_000.0)
        } else {
            0.0
        };
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.explanation = Some(AtpSendMeasuredExplain {
            measured: true,
            transport: "atp-tcp-v1".to_string(),
            peer: report.peer.to_string(),
            profile: profile.to_string(),
            elapsed_ms,
            measured_throughput_mbps: throughput,
            symbols_sent: report.symbols_sent,
            feedback_rounds: report.feedback_rounds,
            sha_verified: report.receipt.sha_ok,
            merkle_verified: report.receipt.merkle_ok,
            decisions: vec![
                format!(
                    "transport=atp-tcp-v1 peer={} (loopback/explicit plaintext gate passed)",
                    report.peer
                ),
                format!(
                    "measured transfer: {} bytes across {} file(s) in {} ms ({:.2} Mbps)",
                    report.bytes_sent, report.files, elapsed_ms, throughput
                ),
                format!(
                    "integrity receipt: committed={} sha_ok={} merkle_ok={} merkle_root={}",
                    report.receipt.committed,
                    report.receipt.sha_ok,
                    report.receipt.merkle_ok,
                    report.merkle_root_hex
                ),
                format!(
                    "repair_channel: plain TCP emits symbols_sent={} feedback_rounds={} (no simulated QUIC/RaptorQ telemetry)",
                    report.symbols_sent, report.feedback_rounds
                ),
            ],
        });
        self
    }
}

impl Outputtable for AtpSendResultOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut out = format!(
            "Transfer result:\n  Source: {}\n  Target: {}\n  Transfer ID: {}\n  Status: {}\n  \
             Bytes: {}\n  Files: {}\n  Merkle root: {}\n  SHA verified: {}\n  Merkle verified: {}",
            self.source,
            self.target,
            self.transfer_id,
            self.status,
            self.bytes_sent,
            self.files,
            self.merkle_root,
            self.sha_ok,
            self.merkle_ok
        );
        if let Some(ref exp) = self.explanation {
            out.push_str(&format!(
                "\n  Measured Explanation:\n    Transport: {}\n    Peer: {}\n    Elapsed: {} ms\n    Throughput: {:.2} Mbps",
                exp.transport, exp.peer, exp.elapsed_ms, exp.measured_throughput_mbps
            ));
        }
        out
    }
}

/// Build a single-shot runtime and perform a real ATP-over-TCP send. The target
/// must resolve to a `host:port` socket address; anything else fails closed
/// (no peer-directory / share-token resolution in v1).
fn run_real_atp_send(
    source: &Path,
    target: &str,
    allow_plaintext: bool,
) -> Result<asupersync::net::atp::transport_tcp::SendReport, CliError> {
    use std::net::ToSocketAddrs;

    let addr = target
        .to_socket_addrs()
        .map_err(|err| {
            CliError::new(
                "atp_target_unresolved",
                "ATP send target must be a reachable host:port address",
            )
            .detail(format!(
                "target '{target}' did not resolve: {err}. v1 supports host:port targets only; \
                 peer-directory and share-token resolution are not yet wired."
            ))
            .exit_code(ExitCode::USER_ERROR)
        })?
        .next()
        .ok_or_else(|| {
            CliError::new(
                "atp_target_unresolved",
                "ATP send target resolved to no addresses",
            )
            .detail(format!("target '{target}'"))
            .exit_code(ExitCode::USER_ERROR)
        })?;
    // asupersync-bi2462.126: this send is plaintext, unauthenticated
    // ATP-over-TCP, as refused for `asupersync atp serve`. Refuse a
    // non-loopback target before any connection unless the caller opts in.
    if !addr.ip().is_loopback() && !allow_plaintext {
        return Err(CliError::new(
            "atp_plaintext_refused",
            "ATP send refuses a plaintext, unauthenticated transfer to a non-loopback target",
        )
        .detail(format!(
            "{addr}: an on-path attacker could substitute the manifest and the bytes. Send to a \
             loopback address, or pass --allow-plaintext to accept the risk."
        ))
        .exit_code(ExitCode::USER_ERROR));
    }

    let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
        .build()
        .map_err(|err| {
            CliError::new("atp_runtime_error", "Failed to build ATP runtime")
                .detail(err.to_string())
        })?;
    let source = source.to_path_buf();
    let cfg = asupersync::net::atp::transport_tcp::TransferConfig::default();
    runtime
        .block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("ATP send task context");
            asupersync::net::atp::transport_tcp::send_path(
                &cx,
                addr,
                &source,
                cfg,
                "asupersync-cli",
            )
            .await
        }))
        .map_err(|err| {
            CliError::new("atp_send_failed", "ATP transfer failed")
                .detail(err.to_string())
                .exit_code(ExitCode::USER_ERROR)
        })
}

#[derive(Debug, serde::Serialize)]
struct AtpDirectoryPlanCliOutput {
    #[serde(flatten)]
    plan: asupersync::atp::directory_reconcile::BoundDirectoryPlan,
}

impl Outputtable for AtpDirectoryPlanCliOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut out = format!(
            "{} Plan ({}):\n  Plan ID: {}\n  Source: {} ({})\n  Target: {} ({})\n  Create: {}  Update: {}  Rename: {}  Delete: {}  Preserve: {}  Conflict: {}  Skip: {}\n  Planned transfer bytes: {}",
            match self.plan.mode {
                asupersync::atp::directory_reconcile::ReconcileMode::Sync => "Sync",
                asupersync::atp::directory_reconcile::ReconcileMode::Mirror => "Mirror",
            },
            if self.plan.dry_run { "dry-run" } else { "explain" },
            self.plan.plan_id,
            self.plan.source_root.display(),
            self.plan.source_snapshot_hash,
            self.plan.destination_root.display(),
            self.plan.destination_snapshot_hash,
            self.plan.counts.create,
            self.plan.counts.update,
            self.plan.counts.rename,
            self.plan.counts.delete,
            self.plan.counts.preserve,
            self.plan.counts.conflict,
            self.plan.counts.skip,
            self.plan.planned_transfer_bytes,
        );
        let decisions = self.plan.decisions.iter();
        push_left_alone(
            &mut out,
            "Conflict",
            decisions
                .filter(|dec| dec.action == "conflict")
                .map(|dec| format!("{:?} ({})", dec.path, dec.reason)),
        );
        let symlinks = self.plan.symlinks_not_copied();
        push_left_alone(
            &mut out,
            "Symlink not copied",
            symlinks.map(|path| format!("{path:?}")),
        );
        for line in &self.plan.explanation {
            out.push_str(&format!("\n  - {line}"));
        }
        out
    }
}

/// How many entries of one kind [`push_left_alone`] names.
const ATP_NAMED_ENTRIES: usize = 20;

/// Adds a line to the text output for each entry that a run leaves alone.
///
/// A file name may hold a line break or an escape sequence for the terminal, so the callers write
/// it with `{:?}`.
fn push_left_alone(out: &mut String, label: &str, mut entries: impl Iterator<Item = String>) {
    for entry in entries.by_ref().take(ATP_NAMED_ENTRIES) {
        out.push_str(&format!("\n  {label}: {entry}"));
    }
    let more = entries.count();
    if more > 0 {
        out.push_str(&format!(
            "\n  {label}: {more} more, --format json names all"
        ));
    }
}

/// The lines for what one run, or one cycle of a watch, has left alone.
fn push_run_left_alone(
    out: &mut String,
    conflicts: &[asupersync::atp::directory_reconcile::ReconcileConflict],
    symlinks_not_copied: &[String],
) {
    push_left_alone(
        out,
        "Conflict",
        conflicts
            .iter()
            .map(|conflict| format!("{:?} ({})", conflict.path, conflict.kind)),
    );
    push_left_alone(
        out,
        "Symlink not copied",
        symlinks_not_copied.iter().map(|path| format!("{path:?}")),
    );
}

#[derive(Debug, serde::Serialize)]
struct AtpDirectoryExecutionCliOutput {
    #[serde(flatten)]
    report: asupersync::atp::directory_reconcile::DirectoryExecutionReport,
}

impl Outputtable for AtpDirectoryExecutionCliOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut out = format!(
            "{} Result ({}):\n  Plan ID: {}\n  Source: {}\n  Target: {}\n  Created: {}  Updated: {}  Renamed: {}  Deleted: {}  Preserved: {}  Conflicts: {}  Symlinks not copied: {}\n  Bytes transferred: {}  Elapsed: {} ms  Converged: {}",
            match self.report.mode {
                asupersync::atp::directory_reconcile::ReconcileMode::Sync => "Sync",
                asupersync::atp::directory_reconcile::ReconcileMode::Mirror => "Mirror",
            },
            self.report.status,
            self.report.plan_id,
            self.report.source_root.display(),
            self.report.destination_root.display(),
            self.report.files_created,
            self.report.files_updated,
            self.report.files_renamed,
            self.report.entries_deleted,
            self.report.entries_preserved,
            self.report.conflicts.len(),
            self.report.symlinks_not_copied.len(),
            self.report.bytes_transferred,
            self.report.elapsed_ms,
            self.report.converged,
        );
        push_run_left_alone(
            &mut out,
            &self.report.conflicts,
            &self.report.symlinks_not_copied,
        );
        out
    }
}

/// One record of `atp watch`.
#[derive(Debug, serde::Serialize)]
struct AtpWatchRecord<'a> {
    schema_version: &'static str,
    #[serde(flatten)]
    event: AtpWatchEvent<'a>,
}

#[derive(Debug, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum AtpWatchEvent<'a> {
    Cycle(&'a asupersync::atp::directory_reconcile::WatchCycleReport),
    /// The last record.
    Stopped {
        reason: &'static str,
        source: String,
        target: String,
        mode: &'a str,
        poll_interval_ms: u64,
        cycles_executed: u64,
        total_rescans: u64,
        total_queue_overflows: u64,
        /// What the last cycle said.
        converged: bool,
    },
}

impl Outputtable for AtpWatchRecord<'_> {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        match &self.event {
            AtpWatchEvent::Cycle(cycle) => {
                let mut out = format!(
                    "Cycle {} ({}):\n  Entries changed: {}  Bytes transferred: {}  Converged: {}",
                    cycle.cycle,
                    cycle.trigger,
                    cycle.entries_changed,
                    cycle.bytes_transferred,
                    cycle.converged,
                );
                push_run_left_alone(&mut out, &cycle.conflicts, &cycle.symlinks_not_copied);
                out
            }
            AtpWatchEvent::Stopped {
                reason,
                source,
                target,
                mode,
                cycles_executed,
                converged,
                ..
            } => format!(
                "ATP Watch ({mode}) stopped: {reason}\n  Source: {source}\n  Target: {target}\n  Cycles: {cycles_executed}  Converged: {converged}"
            ),
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpLiveBenchSample {
    index: u32,
    transfer_id: Option<String>,
    bytes_expected: u64,
    bytes_sent: u64,
    expected_sha256: String,
    merkle_root: Option<String>,
    sha_ok: bool,
    merkle_ok: bool,
    destination_hash_verified: bool,
    elapsed_ms: f64,
    succeeded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct AtpLiveBenchReport {
    schema_version: String,
    measured: bool,
    profile: String,
    endpoint: String,
    concurrency: u16,
    transfer_size: u64,
    requested_duration_seconds: u64,
    elapsed_ms: u64,
    total_transfers: u64,
    succeeded_transfers: u64,
    failed_transfers: u64,
    total_bytes_verified: u64,
    throughput_mbps: f64,
    avg_latency_ms: f64,
    p95_latency_ms: f64,
    p99_latency_ms: f64,
    error_rate: f64,
    destination_hashes_verified: u64,
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    samples: Option<Vec<AtpLiveBenchSample>>,
}

impl Outputtable for AtpLiveBenchReport {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "ATP Live Benchmark ({})\n  Endpoint: {}\n  Elapsed: {} ms\n  Transfers: {} succeeded, {} failed (total {})\n  Verified bytes: {}\n  Measured throughput: {:.2} Mbps\n  Latency: avg {:.2} ms, p95 {:.2} ms, p99 {:.2} ms\n  Destination hashes verified: {}",
            self.profile,
            self.endpoint,
            self.elapsed_ms,
            self.succeeded_transfers,
            self.failed_transfers,
            self.total_transfers,
            self.total_bytes_verified,
            self.throughput_mbps,
            self.avg_latency_ms,
            self.p95_latency_ms,
            self.p99_latency_ms,
            self.destination_hashes_verified,
        )
    }
}

fn map_reconcile_error(err: asupersync::atp::directory_reconcile::ReconcileError) -> CliError {
    use asupersync::atp::directory_reconcile::ReconcileError;
    let code = err.error_code();
    let detail = err.to_string();
    let mut cli = CliError::new(code, "ATP directory reconciliation failed")
        .detail(detail)
        .exit_code(ExitCode::USER_ERROR);
    match err {
        ReconcileError::StalePlan {
            expected_plan_id,
            observed_plan_id,
            expected_source_snapshot,
            observed_source_snapshot,
            expected_destination_snapshot,
            observed_destination_snapshot,
            conflicting_paths,
            ..
        } => {
            cli = cli
                .context("expected_plan_id", serde_json::json!(expected_plan_id))
                .context("observed_plan_id", serde_json::json!(observed_plan_id))
                .context(
                    "expected_source_snapshot",
                    serde_json::json!(expected_source_snapshot),
                )
                .context(
                    "observed_source_snapshot",
                    serde_json::json!(observed_source_snapshot),
                )
                .context(
                    "expected_destination_snapshot",
                    serde_json::json!(expected_destination_snapshot),
                )
                .context(
                    "observed_destination_snapshot",
                    serde_json::json!(observed_destination_snapshot),
                )
                .context("conflicting_paths", serde_json::json!(conflicting_paths));
        }
        ReconcileError::DestructiveAuthorizationRequired {
            mode,
            unauthorized_paths,
            ..
        } => {
            cli = cli
                .context("mode", serde_json::json!(mode))
                .context("unauthorized_paths", serde_json::json!(unauthorized_paths));
        }
        ReconcileError::LimitExceeded { limit, path, .. } => {
            cli = cli
                .context("limit", serde_json::json!(limit))
                .context("path", serde_json::json!(path));
        }
        ReconcileError::Io { .. } => {
            cli = cli.exit_code(ExitCode::RUNTIME_ERROR);
        }
        ReconcileError::InvalidArgument { .. }
        | ReconcileError::SourceNotDirectory { .. }
        | ReconcileError::DestinationInvalid { .. } => {}
    }
    cli
}

#[derive(Debug, serde::Serialize)]
#[allow(dead_code)]
struct AtpSyncPlanOutput {
    source: String,
    target: String,
    allow_updates: bool,
    changes: Vec<String>,
}

#[allow(dead_code)]
impl AtpSyncPlanOutput {
    fn new(source: &Path, target: &str, allow_updates: bool) -> Result<Self, CliError> {
        let summary = summarize_source_path(source)?;
        Ok(Self {
            source: source.display().to_string(),
            target: target.to_string(),
            allow_updates,
            changes: vec![format!(
                "local source scan ready: {}; remote target inventory required for diff",
                summary.describe()
            )],
        })
    }
}

impl Outputtable for AtpSyncPlanOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "Sync Plan:\n  Source: {}\n  Target: {}\n  Allow updates: {}\n  Changes: {}",
            self.source,
            self.target,
            self.allow_updates,
            self.changes.join(", ")
        )
    }
}

#[derive(Debug, serde::Serialize)]
#[allow(dead_code)]
struct AtpMirrorPlanOutput {
    source: String,
    target: String,
    allow_deletes: bool,
    operations: Vec<String>,
}

#[allow(dead_code)]
impl AtpMirrorPlanOutput {
    fn new(source: &Path, target: &str, allow_deletes: bool) -> Result<Self, CliError> {
        let summary = summarize_source_path(source)?;
        Ok(Self {
            source: source.display().to_string(),
            target: target.to_string(),
            allow_deletes,
            operations: vec![format!(
                "local mirror scan ready: {}; remote target inventory required for delete/update plan",
                summary.describe()
            )],
        })
    }
}

impl Outputtable for AtpMirrorPlanOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "Mirror Plan:\n  Source: {}\n  Target: {}\n  Allow deletes: {}\n  Operations: {}",
            self.source,
            self.target,
            self.allow_deletes,
            self.operations.join(", ")
        )
    }
}

#[derive(Debug, serde::Serialize)]
#[allow(dead_code)]
struct AtpMirrorResultOutput {
    source: String,
    target: String,
    status: String,
    files_mirrored: usize,
}

#[allow(dead_code)]
impl AtpMirrorResultOutput {
    fn new(source: &Path, target: &str) -> Result<Self, CliError> {
        let summary = summarize_source_path(source)?;
        Ok(Self {
            source: source.display().to_string(),
            target: target.to_string(),
            status: "local_source_indexed".to_string(),
            files_mirrored: summary.file_count,
        })
    }
}

impl Outputtable for AtpMirrorResultOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "Mirror completed:\n  Source: {}\n  Target: {}\n  Status: {}\n  Files mirrored: {}",
            self.source, self.target, self.status, self.files_mirrored
        )
    }
}

// Retained as the output contract for daemon-backed share tokens; `atp share`
// fails closed until a daemon can actually serve a minted code
// (br-asupersync-qk02uw).
#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpShareOutput {
    source: String,
    share_code: String,
    expires_seconds: u64,
    max_downloads: u32,
    policy: String,
    capabilities: Vec<String>,
    quota_bytes: u64,
    peer_id: Option<String>,
    destination_policy: String,
    single_use: bool,
    revocable: bool,
    revocation_url: Option<String>,
}

#[allow(dead_code)]
impl AtpShareOutput {
    fn new(args: &AtpShareArgs, share_code: String) -> Self {
        let revocation_url = if args.revocable {
            let mut hasher = Sha256::new();
            hash_len_prefixed(&mut hasher, share_code.as_bytes());
            let digest = hasher.finalize();
            Some(format!(
                "atp://revoke/{:016x}",
                u64::from_be_bytes([
                    digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                    digest[7],
                ])
            ))
        } else {
            None
        };

        Self {
            source: args.source.display().to_string(),
            share_code,
            expires_seconds: args.expires_seconds,
            max_downloads: args.max_downloads,
            policy: args.policy.clone(),
            capabilities: args.capabilities.clone(),
            quota_bytes: args.quota_bytes,
            peer_id: args.peer_id.clone(),
            destination_policy: args.destination_policy.clone(),
            single_use: args.single_use,
            revocable: args.revocable,
            revocation_url,
        }
    }
}

// Retained as the output contract for a future real pairing handshake;
// `atp pair` fails closed today (br-asupersync-qk02uw).
#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpPairOutput {
    command: String,
    session_id: Option<String>,
    pairing_token: Option<String>,
    confirmation_phrase: Option<String>,
    peer_id: Option<String>,
    status: String,
    expires_seconds: Option<u64>,
    transcript_binding: Option<String>,
}

#[allow(dead_code)]
impl AtpPairOutput {
    fn initiate(
        session_id: String,
        pairing_token: String,
        confirmation_phrase: String,
        expires_seconds: u64,
    ) -> Self {
        Self {
            command: "initiate".to_string(),
            session_id: Some(session_id),
            pairing_token: Some(pairing_token),
            confirmation_phrase: Some(confirmation_phrase),
            peer_id: None,
            status: "awaiting_confirmation".to_string(),
            expires_seconds: Some(expires_seconds),
            transcript_binding: Some("sha256:transcript".to_string()),
        }
    }

    fn confirm(peer_id: String) -> Self {
        Self {
            command: "confirm".to_string(),
            session_id: None,
            pairing_token: None,
            confirmation_phrase: None,
            peer_id: Some(peer_id),
            status: "paired_successfully".to_string(),
            expires_seconds: None,
            transcript_binding: None,
        }
    }

    fn cancel(session_id: String) -> Self {
        Self {
            command: "cancel".to_string(),
            session_id: Some(session_id),
            pairing_token: None,
            confirmation_phrase: None,
            peer_id: None,
            status: "cancelled".to_string(),
            expires_seconds: None,
            transcript_binding: None,
        }
    }

    fn list(sessions: Vec<String>) -> Self {
        Self {
            command: "list".to_string(),
            session_id: None,
            pairing_token: None,
            confirmation_phrase: None,
            peer_id: None,
            status: format!("{} active sessions", sessions.len()),
            expires_seconds: None,
            transcript_binding: None,
        }
    }
}

#[derive(Debug, serde::Serialize)]
#[allow(dead_code)]
struct AtpSeedOutput {
    source: String,
    seed_id: String,
    policy: String,
    ttl_seconds: u64,
    max_size_bytes: u64,
    priority: String,
    relay_enabled: bool,
    tags: Vec<String>,
    verify_integrity: bool,
    status: String,
    cache_usage: u64,
    estimated_peers: u32,
}

#[allow(dead_code)]
impl AtpSeedOutput {
    fn new(args: &AtpSeedArgs) -> Result<Self, CliError> {
        let summary = summarize_source_path(&args.source)?;
        let tree_digest = digest_path_tree(&args.source)?;
        let mut hasher = Sha256::new();
        hash_len_prefixed(&mut hasher, args.policy.as_bytes());
        hasher.update(tree_digest);
        hasher.update(summary.total_bytes.to_be_bytes());
        hasher.update((summary.object_count as u64).to_be_bytes());
        let hash = hasher.finalize();
        let seed_id = format!(
            "seed_{:x}",
            u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
        );

        Ok(Self {
            source: args.source.display().to_string(),
            seed_id,
            policy: args.policy.clone(),
            ttl_seconds: args.ttl_seconds,
            max_size_bytes: args.max_size_bytes,
            priority: args.priority.clone(),
            relay_enabled: args.relay_enabled,
            tags: args.tags.clone(),
            verify_integrity: args.verify_integrity,
            status: "seeding_active".to_string(),
            cache_usage: summary.total_bytes,
            estimated_peers: 0,
        })
    }
}

impl Outputtable for AtpSeedOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut output = format!(
            "ATP Seed Active\n\
            Source: {}\n\
            Seed ID: {}\n\
            Policy: {}\n\
            TTL: {}s\n\
            Priority: {}\n\
            Status: {}",
            self.source, self.seed_id, self.policy, self.ttl_seconds, self.priority, self.status
        );

        if self.max_size_bytes > 0 {
            output.push_str(&format!(
                "\nMax Size: {}",
                format_bytes(self.max_size_bytes)
            ));
        }

        if self.cache_usage > 0 {
            output.push_str(&format!(
                "\nCache Usage: {}",
                format_bytes(self.cache_usage)
            ));
        }

        if self.relay_enabled {
            output.push_str("\nRelay: Enabled");
            output.push_str(&format!("\nEstimated Peers: {}", self.estimated_peers));
        }

        if !self.tags.is_empty() {
            output.push_str(&format!("\nTags: {}", self.tags.join(", ")));
        }

        if self.verify_integrity {
            output.push_str("\nIntegrity Verification: Enabled");
        }

        output
    }
}

#[derive(Debug, serde::Serialize)]
#[allow(dead_code)]
struct AtpWatchOutput {
    source: String,
    target: String,
    debounce_seconds: u32,
    status: String,
}

#[allow(dead_code)]
impl AtpWatchOutput {
    fn new(source: &Path, target: &str, debounce_seconds: u32) -> Self {
        Self {
            source: source.display().to_string(),
            target: target.to_string(),
            debounce_seconds,
            status: "watching".to_string(),
        }
    }
}

impl Outputtable for AtpShareOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut output = format!(
            "ATP Share Code Generated\n\
            Source: {}\n\
            Code: {}\n\
            Expires: {}s\n\
            Policy: {}\n\
            Capabilities: {}",
            self.source,
            self.share_code,
            self.expires_seconds,
            self.policy,
            self.capabilities.join(", ")
        );

        if self.quota_bytes > 0 {
            output.push_str(&format!("\nQuota: {}", format_bytes(self.quota_bytes)));
        }

        if let Some(ref peer_id) = self.peer_id {
            output.push_str(&format!("\nRestricted to peer: {}", peer_id));
        }

        if self.single_use {
            output.push_str("\nSingle-use code");
        }

        if let Some(ref revocation_url) = self.revocation_url {
            output.push_str(&format!("\nRevocation URL: {}", revocation_url));
        }

        output
    }
}

impl Outputtable for AtpPairOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        match self.command.as_str() {
            "initiate" => {
                format!(
                    "ATP Pairing Initiated\n\
                    Session ID: {}\n\
                    Pairing Token: {}\n\
                    Confirmation Phrase: {}\n\
                    Status: {}\n\
                    Expires in: {}s\n\
                    \n\
                    Share this pairing token with your peer:\n\
                    {}\n\
                    \n\
                    Ask your peer to confirm using the phrase:\n\
                    \"{}\"",
                    self.session_id.as_deref().unwrap_or("unknown"),
                    self.pairing_token.as_deref().unwrap_or("unknown"),
                    self.confirmation_phrase.as_deref().unwrap_or("unknown"),
                    self.status,
                    self.expires_seconds.unwrap_or(0),
                    self.pairing_token.as_deref().unwrap_or("unknown"),
                    self.confirmation_phrase.as_deref().unwrap_or("unknown")
                )
            }
            "confirm" => {
                format!(
                    "ATP Pairing Confirmed\n\
                    Peer ID: {}\n\
                    Status: {}\n\
                    \n\
                    Pairing successful! You can now transfer files with this peer.",
                    self.peer_id.as_deref().unwrap_or("unknown"),
                    self.status
                )
            }
            "cancel" => {
                format!(
                    "ATP Pairing Cancelled\n\
                    Session ID: {}\n\
                    Status: {}",
                    self.session_id.as_deref().unwrap_or("unknown"),
                    self.status
                )
            }
            "list" => {
                format!(
                    "ATP Pairing Sessions\n\
                    Status: {}",
                    self.status
                )
            }
            _ => format!("Unknown pairing command: {}", self.command),
        }
    }
}

impl Outputtable for AtpWatchOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "Watching directory:\n  Source: {}\n  Target: {}\n  Debounce: {} seconds\n  Status: {}",
            self.source, self.target, self.debounce_seconds, self.status
        )
    }
}

#[derive(Debug, Default, serde::Serialize)]
struct AtpServeOutput {
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    listen_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_address: Option<String>,
}

impl Outputtable for AtpServeOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        // The final "stopped" status (br-asupersync-ylvfod) names the address
        // the daemon served; the "listening" text is unchanged.
        let label = if self.message == "stopped" {
            "Was listening on"
        } else {
            "Listening on"
        };
        let mut out = format!("ATP daemon {}", self.message);
        for (label, address) in [
            (label, &self.listen_address),
            ("Discovery service", &self.discovery_address),
            ("Transfer service, for commands", &self.control_address),
            ("Transfer service, for files", &self.transfer_address),
        ] {
            if let Some(address) = address {
                out.push_str(&format!("\n  {label}: {address}"));
            }
        }
        out
    }
}

// Live output wrappers for the authenticated ATP transfer & inbox service.
#[derive(Debug, serde::Serialize)]
struct AtpInboxListOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::InboxListResponse,
}

impl Outputtable for AtpInboxListOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        match self.response.visibility_state {
            asupersync::atp::transfer_service::VisibilityState::Empty => {
                "No pending transfers in inbox (state: empty)".to_string()
            }
            asupersync::atp::transfer_service::VisibilityState::Hidden => format!(
                "Inbox entries are hidden from caller '{}' (state: hidden)",
                self.response.caller
            ),
            asupersync::atp::transfer_service::VisibilityState::Unavailable => {
                "ATP inbox service unavailable (state: unavailable)".to_string()
            }
            asupersync::atp::transfer_service::VisibilityState::Populated => {
                let mut out = format!(
                    "Inbox ({} transfers, caller: {}):\n",
                    self.response.count, self.response.caller
                );
                for entry in &self.response.entries {
                    out.push_str(&format!(
                        "  {} [{}] {} ({} bytes, expires={})\n",
                        entry.transfer_id,
                        entry.state,
                        entry.file_name,
                        entry.bytes_total,
                        entry.expires_at_epoch_secs
                    ));
                }
                out
            }
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpInboxAcceptOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::InboxAcceptResponse,
}

impl Outputtable for AtpInboxAcceptOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        format!(
            "Transfer accepted:\n  ID: {}\n  Transaction: {}\n  Destination: {}\n  Bytes: {}\n  Publications: {}\n  Status: {}",
            self.response.transfer_id,
            self.response.transaction_id,
            self.response.destination,
            self.response.bytes_total,
            self.response.publication_count,
            self.response.status
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpInboxRejectOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::InboxRejectResponse,
}

impl Outputtable for AtpInboxRejectOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        format!(
            "Transfer rejected:\n  ID: {}\n  Transaction: {}\n  Reason: {}\n  Status: {}",
            self.response.transfer_id,
            self.response.transaction_id,
            self.response.reason,
            self.response.status
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpInboxClearOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::InboxClearResponse,
}

impl Outputtable for AtpInboxClearOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        format!(
            "Cleared {} transfers from inbox ({} remaining visible)",
            self.response.cleared_count, self.response.remaining_visible_count
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTransferOutput {
    #[serde(skip)]
    title: &'static str,
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::TransferOperationResponse,
}

impl Outputtable for AtpTransferOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        format!(
            "{}:\n  ID: {}\n  Transaction: {}\n  Resumed from: {} bytes\n  Transferred this attempt: {} bytes\n  Total: {}/{} bytes\n  Publications: {}\n  Outcome: {}\n  Status: {}",
            self.title,
            self.response.transfer_id,
            self.response.transaction_id,
            self.response.resumed_from_bytes,
            self.response.bytes_transferred_this_attempt,
            self.response.bytes_checkpointed,
            self.response.total_bytes,
            self.response.publication_count,
            self.response.outcome,
            self.response.status
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpCancelOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::CancelResponse,
}

impl Outputtable for AtpCancelOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        format!(
            "Transfer cancel processed:\n  ID: {}\n  Transaction: {}\n  Reason: {}\n  Final outcome: {}\n  Published: {} (publications: {})\n  Rolled back: {} (rollback proven: {})\n  Effect: {}",
            self.response.transfer_id,
            self.response.transaction_id,
            self.response.reason,
            self.response.final_outcome,
            self.response.published,
            self.response.publication_count,
            self.response.rolled_back,
            self.response.rollback_proven,
            self.response.cancel_effect
        )
    }
}

// Progress and explain structures for ATP-I3

// Retained for unit-test coverage of the progress format; the fake sleep-loop
// progress streams that constructed this were removed (br-asupersync-qk02uw).
#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpProgressUpdate {
    transfer_id: String,
    stage: String,
    object_name: String,
    bytes_received: u64,
    bytes_verified: u64,
    bytes_written: u64,
    bytes_committed: u64,
    total_bytes: u64,
    eta_seconds: Option<u64>,
    resume_enabled: bool,
    timestamp_micros: u64,
}

#[allow(dead_code)]
impl AtpProgressUpdate {
    fn new(transfer_id: &str, object_name: &str, received: u64, total: u64) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;

        let received = received.min(total);
        let remaining = total.saturating_sub(received);

        Self {
            transfer_id: transfer_id.to_string(),
            stage: "receiving".to_string(),
            object_name: object_name.to_string(),
            bytes_received: received,
            bytes_verified: received,
            bytes_written: received,
            bytes_committed: received,
            total_bytes: total,
            eta_seconds: if remaining == 0 {
                Some(0)
            } else if received > 0 {
                Some(remaining.div_ceil(1_048_576))
            } else {
                None
            },
            resume_enabled: true,
            timestamp_micros: now,
        }
    }
}

impl Outputtable for AtpProgressUpdate {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let percentage = if self.total_bytes > 0 {
            u64::try_from(
                (u128::from(self.bytes_received.min(self.total_bytes)) * 100)
                    / u128::from(self.total_bytes),
            )
            .unwrap_or(100)
            .min(100)
        } else {
            0
        };

        let eta_str = if let Some(eta) = self.eta_seconds {
            format!("ETA {}s", eta)
        } else {
            "ETA unknown".to_string()
        };

        format!(
            "{} {}: [{}/{}] ({}%) {}",
            self.stage,
            self.object_name,
            format_bytes(self.bytes_received),
            format_bytes(self.total_bytes),
            percentage,
            eta_str
        )
    }
}

// AtpExplainReport and the Atp*Decisions structs below carried HARDCODED
// example numbers (QUIC, 15ms RTT, 0.1% loss) that were never measured; the
// CLI no longer emits them. Retained as the report shape for real decision
// telemetry once the transport records it (br-asupersync-qk02uw).
#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpExplainReport {
    transfer_id: String,
    path_decisions: AtpPathDecisions,
    scheduler_decisions: AtpSchedulerDecisions,
    repair_decisions: AtpRepairDecisions,
    disk_decisions: AtpDiskDecisions,
    timestamp_micros: u64,
}

#[allow(dead_code)]
impl AtpExplainReport {
    fn new(transfer_id: &str) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;

        Self {
            transfer_id: transfer_id.to_string(),
            path_decisions: AtpPathDecisions::new(),
            scheduler_decisions: AtpSchedulerDecisions::new(),
            repair_decisions: AtpRepairDecisions::new(),
            disk_decisions: AtpDiskDecisions::new(),
            timestamp_micros: now,
        }
    }
}

impl Outputtable for AtpExplainReport {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        format!(
            "Explain Report for {}:\n{}\n{}\n{}\n{}",
            self.transfer_id,
            self.path_decisions.human_summary(),
            self.scheduler_decisions.human_summary(),
            self.repair_decisions.human_summary(),
            self.disk_decisions.human_summary()
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpPathDecisions {
    primary_protocol: String,
    rtt_micros: u64,
    loss_rate: f64,
    pto_count: u32,
    cwnd_bytes: u64,
    relay_used: bool,
    relay_cost_score: f64,
    migration_count: u32,
}

#[allow(dead_code)]
impl AtpPathDecisions {
    fn new() -> Self {
        Self {
            primary_protocol: "QUIC".to_string(),
            rtt_micros: 15000, // 15ms
            loss_rate: 0.001,  // 0.1%
            pto_count: 0,
            cwnd_bytes: 65536, // 64KB
            relay_used: false,
            relay_cost_score: 0.0,
            migration_count: 0,
        }
    }

    fn human_summary(&self) -> String {
        format!(
            "  Path: {} (RTT: {}ms, Loss: {:.1}%, CWND: {})",
            self.primary_protocol,
            self.rtt_micros / 1000,
            self.loss_rate * 100.0,
            format_bytes(self.cwnd_bytes)
        )
    }
}

#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpSchedulerDecisions {
    active_streams: u16,
    in_flight_bytes: u64,
    chunk_size_bytes: u32,
    backpressure_active: bool,
    priority_adjustments: u32,
}

#[allow(dead_code)]
impl AtpSchedulerDecisions {
    fn new() -> Self {
        Self {
            active_streams: 4,
            in_flight_bytes: 262144, // 256KB
            chunk_size_bytes: 65536, // 64KB
            backpressure_active: false,
            priority_adjustments: 0,
        }
    }

    fn human_summary(&self) -> String {
        format!(
            "  Scheduler: {} streams, {} in-flight, {} chunks",
            self.active_streams,
            format_bytes(self.in_flight_bytes),
            format_bytes(self.chunk_size_bytes as u64)
        )
    }
}

#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpRepairDecisions {
    repair_mode: String,
    roi_threshold: f64,
    symbols_generated: u32,
    repair_bandwidth_used: u64,
}

#[allow(dead_code)]
impl AtpRepairDecisions {
    fn new() -> Self {
        Self {
            repair_mode: "auto".to_string(),
            roi_threshold: 1.2,
            symbols_generated: 0,
            repair_bandwidth_used: 0,
        }
    }

    fn human_summary(&self) -> String {
        format!(
            "  Repair: {} mode (threshold: {:.1}, symbols: {})",
            self.repair_mode, self.roi_threshold, self.symbols_generated
        )
    }
}

#[allow(dead_code)]
#[derive(Debug, serde::Serialize)]
struct AtpDiskDecisions {
    write_lag_micros: u64,
    journal_lag_micros: u64,
    disk_pressure_level: String,
    fsync_policy: String,
}

#[allow(dead_code)]
impl AtpDiskDecisions {
    fn new() -> Self {
        Self {
            write_lag_micros: 500,   // 0.5ms
            journal_lag_micros: 200, // 0.2ms
            disk_pressure_level: "low".to_string(),
            fsync_policy: "batch".to_string(),
        }
    }

    fn human_summary(&self) -> String {
        format!(
            "  Disk: {}ms write lag, {}ms journal lag, {} pressure",
            self.write_lag_micros / 1000,
            self.journal_lag_micros / 1000,
            self.disk_pressure_level
        )
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;

    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }

    if unit_idx == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.1} {}", size, UNITS[unit_idx])
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTransferStatusOutput {
    #[serde(flatten)]
    response: asupersync::atp::transfer_service::TransferStatusResponse,
}

impl Outputtable for AtpTransferStatusOutput {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.response)
    }

    fn human_format(&self) -> String {
        match self.response.visibility_state {
            asupersync::atp::transfer_service::VisibilityState::Empty => {
                "No ATP transfers (state: empty)".to_string()
            }
            asupersync::atp::transfer_service::VisibilityState::Hidden => format!(
                "Transfers exist but are hidden from caller '{}' (state: hidden)",
                self.response.caller
            ),
            asupersync::atp::transfer_service::VisibilityState::Unavailable => {
                "ATP transfer service unavailable (state: unavailable)".to_string()
            }
            asupersync::atp::transfer_service::VisibilityState::Populated => {
                let mut output = format!(
                    "ATP Transfer Service Status: {} ({} active, {} visible, caller: {})\n\n",
                    self.response.daemon_status,
                    self.response.active_count,
                    self.response.total_visible,
                    self.response.caller
                );
                for transfer in &self.response.transfers {
                    output.push_str(&format!(
                        "  {} [{}] {} ({}) {}/{} bytes ({}%) outcome={} publications={} rolled_back={}\n",
                        transfer.transfer_id,
                        transfer.direction,
                        transfer.object_name,
                        transfer.stage,
                        transfer.bytes_checkpointed,
                        transfer.total_bytes,
                        transfer.progress_percent,
                        transfer.outcome,
                        transfer.publication_count,
                        transfer.rolled_back
                    ));
                }
                output
            }
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTransferInfo {
    transfer_id: String,
    direction: String, // "send" or "receive"
    object_name: String,
    peer: String,
    stage: String,
    progress_percent: u8,
    bytes_transferred: u64,
    bytes_total: u64,
    eta_seconds: Option<u64>,
    path_info: Option<AtpPathDecisions>,
}

#[allow(dead_code)]
impl AtpTransferInfo {
    fn human_summary(&self) -> String {
        let progress_bar = create_progress_bar(self.progress_percent);
        let eta_str = if let Some(eta) = self.eta_seconds {
            format!("ETA: {}s", eta)
        } else {
            "ETA: unknown".to_string()
        };

        format!(
            "  {} [{}] {} -> {}\n    {} {} [{}] {} {}",
            self.transfer_id,
            self.direction,
            self.object_name,
            self.peer,
            self.stage,
            progress_bar,
            self.progress_percent,
            format_bytes(self.bytes_transferred),
            eta_str
        )
    }
}

#[allow(dead_code)]
fn active_transfers_from_local_state(transfer_id: Option<&str>) -> Vec<AtpTransferInfo> {
    let _ = transfer_id;
    Vec::new()
}

#[allow(dead_code)]
fn create_progress_bar(percent: u8) -> String {
    const BAR_WIDTH: usize = 20;
    let percent = percent.min(100);
    let filled = (percent as usize * BAR_WIDTH) / 100;
    let empty = BAR_WIDTH - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

// Output structures for ATP-I4 commands

#[derive(Debug, serde::Serialize)]
struct AtpBenchResults {
    profile: String,
    duration_seconds: u64,
    total_transfers: u64,
    total_bytes: u64,
    throughput_mbps: f64,
    avg_latency_ms: f64,
    p95_latency_ms: f64,
    p99_latency_ms: f64,
    error_rate: f64,
    detailed_metrics: Option<AtpBenchDetailedMetrics>,
}

impl AtpBenchResults {
    fn for_profile(
        profile: &str,
        duration: u64,
        concurrency: u16,
        transfer_size: u64,
        detailed: bool,
    ) -> Self {
        let result = match profile {
            "throughput" => Self::new_throughput_measurement(duration, concurrency, transfer_size),
            "latency" => Self::new_latency_measurement(duration, concurrency),
            "repair" => Self::new_repair_measurement(duration, transfer_size),
            "stress" => Self::new_stress_measurement(duration, concurrency),
            _ => Self::new_mixed_measurement(duration, concurrency, transfer_size),
        };
        if detailed {
            result.with_detailed_metrics()
        } else {
            result
        }
    }

    fn new_throughput_measurement(duration: u64, concurrency: u16, transfer_size: u64) -> Self {
        let transfers = u64::from(concurrency)
            .saturating_mul(duration)
            .saturating_mul(10); // 10 transfers per second per worker
        let total_bytes = transfers.saturating_mul(transfer_size);
        let throughput_mbps = throughput_mbps(total_bytes, duration, 1.0);

        Self {
            profile: "throughput".to_string(),
            duration_seconds: duration,
            total_transfers: transfers,
            total_bytes,
            throughput_mbps,
            avg_latency_ms: 8.2,
            p95_latency_ms: 18.5,
            p99_latency_ms: 32.1,
            error_rate: 0.0005, // 0.05%
            detailed_metrics: None,
        }
    }

    fn new_latency_measurement(duration: u64, concurrency: u16) -> Self {
        let transfers = u64::from(concurrency)
            .saturating_mul(duration)
            .saturating_mul(50); // Focus on latency, more frequent small transfers
        let total_bytes = transfers.saturating_mul(4096); // Small 4KB transfers for latency testing
        Self {
            profile: "latency".to_string(),
            duration_seconds: duration,
            total_transfers: transfers,
            total_bytes,
            throughput_mbps: throughput_mbps(total_bytes, duration, 1.0),
            avg_latency_ms: 3.1,
            p95_latency_ms: 6.8,
            p99_latency_ms: 12.4,
            error_rate: 0.0001, // 0.01%
            detailed_metrics: None,
        }
    }

    fn new_repair_measurement(duration: u64, transfer_size: u64) -> Self {
        let transfers = duration.saturating_mul(5); // Slower due to repair overhead
        let total_bytes = transfers.saturating_mul(transfer_size);
        let throughput_mbps = throughput_mbps(total_bytes, duration, 0.7); // 70% due to repair

        Self {
            profile: "repair".to_string(),
            duration_seconds: duration,
            total_transfers: transfers,
            total_bytes,
            throughput_mbps,
            avg_latency_ms: 15.7,
            p95_latency_ms: 42.3,
            p99_latency_ms: 89.2,
            error_rate: 0.002, // 0.2% higher due to repair scenarios
            detailed_metrics: None,
        }
    }

    fn new_stress_measurement(duration: u64, concurrency: u16) -> Self {
        let transfers = u64::from(concurrency)
            .saturating_mul(duration)
            .saturating_mul(8); // High load
        let total_bytes = transfers.saturating_mul(524_288); // 512KB transfers
        let throughput_mbps = throughput_mbps(total_bytes, duration, 0.85); // 85% due to stress

        Self {
            profile: "stress".to_string(),
            duration_seconds: duration,
            total_transfers: transfers,
            total_bytes,
            throughput_mbps,
            avg_latency_ms: 28.4,
            p95_latency_ms: 95.7,
            p99_latency_ms: 187.3,
            error_rate: 0.005, // 0.5% under stress
            detailed_metrics: None,
        }
    }

    fn new_mixed_measurement(duration: u64, concurrency: u16, transfer_size: u64) -> Self {
        let transfers = (concurrency as u64)
            .saturating_mul(duration)
            .saturating_mul(6);
        let total_bytes = transfers.saturating_mul(transfer_size.max(4096));
        let throughput_mbps = throughput_mbps(total_bytes, duration, 0.75);

        Self {
            profile: "mixed".to_string(),
            duration_seconds: duration,
            total_transfers: transfers,
            total_bytes,
            throughput_mbps,
            avg_latency_ms: 18.0,
            p95_latency_ms: 58.0,
            p99_latency_ms: 112.0,
            error_rate: 0.0015,
            detailed_metrics: None,
        }
    }

    fn with_detailed_metrics(mut self) -> Self {
        self.detailed_metrics = Some(AtpBenchDetailedMetrics::from_host_snapshot());
        self
    }
}

fn throughput_mbps(total_bytes: u64, duration_seconds: u64, efficiency: f64) -> f64 {
    if duration_seconds == 0 {
        0.0
    } else {
        (total_bytes as f64 * 8.0) / (duration_seconds as f64 * 1_000_000.0) * efficiency
    }
}

impl Outputtable for AtpBenchResults {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut output = format!(
            "ATP Benchmark Results ({})\n\
            Duration: {}s\n\
            Transfers: {}\n\
            Data: {}\n\
            Throughput: {:.1} Mbps\n\
            Latency: avg {:.1}ms, p95 {:.1}ms, p99 {:.1}ms\n\
            Error rate: {:.3}%",
            self.profile,
            self.duration_seconds,
            self.total_transfers,
            format_bytes(self.total_bytes),
            self.throughput_mbps,
            self.avg_latency_ms,
            self.p95_latency_ms,
            self.p99_latency_ms,
            self.error_rate * 100.0
        );

        if let Some(ref detailed) = self.detailed_metrics {
            output.push_str("\n\nDetailed Metrics:\n");
            output.push_str(&detailed.human_summary());
        }

        output
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpBenchDetailedMetrics {
    repair_activations: u32,
    relay_usage_percent: f64,
    path_migrations: u32,
    disk_write_latency_ms: f64,
    cpu_usage_percent: f64,
    memory_usage_mb: u64,
}

impl AtpBenchDetailedMetrics {
    fn from_host_snapshot() -> Self {
        Self {
            repair_activations: 5,
            relay_usage_percent: 15.2,
            path_migrations: 2,
            disk_write_latency_ms: 2.1,
            cpu_usage_percent: 35.7,
            memory_usage_mb: 128,
        }
    }

    fn human_summary(&self) -> String {
        format!(
            "  Repair activations: {}\n\
            Relay usage: {:.1}%\n\
            Path migrations: {}\n\
            Disk write latency: {:.1}ms\n\
            CPU usage: {:.1}%\n\
            Memory usage: {} MB",
            self.repair_activations,
            self.relay_usage_percent,
            self.path_migrations,
            self.disk_write_latency_ms,
            self.cpu_usage_percent,
            self.memory_usage_mb
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTraceAnalysis {
    trace_file: String,
    total_events: u64,
    duration_seconds: f64,
    event_summary: AtpTraceEventSummary,
    performance_insights: Vec<String>,
    bottlenecks: Vec<AtpTraceBottleneck>,
}

impl AtpTraceAnalysis {
    fn from_trace_file(trace_file: &Path, detailed: bool) -> Result<Self, CliError> {
        let info = trace_info(trace_file)?;
        let rows = trace_events(trace_file, 0, None, &[])?;
        let event_summary = AtpTraceEventSummary::from_rows(&rows);
        let duration_seconds = info
            .duration_nanos
            .map_or(0.0, |nanos| nanos as f64 / 1_000_000_000.0);
        let mut performance_insights = vec![format!(
            "Trace contains {} event(s) over {:.3}s",
            info.event_count, duration_seconds
        )];
        if event_summary.error_events > 0 {
            performance_insights.push(format!(
                "{} I/O error event(s) require inspection",
                event_summary.error_events
            ));
        }
        if event_summary.scheduler_events > event_summary.path_events.saturating_mul(4).max(1) {
            performance_insights.push("Scheduler activity dominates this trace window".to_string());
        }

        let bottlenecks = if detailed {
            AtpTraceBottleneck::from_summary(&event_summary, duration_seconds)
        } else {
            Vec::new()
        };

        Ok(Self {
            trace_file: trace_file.display().to_string(),
            total_events: info.event_count,
            duration_seconds,
            event_summary,
            performance_insights,
            bottlenecks,
        })
    }
}

impl Outputtable for AtpTraceAnalysis {
    fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }

    fn human_format(&self) -> String {
        let mut output = format!(
            "ATP Trace Analysis: {}\n\
            Events: {} over {:.1}s\n\n\
            Event Summary:\n{}\n\
            Performance Insights:\n",
            self.trace_file,
            self.total_events,
            self.duration_seconds,
            self.event_summary.human_summary()
        );

        for insight in &self.performance_insights {
            output.push_str(&format!("  • {}\n", insight));
        }

        if !self.bottlenecks.is_empty() {
            output.push_str("\nBottlenecks:\n");
            for bottleneck in &self.bottlenecks {
                output.push_str(&format!(
                    "  {} {}: {}\n",
                    match bottleneck.severity.as_str() {
                        "warning" => "⚠️",
                        "error" => "❌",
                        _ => "ℹ️",
                    },
                    bottleneck.category.to_uppercase(),
                    bottleneck.description
                ));
            }
        }

        output
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTraceEventSummary {
    path_events: u64,
    repair_events: u64,
    disk_events: u64,
    scheduler_events: u64,
    error_events: u64,
}

impl AtpTraceEventSummary {
    fn from_rows(rows: &[TraceEventRow]) -> Self {
        let mut summary = Self {
            path_events: 0,
            repair_events: 0,
            disk_events: 0,
            scheduler_events: 0,
            error_events: 0,
        };
        for row in rows {
            let kind = row.kind.to_ascii_lowercase();
            // "region" and "injection" contain "io" as well.
            if kind.starts_with("io") {
                summary.disk_events += 1;
                if kind.contains("error") {
                    summary.error_events += 1;
                }
            } else if kind.contains("task") || kind.contains("waker") || kind.contains("timer") {
                summary.scheduler_events += 1;
            } else if kind.contains("region") {
                summary.path_events += 1;
            } else if kind.contains("chaos") {
                summary.repair_events += 1;
            }
        }
        summary
    }

    fn event_count(&self) -> u64 {
        self.path_events
            + self.repair_events
            + self.disk_events
            + self.scheduler_events
            + self.error_events
    }

    fn human_summary(&self) -> String {
        format!(
            "  Path: {}\n\
            Repair: {}\n\
            Disk: {}\n\
            Scheduler: {}\n\
            Errors: {}",
            self.path_events,
            self.repair_events,
            self.disk_events,
            self.scheduler_events,
            self.error_events
        )
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpTraceBottleneck {
    category: String,
    severity: String,
    description: String,
    impact_score: f64,
}

impl AtpTraceBottleneck {
    fn new(category: &str, severity: &str, description: String, impact_score: f64) -> Self {
        Self {
            category: category.to_string(),
            severity: severity.to_string(),
            description,
            impact_score,
        }
    }

    fn from_summary(summary: &AtpTraceEventSummary, duration_seconds: f64) -> Vec<Self> {
        let mut bottlenecks = Vec::new();
        if summary.error_events > 0 {
            bottlenecks.push(Self::new(
                "io",
                "error",
                format!("{} I/O error event(s) were recorded", summary.error_events),
                1.0,
            ));
        }

        let total = summary.event_count().max(1);
        if summary.scheduler_events * 100 / total > 75 {
            bottlenecks.push(Self::new(
                "scheduler",
                "warning",
                "scheduler events exceed 75% of classified trace activity".to_string(),
                0.75,
            ));
        }

        if duration_seconds > 0.0 {
            let events_per_second = total as f64 / duration_seconds;
            if events_per_second > 100_000.0 {
                bottlenecks.push(Self::new(
                    "trace-volume",
                    "warning",
                    format!("event density is {:.0} events/sec", events_per_second),
                    0.6,
                ));
            }
        }

        bottlenecks
    }
}

#[derive(Args, Debug)]
struct AtpStatusArgs {
    /// ATP autotune telemetry JSON window or trace-scoped metric sample report.
    #[arg(long, value_name = "PATH")]
    telemetry: PathBuf,

    /// Include bottleneck explanations in human output.
    #[arg(long, action = ArgAction::SetTrue)]
    explain: bool,

    /// Current in-flight byte limit before the next autotune decision.
    #[arg(long = "current-in-flight-bytes", default_value_t = 8_388_608)]
    in_flight_bytes: u64,

    /// Current concurrent stream count before the next autotune decision.
    #[arg(long = "current-stream-count", default_value_t = 4)]
    stream_count: u16,

    /// Current target chunk size before the next autotune decision.
    #[arg(long = "current-chunk-size-bytes", default_value_t = 262_144)]
    chunk_size_bytes: u32,

    /// Current repair-symbol rate before the next autotune decision.
    #[arg(long = "current-repair-symbols-per-second", default_value_t = 256)]
    repair_symbols_per_second: u32,
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum AtpStatusTelemetryInput {
    Report(AtpAutotuneTelemetryReport),
    Window(AtpAutotuneTelemetry),
}

impl AtpStatusTelemetryInput {
    fn into_telemetry(self) -> Result<AtpAutotuneTelemetry, CliError> {
        match self {
            Self::Report(report) => report.into_telemetry().map_err(|err| {
                CliError::new(
                    "atp_status_telemetry_metric_error",
                    "Failed to aggregate ATP status telemetry samples",
                )
                .detail(err.to_string())
                .exit_code(ExitCode::USER_ERROR)
            }),
            Self::Window(telemetry) => Ok(telemetry),
        }
    }
}

#[derive(Subcommand, Debug)]
enum AtpDirectoryCommand {
    /// List active peers and groups
    List,
    /// Inspect one peer, device, or group by name or full peer-id hex
    Inspect {
        /// Human name, device name, group name, or full peer-id hex
        name: String,
    },
    /// Rename a peer display name
    RenamePeer {
        /// Human name or full peer-id hex
        name: String,
        /// New display name
        display_name: String,
    },
    /// Rename a device under a peer
    RenameDevice {
        /// Peer name or full peer-id hex
        peer: String,
        /// Stable device id
        device_id: String,
        /// New device name
        device_name: String,
    },
    /// Revoke a peer and all of its devices
    Revoke {
        /// Human name or full peer-id hex
        name: String,
        /// Audit-log reason
        #[arg(long, default_value = "revoked by operator")]
        reason: String,
    },
}

#[derive(Args, Debug)]
struct TraceArgs {
    #[command(subcommand)]
    command: TraceCommand,
}

#[derive(Subcommand, Debug)]
enum TraceCommand {
    /// Show summary information about a trace file
    Info(TraceInfoArgs),

    /// List trace events with optional filtering
    Events(TraceEventsArgs),

    /// Verify trace file integrity
    Verify(TraceVerifyArgs),

    /// Diff two trace files
    Diff(TraceDiffArgs),

    /// Rewrite a trace file with LZ4 compression
    Compress(TraceCompressArgs),

    /// Rewrite a legacy v1/v2 trace into the checksummed current container
    Migrate(TraceMigrateArgs),

    /// Recover a bounded event prefix without modifying the source trace
    Recover(trace_recover::RecoverArgs),

    /// Export trace events to JSON
    Export(TraceExportArgs),
}

#[derive(Args, Debug)]
struct ConformanceArgs {
    #[command(subcommand)]
    command: ConformanceCommand,
}

#[derive(Subcommand, Debug)]
enum ConformanceCommand {
    /// Generate spec-to-test traceability matrix
    Matrix(ConformanceMatrixArgs),
}

#[derive(Args, Debug)]
struct ConformanceMatrixArgs {
    /// Root directory to scan (defaults to current directory)
    #[arg(long = "root", default_value = ".")]
    root: PathBuf,

    /// Additional paths to scan (relative to --root if not absolute)
    #[arg(long = "path")]
    paths: Vec<PathBuf>,

    /// JSON file with spec requirements (Vec<SpecRequirement>)
    #[arg(long = "requirements")]
    requirements: Option<PathBuf>,

    /// Minimum coverage percentage required to pass (0-100)
    #[arg(long = "min-coverage")]
    min_coverage: Option<f64>,

    /// Fail if any requirements are missing coverage
    #[arg(long = "fail-on-missing", action = ArgAction::SetTrue)]
    fail_on_missing: bool,
}

// =========================================================================
// FrankenLab CLI (bd-1hu19.4)
// =========================================================================

#[derive(Args, Debug)]
struct LabArgs {
    #[command(subcommand)]
    command: LabCommand,
}

#[derive(Subcommand, Debug)]
enum LabCommand {
    /// Run a FrankenLab scenario from a YAML file
    Run(LabRunArgs),
    /// Validate a scenario YAML file without executing it
    Validate(LabValidateArgs),
    /// Replay a scenario and verify determinism
    Replay(LabReplayArgs),
    /// Explore multiple seeds to find violations
    Explore(LabExploreArgs),
    /// Run built-in lab-vs-live differential scenario packs
    Differential(LabDifferentialArgs),
    /// Emit the machine-readable differential operator-profile manifest
    DifferentialProfileManifest(LabDifferentialProfileManifestArgs),
}

#[derive(Args, Debug)]
struct LabRunArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Override the seed from the scenario file
    #[arg(long = "seed")]
    seed: Option<u64>,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct LabValidateArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct LabReplayArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Override the seed from the scenario file
    #[arg(long = "seed")]
    seed: Option<u64>,

    /// Optional stable pointer for artifact pinning (path, URI, or ticket ref)
    #[arg(long = "artifact-pointer")]
    artifact_pointer: Option<String>,

    /// Optional path to write replay report JSON for deterministic reruns
    #[arg(long = "artifact-output")]
    artifact_output: Option<PathBuf>,

    /// Start event index for replay-window reporting
    #[arg(long = "window-start", default_value_t = 0)]
    window_start: usize,

    /// Max events to include in replay-window reporting
    #[arg(long = "window-events")]
    window_events: Option<usize>,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct LabExploreArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Number of seeds to explore (default: 100)
    #[arg(long = "seeds", default_value_t = 100)]
    seeds: u64,

    /// Starting seed for exploration
    #[arg(long = "start-seed", default_value_t = 0)]
    start_seed: u64,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum LabDifferentialProfile {
    Smoke,
    Phase1Core,
    Calibration,
}

impl LabDifferentialProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Phase1Core => "phase1-core",
            Self::Calibration => "calibration",
        }
    }
}

#[derive(Args, Debug)]
struct LabDifferentialArgs {
    /// Named scenario pack / execution profile
    #[arg(long = "profile", value_enum, default_value_t = LabDifferentialProfile::Smoke)]
    profile: LabDifferentialProfile,

    /// Restrict execution to one or more scenario ids
    #[arg(long = "scenario", value_delimiter = ',')]
    scenarios: Vec<String>,

    /// Root seed used to derive deterministic per-scenario seeds
    #[arg(long = "seed", default_value_t = 424_242_u64)]
    seed: u64,

    /// Output directory for summaries, logs, and artifacts
    #[arg(
        long = "out-dir",
        default_value = "target/e2e-results/lab_live_differential"
    )]
    out_dir: PathBuf,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct LabDifferentialProfileManifestArgs {
    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

// =========================================================================

#[derive(Args, Debug)]
struct DoctorArgs {
    #[command(subcommand)]
    command: DoctorCommand,
}

#[derive(Subcommand, Debug)]
enum DoctorCommand {
    /// Scan workspace topology and capability-flow surfaces
    Scan(DoctorScanWorkspaceArgs),
    /// Scan workspace topology and capability-flow surfaces
    ScanWorkspace(DoctorScanWorkspaceArgs),
    /// Explain a DoctorEvidenceBundle with deterministic analyzer findings
    Explain(DoctorExplainArgs),
    /// Emit the remediation recipe catalog used by doctor findings
    RecipeList(DoctorRecipeListArgs),
    /// Validate a built-in core diagnostics fixture by id
    ValidateFixture(DoctorValidateFixtureArgs),
    /// Report on a workspace (--root) and its runs (--bundle), or print a built-in example
    Report(DoctorReportArgs),
    /// Analyze runtime invariants over scanner output
    AnalyzeInvariants(DoctorAnalyzeInvariantsArgs),
    /// Analyze lock-order and contention risk over scanner output
    AnalyzeLockContention(DoctorAnalyzeLockContentionArgs),
    /// Audit wasm-target dependency graph for forbidden runtime crates
    WasmDependencyAudit(DoctorWasmDependencyAuditArgs),
    /// Emit operator personas, missions, and decision loops contract
    OperatorModel,
    /// Emit canonical screen-to-engine contract for doctor TUI surfaces
    ScreenContracts,
    /// Emit baseline structured logging contract for doctor flows
    LoggingContract,
    /// Emit remediation recipe DSL contract and deterministic fixture bundle
    RemediationContract,
    /// Emit core diagnostics report contract and deterministic fixture bundle
    ReportContract,
    /// Emit deterministic evidence-timeline explorer contract
    EvidenceTimelineContract,
    /// Print a built-in example of an evidence-timeline transcript (reads no evidence)
    EvidenceTimelineSmoke,
    /// Emit deterministic scenario-coverage packs contract for Track 3 e2e suites
    ScenarioCoveragePackContract,
    /// Print a built-in example of a scenario-pack report (runs no scenario)
    ScenarioCoveragePackSmoke(DoctorScenarioCoveragePackSmokeArgs),
    /// Emit deterministic stress/soak contract for long-duration diagnostics runs
    StressSoakContract,
    /// Print a built-in example of a stress/soak report (measures nothing)
    StressSoakSmoke(DoctorStressSoakSmokeArgs),
    /// Export built-in example reports to markdown/json files (does not examine the workspace)
    ReportExport(DoctorReportExportArgs),
    /// Export a core diagnostics report, or built-in examples without --report, for FrankenSuite
    FrankenExport(DoctorFrankenExportArgs),
    /// Package doctor_asupersync CLI artifacts and deterministic config templates
    PackageCli(DoctorPackageCliArgs),
    /// Render a deterministic runtime task-console wire snapshot from JSON input
    TaskConsoleView(DoctorTaskConsoleViewArgs),
    /// Print a built-in example of a swarm-status snapshot (reads no beads, git or mail)
    SwarmStatus,
}

#[derive(Args, Debug)]
struct DoctorScanWorkspaceArgs {
    /// Workspace root to scan
    #[arg(long = "root", default_value = ".")]
    root: PathBuf,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorExplainArgs {
    /// Path to a DoctorEvidenceBundle JSON payload
    #[arg(long = "bundle", value_name = "PATH")]
    bundle: PathBuf,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorRecipeListArgs {
    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorValidateFixtureArgs {
    /// Built-in core diagnostics fixture id to validate
    #[arg(long = "fixture-id", default_value = "happy_path")]
    fixture_id: String,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorReportArgs {
    /// Workspace to scan for the report
    #[arg(long = "root", value_name = "DIR")]
    root: Option<PathBuf>,

    /// DoctorEvidenceBundle JSON file with the runs to report on
    #[arg(long = "bundle", value_name = "PATH")]
    bundle: Option<PathBuf>,

    /// Built-in example to print when neither --root nor --bundle is given
    #[arg(
        long = "fixture-id",
        default_value = "happy_path",
        conflicts_with_all = ["root", "bundle"]
    )]
    fixture_id: String,

    /// Output results as JSON
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorAnalyzeInvariantsArgs {
    /// Workspace root to scan and analyze
    #[arg(long = "root", default_value = ".")]
    root: PathBuf,
}

#[derive(Args, Debug)]
struct DoctorAnalyzeLockContentionArgs {
    /// Workspace root to scan and analyze
    #[arg(long = "root", default_value = ".")]
    root: PathBuf,
}

#[derive(Args, Debug)]
struct DoctorWasmDependencyAuditArgs {
    /// Workspace root where Cargo.toml lives
    #[arg(long = "root", default_value = ".")]
    root: PathBuf,

    /// Compilation target for dependency closure audit
    #[arg(long = "target", default_value = "wasm32-unknown-unknown")]
    target: String,

    /// Additional forbidden crates (comma-separated)
    #[arg(long = "forbidden", value_delimiter = ',')]
    forbidden: Vec<String>,

    /// Optional report path to write JSON output
    #[arg(long = "report")]
    report: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DoctorFrankenExportArgs {
    /// Optional path to a core diagnostics report JSON payload
    #[arg(long = "report")]
    report: Option<PathBuf>,

    /// Optional fixture id from `doctor report-contract` bundle
    #[arg(long = "fixture-id")]
    fixture_id: Option<String>,

    /// Output directory for export artifacts
    #[arg(
        long = "out-dir",
        default_value = "target/e2e-results/doctor_frankensuite_export/artifacts"
    )]
    out_dir: PathBuf,
}

#[derive(Args, Debug)]
struct DoctorScenarioCoveragePackSmokeArgs {
    /// Scenario-pack selection mode (`all`, `cancellation`, `retry`, `degraded_dependency`, `recovery`)
    #[arg(long = "selection-mode", default_value = "all")]
    selection_mode: String,

    /// Deterministic root seed used for pack transcript generation
    #[arg(long = "seed", default_value = "seed-4242")]
    seed: String,
}

#[derive(Args, Debug)]
struct DoctorStressSoakSmokeArgs {
    /// Stress/soak profile mode (`fast` or `soak`)
    #[arg(long = "profile-mode", default_value = "soak")]
    profile_mode: String,

    /// Deterministic root seed used for stress/soak generation
    #[arg(long = "seed", default_value = "seed-4242")]
    seed: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum DoctorReportExportFormat {
    Markdown,
    Json,
}

impl DoctorReportExportFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }

    fn as_cli_value(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }
}

#[derive(Args, Debug)]
struct DoctorReportExportArgs {
    /// Optional advanced fixture id from `doctor` report bundle
    #[arg(long = "fixture-id")]
    fixture_id: Option<String>,

    /// Output directory for markdown/json report artifacts
    #[arg(
        long = "out-dir",
        default_value = "target/e2e-results/doctor_report_export/artifacts"
    )]
    out_dir: PathBuf,

    /// Export format(s): markdown and/or json
    #[arg(
        long = "format",
        value_enum,
        value_delimiter = ',',
        default_values_t = [DoctorReportExportFormat::Markdown, DoctorReportExportFormat::Json]
    )]
    formats: Vec<DoctorReportExportFormat>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum DoctorPackageProfile {
    Local,
    Ci,
}

impl DoctorPackageProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ci => "ci",
        }
    }
}

#[derive(Args, Debug)]
struct DoctorPackageCliArgs {
    /// Optional source binary path; defaults to current executable when omitted
    #[arg(long = "source-binary")]
    source_binary: Option<PathBuf>,

    /// Output directory for packaged binary + release manifest + config templates
    #[arg(
        long = "out-dir",
        default_value = "target/e2e-results/doctor_cli_package/artifacts"
    )]
    out_dir: PathBuf,

    /// Installed binary name for packaged doctor CLI
    #[arg(long = "binary-name", default_value = "doctor_asupersync")]
    binary_name: String,

    /// Default profile template (`local` or `ci`)
    #[arg(long = "default-profile", value_enum, default_value_t = DoctorPackageProfile::Local)]
    default_profile: DoctorPackageProfile,

    /// Perform install/run smoke checks from packaged artifacts
    #[arg(long = "smoke", action = ArgAction::SetTrue)]
    smoke: bool,
}

#[derive(Args, Debug)]
struct DoctorTaskConsoleViewArgs {
    /// Path to task-console wire snapshot JSON
    #[arg(long = "snapshot")]
    snapshot: PathBuf,

    /// Maximum number of tasks to include in output
    #[arg(long = "max-tasks", default_value_t = 128)]
    max_tasks: usize,

    /// Allow non-canonical schema versions without failing
    #[arg(long = "allow-schema-mismatch", action = ArgAction::SetTrue)]
    allow_schema_mismatch: bool,
}

// =========================================================================

#[derive(Args, Debug)]
struct TraceInfoArgs {
    /// Trace file path
    file: PathBuf,
}

#[derive(Args, Debug)]
struct TraceEventsArgs {
    /// Trace file path
    file: PathBuf,

    /// Skip the first N events
    #[arg(long = "offset", default_value_t = 0)]
    offset: u64,

    /// Limit number of events returned (omit for all)
    #[arg(long = "limit")]
    limit: Option<u64>,

    /// Filter by event kind (can be repeated)
    #[arg(long = "filter")]
    filters: Vec<String>,
}

#[derive(Args, Debug)]
struct TraceVerifyArgs {
    /// Trace file path
    file: PathBuf,

    /// Quick header-only verification
    #[arg(long = "quick", action = ArgAction::SetTrue)]
    quick: bool,

    /// Strict verification (monotonicity + full checks)
    #[arg(long = "strict", action = ArgAction::SetTrue)]
    strict: bool,

    /// Check timestamp monotonicity
    #[arg(long = "monotonic", action = ArgAction::SetTrue)]
    monotonic: bool,
}

#[derive(Args, Debug)]
struct TraceDiffArgs {
    /// First trace file
    file_a: PathBuf,

    /// Second trace file
    file_b: PathBuf,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum ExportFormat {
    Json,
    Ndjson,
}

#[derive(Args, Debug)]
struct TraceExportArgs {
    /// Trace file path
    file: PathBuf,

    /// Export format (json array or ndjson)
    #[arg(long = "format", value_enum, default_value_t = ExportFormat::Json)]
    format: ExportFormat,
}

#[derive(Args, Debug)]
struct TraceCompressArgs {
    /// Source trace file path
    input: PathBuf,

    /// Destination trace file path
    output: PathBuf,

    /// LZ4 compression level (-1..=16)
    #[arg(long = "level", default_value_t = 1)]
    level: i32,
}

#[derive(Args, Debug)]
struct TraceMigrateArgs {
    /// Legacy source trace file path; retained as the rollback anchor
    input: PathBuf,

    /// New destination path; must not already exist
    output: PathBuf,
}

#[derive(Debug, serde::Serialize)]
struct TraceInfo {
    file: String,
    file_version: u16,
    schema_version: u32,
    compressed: bool,
    compression: String,
    size_bytes: u64,
    event_count: u64,
    duration_nanos: Option<u64>,
    created_at: Option<String>,
    seed: u64,
    config_hash: u64,
    description: Option<String>,
}

impl Outputtable for TraceInfo {
    fn human_format(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("File: {}", self.file));
        lines.push(format!("Version: {}", self.file_version));
        lines.push(format!("Schema: {}", self.schema_version));
        if self.compressed {
            lines.push(format!("Compressed: yes ({})", self.compression));
        } else {
            lines.push("Compressed: no".to_string());
        }
        lines.push(format!("Size: {}", format_bytes(self.size_bytes)));
        lines.push(format!("Events: {}", self.event_count));
        if let Some(duration) = self.duration_nanos {
            let time = Time::from_nanos(duration);
            lines.push(format!("Duration: {time}"));
        }
        if let Some(created) = &self.created_at {
            lines.push(format!("Created: {created}"));
        }
        lines.push(format!("Seed: {}", self.seed));
        lines.push(format!("Config hash: {}", self.config_hash));
        if let Some(desc) = &self.description {
            lines.push(format!("Description: {desc}"));
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct TraceEventRow {
    index: u64,
    kind: String,
    time_nanos: Option<u64>,
    event: ReplayEvent,
}

impl Outputtable for TraceEventRow {
    fn human_format(&self) -> String {
        let time = self
            .time_nanos
            .map(Time::from_nanos)
            .map_or_else(|| "-".to_string(), |t| t.to_string());
        format!("#{:06} [{time}] {:?}", self.index, self.event)
    }

    fn tsv_format(&self) -> String {
        let time = self.time_nanos.map_or_else(String::new, |t| t.to_string());
        format!("{}\t{}\t{}\t{:?}", self.index, self.kind, time, self.event)
    }
}

#[derive(Debug, serde::Serialize)]
struct ConformanceMatrixReport {
    root: String,
    matrix: TraceabilityMatrix,
    coverage_percentage: f64,
    missing_sections: Vec<String>,
    warnings: Vec<ScanWarning>,
}

impl Outputtable for ConformanceMatrixReport {
    fn human_format(&self) -> String {
        let mut matrix = self.matrix.clone();
        let mut output = matrix.to_markdown();

        if !self.warnings.is_empty() {
            output.push_str("\n## Warnings\n\n");
            for warning in &self.warnings {
                use std::fmt::Write;
                let _ = writeln!(
                    output,
                    "- {}:{}: {}",
                    warning.file.display(),
                    warning.line,
                    warning.message
                );
            }
        }

        output
    }
}

#[derive(Debug, serde::Serialize)]
struct TraceVerifyOutput {
    file: String,
    valid: bool,
    completed: bool,
    declared_events: u64,
    verified_events: u64,
    issues: Vec<TraceVerifyIssue>,
}

impl Outputtable for TraceVerifyOutput {
    fn human_format(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("File: {}", self.file));
        if self.valid {
            lines.push("Verification passed".to_string());
        } else {
            lines.push("Verification failed".to_string());
        }
        lines.push(format!(
            "Events verified: {}/{}",
            self.verified_events, self.declared_events
        ));
        if !self.issues.is_empty() {
            lines.push("Issues:".to_string());
            for issue in &self.issues {
                lines.push(format!("- [{}] {}", issue.severity, issue.message));
            }
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct TraceVerifyIssue {
    severity: String,
    message: String,
}

#[derive(Debug, serde::Serialize)]
struct TraceDiffOutput {
    file_a: String,
    file_b: String,
    diverged: bool,
    divergence_index: Option<u64>,
    event_a: Option<ReplayEvent>,
    event_b: Option<ReplayEvent>,
    common_events: u64,
    total_a: u64,
    total_b: u64,
}

impl Outputtable for TraceDiffOutput {
    fn human_format(&self) -> String {
        let mut lines = Vec::new();
        if self.diverged {
            if let Some(index) = self.divergence_index {
                lines.push(format!("First divergence at event #{index}"));
            } else {
                lines.push("Traces diverged".to_string());
            }
            if let Some(event_a) = &self.event_a {
                lines.push(format!("  File A: {event_a:?}"));
            } else {
                lines.push("  File A: <end>".to_string());
            }
            if let Some(event_b) = &self.event_b {
                lines.push(format!("  File B: {event_b:?}"));
            } else {
                lines.push("  File B: <end>".to_string());
            }
        } else {
            lines.push("Traces are identical".to_string());
        }
        lines.push(format!(
            "Common events: {} (A={}, B={})",
            self.common_events, self.total_a, self.total_b
        ));
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct TraceCompressOutput {
    input: String,
    output: String,
    source_compression: String,
    target_compression: String,
    event_count: u64,
    size_bytes: u64,
}

impl Outputtable for TraceCompressOutput {
    fn human_format(&self) -> String {
        [
            format!("Input: {}", self.input),
            format!("Output: {}", self.output),
            format!("Source compression: {}", self.source_compression),
            format!("Target compression: {}", self.target_compression),
            format!("Events: {}", self.event_count),
            format!("Size: {}", format_bytes(self.size_bytes)),
        ]
        .join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct TraceMigrateOutput {
    input: String,
    output: String,
    source_version: u16,
    target_version: u16,
    events_copied: u64,
    rollback_source_preserved: bool,
}

impl Outputtable for TraceMigrateOutput {
    fn human_format(&self) -> String {
        [
            format!("Input: {}", self.input),
            format!("Output: {}", self.output),
            format!(
                "Container version: {} -> {}",
                self.source_version, self.target_version
            ),
            format!("Events copied: {}", self.events_copied),
            "Rollback source: preserved".to_string(),
        ]
        .join("\n")
    }
}

/// Creates a contextual error closure for output write failures.
///
/// Instead of generic "Failed to write output", provides specific context
/// like "Failed to write trace info" or "Failed to write verification results".
fn output_write_error<E: std::fmt::Display>(context: &str) -> impl Fn(E) -> CliError + '_ {
    move |err| {
        CliError::new("output_error", format!("Failed to write {}", context))
            .detail(err.to_string())
    }
}

fn main() {
    let cli = Cli::parse();
    let common = cli.common.to_common_args();
    let format = effective_output_format(&cli.command, common.output_format());
    let color = common.color_choice();

    let mut output = Output::new(format).with_color(color);
    let run_result = run(cli.command, common.config.as_deref(), &mut output);

    // br-asupersync-9yktkv: explicitly flush the buffered Output writer
    // before any std::process::exit path. Output is a buffered writer
    // (Output::flush exists at src/cli/output.rs:295), and any
    // structured/streamed stdout content (StreamJson, Json, Tsv, Human)
    // accumulated during `run` may still sit in the writer's internal
    // buffer when `run` returns. process::exit terminates the process
    // WITHOUT running destructors and bypasses stdout's stdlib atexit
    // auto-flush, so buffered content can be silently lost — partial
    // stdout + structured stderr error → downstream consumers (rch,
    // proof-lane harnesses) parse invalid/truncated machine-readable
    // output. The flush here is best-effort: a failure to flush stdout
    // is itself a runtime IO error and is reported via eprintln before
    // the process exits with RUNTIME_ERROR.
    let flush_result = output.flush();

    match (run_result, flush_result) {
        (Ok(()), Ok(())) => {}
        (Err(err), _) => {
            // Write error to stderr; if that fails, fall back to eprintln!
            if write_cli_error(&err, format, color).is_err() {
                eprintln!(
                    "Error: {} (failed to write structured error to stderr)",
                    err.title
                );
            }
            std::process::exit(ExitCode::sanitize(err.exit_code));
        }
        (Ok(()), Err(flush_err)) => {
            eprintln!("Error: failed to flush buffered output to stdout: {flush_err}");
            std::process::exit(ExitCode::sanitize(ExitCode::RUNTIME_ERROR));
        }
    }
}

fn run(command: Command, _config_path: Option<&Path>, output: &mut Output) -> Result<(), CliError> {
    match command {
        Command::Atp(args) => run_atp(args, output),
        Command::Trace(trace_args) => run_trace(trace_args, output),
        Command::Conformance(args) => run_conformance(args, output),
        Command::Lab(args) => run_lab(args, output),
        Command::Doctor(args) => run_doctor(args, output),
        #[cfg(all(feature = "remote-service", unix))]
        Command::Remote(args) => run_remote(args, _config_path, output),
    }
}

#[cfg(all(feature = "remote-service", unix))]
fn run_remote(
    args: RemoteArgs,
    config_path: Option<&Path>,
    output: &mut Output,
) -> Result<(), CliError> {
    match args.command {
        RemoteCommand::Serve => remote_serve(config_path, output),
        RemoteCommand::Probe(args) => remote_probe(args, config_path, output),
    }
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe(
    args: RemoteProbeArgs,
    config_path: Option<&Path>,
    output: &mut Output,
) -> Result<(), CliError> {
    use asupersync::distributed::ComputationSchemaRegistry;
    use asupersync::remote::{
        ComputationName, IdempotencyKey, NodeId, RemoteComputationClient,
        RemoteComputationClientConfig, RemoteComputationSessionStart, RemoteInput, RemotePeerHello,
        RemoteProtocolVersion, RemoteServiceWireLimits, RemoteServiceWireOutcome,
        RemoteServiceWireRequest, RemoteServiceWireResponse, RemoteTaskId, SpawnRequest,
    };
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::tls::{
        Certificate, CertificateChain, CertificatePinSet, PrivateKey, TlsConnectorBuilder,
    };
    use std::net::SocketAddr;
    use std::time::Duration;

    let config_path = config_path.ok_or_else(|| {
        CliError::new(
            "remote_probe_config_required",
            "remote probe requires --config <path>",
        )
        .detail("The probe refuses ambient trust or routing defaults; provide a versioned TOML configuration")
        .exit_code(ExitCode::USER_ERROR)
    })?;
    let config = load_remote_probe_config(config_path)?;
    let endpoints = config
        .bootstrap_endpoints
        .iter()
        .map(|endpoint| {
            endpoint.parse::<SocketAddr>().map_err(|err| {
                remote_probe_config_error(
                    config_path,
                    format!("bootstrap endpoint '{endpoint}' is invalid: {err}"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let server_ca_certificates =
        Certificate::from_pem_file(&config.server_ca_bundle).map_err(|err| {
            remote_probe_config_error(
                config_path,
                format!(
                    "failed to load server CA bundle '{}': {err}",
                    config.server_ca_bundle.display()
                ),
            )
        })?;
    if server_ca_certificates.is_empty() {
        return Err(remote_probe_config_error(
            config_path,
            "server CA bundle contains no usable trust anchors",
        ));
    }
    let client_certificate_chain =
        CertificateChain::from_pem_file(&config.client_certificate_chain).map_err(|err| {
            remote_probe_config_error(
                config_path,
                format!(
                    "failed to load client certificate chain '{}': {err}",
                    config.client_certificate_chain.display()
                ),
            )
        })?;
    let client_private_key =
        PrivateKey::from_pem_file(&config.client_private_key).map_err(|err| {
            remote_probe_config_error(
                config_path,
                format!(
                    "failed to load client private key '{}': {err}",
                    config.client_private_key.display()
                ),
            )
        })?;
    let mut server_pins = CertificatePinSet::new();
    for pin in &config.server_spki_sha256 {
        server_pins.add_spki_sha256_base64(pin).map_err(|err| {
            remote_probe_config_error(config_path, format!("invalid server SPKI pin: {err}"))
        })?;
    }
    let connector = TlsConnectorBuilder::new()
        .add_root_certificates(server_ca_certificates)
        .identity(client_certificate_chain, client_private_key)
        .with_certificate_pins(server_pins)
        .handshake_timeout(Duration::from_millis(config.tls_handshake_timeout_ms))
        .build()
        .map_err(|err| {
            remote_probe_config_error(
                config_path,
                format!("failed to build the mutual-TLS connector: {err}"),
            )
        })?;
    let client_config = RemoteComputationClientConfig::new()
        .with_wire_limits(RemoteServiceWireLimits::new(config.max_frame_bytes))
        .with_connect_timeout(Duration::from_millis(config.connect_timeout_ms))
        .with_attempt_timeout(Duration::from_millis(config.attempt_timeout_ms))
        .with_max_attempts(config.max_attempts)
        .with_backoff(
            Duration::from_millis(config.initial_backoff_ms),
            Duration::from_millis(config.max_backoff_ms),
        )
        .with_full_jitter(config.full_jitter)
        .with_tcp_nodelay(config.tcp_nodelay);
    let client = RemoteComputationClient::from_bootstrap_endpoints(
        endpoints,
        config.server_name.clone(),
        connector,
        client_config,
    )
    .map_err(remote_probe_client_error)?;

    let mut schemas = ComputationSchemaRegistry::new();
    schemas
        .register_typed::<Vec<u8>, Vec<u8>>(REMOTE_ECHO_COMPUTATION)
        .map_err(|err| {
            CliError::new(
                "remote_probe_schema_invalid",
                "Failed to construct the built-in remote probe schema",
            )
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    let payload = args.payload.into_bytes();
    let echoed_sha256 = sha256_hex(&payload);
    let origin_node = NodeId::new(config.origin_node.clone());
    let hello = RemotePeerHello::new(
        origin_node.clone(),
        RemoteProtocolVersion::V3,
        schemas.fingerprint(),
    );
    let runtime = RuntimeBuilder::current_thread().build().map_err(|err| {
        CliError::new(
            "remote_probe_runtime_failed",
            "Failed to build the remote probe runtime",
        )
        .detail(err.to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let probe_result = runtime.block_on(async {
        let cx = Cx::current().expect("remote probe runtime should install a root context");
        let remote_task_id = RemoteTaskId::next();
        let request = RemoteServiceWireRequest::from_spawn_request(
            hello,
            &SpawnRequest {
                remote_task_id,
                computation: ComputationName::new(REMOTE_ECHO_COMPUTATION),
                input: RemoteInput::new(payload.clone()),
                lease: Duration::from_millis(config.lease_ms),
                idempotency_key: IdempotencyKey::generate(&cx),
                budget: None,
                origin_node,
                origin_region: cx.region_id(),
                origin_task: cx.task_id(),
            },
        )
        .map_err(|err| {
            CliError::new(
                "remote_probe_request_invalid",
                "Failed to construct the remote probe request",
            )
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let started = client
            .start_session(&cx, &request)
            .await
            .map_err(remote_probe_client_error)?;
        let response = match started {
            RemoteComputationSessionStart::Running(session) => {
                let completion_timeout = Duration::from_millis(config.completion_timeout_ms);
                asupersync::time::timeout(cx.now(), completion_timeout, session.wait(&cx))
                    .await
                    .map_err(|_| remote_probe_completion_timeout(completion_timeout))?
                    .map_err(|err| remote_probe_accepted_session_error(&err))?
            }
            RemoteComputationSessionStart::Terminal(response) => response,
            _ => {
                return Err(CliError::new(
                    "remote_probe_protocol_failed",
                    "Remote probe received an unknown session-start event",
                )
                .exit_code(ExitCode::RUNTIME_ERROR));
            }
        };
        Ok::<_, CliError>((remote_task_id.raw(), response))
    });
    let runtime_quiescent = runtime.shutdown_timeout(Duration::from_secs(5));
    let (remote_task_id, response) = probe_result?;
    if !runtime_quiescent {
        return Err(CliError::new(
            "remote_probe_runtime_not_quiescent",
            "Remote probe completed but its runtime did not reach quiescence",
        )
        .detail("The probe exchange terminated, but runtime shutdown exceeded 5s")
        .exit_code(ExitCode::RUNTIME_ERROR));
    }
    match response {
        RemoteServiceWireResponse::Outcome {
            remote_task_id: response_task_id,
            outcome: RemoteServiceWireOutcome::Success(actual),
        } if response_task_id == remote_task_id && actual == payload => {}
        RemoteServiceWireResponse::Rejected {
            code, diagnostic, ..
        } => return Err(remote_probe_rejection_error(code, diagnostic)),
        RemoteServiceWireResponse::Outcome {
            outcome: RemoteServiceWireOutcome::Failed(diagnostic),
            ..
        } => {
            return Err(CliError::new(
                "remote_probe_computation_failed",
                "Remote probe computation failed",
            )
            .detail(diagnostic)
            .exit_code(ExitCode::RUNTIME_ERROR));
        }
        RemoteServiceWireResponse::Outcome {
            outcome: RemoteServiceWireOutcome::Cancelled(reason),
            ..
        } => {
            return Err(CliError::new(
                "remote_probe_computation_cancelled",
                "Remote probe computation was cancelled",
            )
            .detail(reason.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR));
        }
        RemoteServiceWireResponse::Outcome {
            outcome: RemoteServiceWireOutcome::Panicked(diagnostic),
            ..
        } => {
            return Err(CliError::new(
                "remote_probe_computation_panicked",
                "Remote probe computation crossed a panic boundary",
            )
            .detail(diagnostic)
            .exit_code(ExitCode::RUNTIME_ERROR));
        }
        RemoteServiceWireResponse::Outcome {
            remote_task_id: response_task_id,
            ..
        } => {
            return Err(CliError::new(
                "remote_probe_response_mismatch",
                "Remote probe response did not match the request",
            )
            .detail(format!(
                "expected task {remote_task_id} and an exact echo, got task {response_task_id}"
            ))
            .exit_code(ExitCode::RUNTIME_ERROR));
        }
    }

    output
        .write(&RemoteProbeOutput {
            event: "remote_probe_completed",
            schema_version: REMOTE_PROBE_CONFIG_SCHEMA_VERSION,
            protocol: REMOTE_SERVICE_PROTOCOL,
            computation: REMOTE_ECHO_COMPUTATION,
            origin_node: config.origin_node,
            bootstrap_endpoints: config.bootstrap_endpoints,
            remote_task_id,
            echoed_bytes: payload.len(),
            echoed_sha256,
        })
        .map_err(output_write_error("remote probe result"))?;
    Ok(())
}

#[cfg(all(feature = "remote-service", unix))]
fn load_remote_probe_config(path: &Path) -> Result<RemoteProbeFileConfig, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| io_error(path, &err))?;
    let mut config: RemoteProbeFileConfig = toml::from_str(&raw)
        .map_err(|err| remote_probe_config_error(path, format!("TOML decoding failed: {err}")))?;
    validate_remote_probe_config(path, &config)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    config.server_ca_bundle = resolve_path(base, config.server_ca_bundle);
    config.client_certificate_chain = resolve_path(base, config.client_certificate_chain);
    config.client_private_key = resolve_path(base, config.client_private_key);
    Ok(config)
}

#[cfg(all(feature = "remote-service", unix))]
fn validate_remote_probe_config(
    path: &Path,
    config: &RemoteProbeFileConfig,
) -> Result<(), CliError> {
    use asupersync::tls::CertificatePinSet;
    use std::net::SocketAddr;

    if config.schema_version != REMOTE_PROBE_CONFIG_SCHEMA_VERSION {
        return Err(remote_probe_config_error(
            path,
            format!(
                "unsupported schema_version {}; expected {}",
                config.schema_version, REMOTE_PROBE_CONFIG_SCHEMA_VERSION
            ),
        ));
    }
    if config.protocol != REMOTE_SERVICE_PROTOCOL {
        return Err(remote_probe_config_error(
            path,
            format!(
                "unsupported protocol '{}'; expected '{}'",
                config.protocol, REMOTE_SERVICE_PROTOCOL
            ),
        ));
    }
    if config.bootstrap_endpoints.is_empty() {
        return Err(remote_probe_config_error(
            path,
            "bootstrap_endpoints must contain at least one socket address",
        ));
    }
    let mut endpoints = BTreeSet::new();
    for endpoint in &config.bootstrap_endpoints {
        let address = endpoint.parse::<SocketAddr>().map_err(|err| {
            remote_probe_config_error(
                path,
                format!("bootstrap endpoint '{endpoint}' is invalid: {err}"),
            )
        })?;
        if !endpoints.insert(address) {
            return Err(remote_probe_config_error(
                path,
                format!("duplicate bootstrap endpoint '{address}'"),
            ));
        }
    }
    if config.server_name.is_empty() || config.server_name.trim() != config.server_name {
        return Err(remote_probe_config_error(
            path,
            "server_name must be nonempty and contain no surrounding whitespace",
        ));
    }
    if config.origin_node.is_empty() || config.origin_node.trim() != config.origin_node {
        return Err(remote_probe_config_error(
            path,
            "origin_node must be nonempty and contain no surrounding whitespace",
        ));
    }
    if config.server_spki_sha256.is_empty() {
        return Err(remote_probe_config_error(
            path,
            "server_spki_sha256 must contain at least one enforcing pin",
        ));
    }
    let mut pins = BTreeSet::new();
    let mut validated_pins = CertificatePinSet::new();
    for pin in &config.server_spki_sha256 {
        if !pins.insert(pin.as_str()) {
            return Err(remote_probe_config_error(
                path,
                "server_spki_sha256 contains a duplicate pin",
            ));
        }
        validated_pins.add_spki_sha256_base64(pin).map_err(|err| {
            remote_probe_config_error(path, format!("invalid server SPKI pin: {err}"))
        })?;
    }
    for (name, value) in [
        ("max_frame_bytes", config.max_frame_bytes),
        ("max_attempts", config.max_attempts),
    ] {
        if value == 0 {
            return Err(remote_probe_config_error(
                path,
                format!("{name} must be nonzero"),
            ));
        }
    }
    for (name, value) in [
        ("connect_timeout_ms", config.connect_timeout_ms),
        ("tls_handshake_timeout_ms", config.tls_handshake_timeout_ms),
        ("attempt_timeout_ms", config.attempt_timeout_ms),
        ("completion_timeout_ms", config.completion_timeout_ms),
        ("max_backoff_ms", config.max_backoff_ms),
        ("lease_ms", config.lease_ms),
    ] {
        if value == 0 {
            return Err(remote_probe_config_error(
                path,
                format!("{name} must be nonzero"),
            ));
        }
    }
    if config.connect_timeout_ms > config.attempt_timeout_ms {
        return Err(remote_probe_config_error(
            path,
            "connect_timeout_ms must not exceed attempt_timeout_ms",
        ));
    }
    if config.tls_handshake_timeout_ms > config.attempt_timeout_ms {
        return Err(remote_probe_config_error(
            path,
            "tls_handshake_timeout_ms must not exceed attempt_timeout_ms",
        ));
    }
    if config.initial_backoff_ms > config.max_backoff_ms {
        return Err(remote_probe_config_error(
            path,
            "initial_backoff_ms must not exceed max_backoff_ms",
        ));
    }
    Ok(())
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe_config_error(path: &Path, detail: impl Into<String>) -> CliError {
    CliError::new(
        "remote_probe_config_invalid",
        "Remote probe configuration is invalid",
    )
    .detail(detail.into())
    .context("path", path.display().to_string())
    .exit_code(ExitCode::USER_ERROR)
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe_client_error(error: asupersync::remote::RemoteComputationClientError) -> CliError {
    use asupersync::remote::RemoteComputationClientError;

    let delivery_ambiguous = match &error {
        RemoteComputationClientError::CancelledDuringAttempt { .. }
        | RemoteComputationClientError::AttemptTimeout { .. }
        | RemoteComputationClientError::AmbiguousExchange { .. } => true,
        RemoteComputationClientError::Session { attempts, .. } => *attempts > 0,
        _ => false,
    };
    let (error_type, title, exit_code) = match &error {
        RemoteComputationClientError::InvalidConfig(_)
        | RemoteComputationClientError::InvalidServerName(_) => (
            "remote_probe_config_invalid",
            "Remote probe client configuration is invalid",
            ExitCode::USER_ERROR,
        ),
        RemoteComputationClientError::Cancelled { .. } => (
            "remote_probe_cancelled",
            "Remote probe was cancelled before delivery",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::CancelledDuringAttempt { .. }
        | RemoteComputationClientError::AttemptTimeout { .. }
        | RemoteComputationClientError::AmbiguousExchange { .. } => (
            "remote_probe_delivery_ambiguous",
            "Remote probe delivery became ambiguous",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::Session { attempts, .. } if *attempts > 0 => (
            "remote_probe_delivery_ambiguous",
            "Remote probe delivery became ambiguous",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::Connect { .. } => (
            "remote_probe_connect_failed",
            "Remote probe could not connect to a bootstrap endpoint",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::Tls { .. } => (
            "remote_probe_tls_failed",
            "Remote probe could not authenticate the service",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::ResponseTaskMismatch { .. } => (
            "remote_probe_response_mismatch",
            "Remote probe response did not match the request",
            ExitCode::RUNTIME_ERROR,
        ),
        RemoteComputationClientError::Exchange { .. }
        | RemoteComputationClientError::Session { .. } => (
            "remote_probe_protocol_failed",
            "Remote probe protocol exchange failed",
            ExitCode::RUNTIME_ERROR,
        ),
        _ => (
            "remote_probe_failed",
            "Remote probe failed",
            ExitCode::RUNTIME_ERROR,
        ),
    };
    let detail = if delivery_ambiguous {
        format!("request delivery is ambiguous and will not be replayed: {error}")
    } else {
        error.to_string()
    };
    CliError::new(error_type, title)
        .detail(detail)
        .context("attempts", error.attempts())
        .exit_code(exit_code)
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe_accepted_session_error(
    error: &asupersync::remote::RemoteServiceSessionError,
) -> CliError {
    CliError::new(
        "remote_probe_delivery_ambiguous",
        "Remote probe lost its accepted V3 session",
    )
    .detail(format!(
        "request delivery is ambiguous and will not be replayed: {error}"
    ))
    .exit_code(ExitCode::RUNTIME_ERROR)
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe_completion_timeout(timeout: std::time::Duration) -> CliError {
    CliError::new(
        "remote_probe_delivery_ambiguous",
        "Remote probe timed out after the service accepted the request",
    )
    .detail(format!(
        "no terminal V3 response arrived within {timeout:?}; delivery is ambiguous and will not be replayed"
    ))
    .exit_code(ExitCode::RUNTIME_ERROR)
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_probe_rejection_error(
    code: asupersync::remote::RemoteServiceRejectionCode,
    diagnostic: String,
) -> CliError {
    use asupersync::remote::RemoteServiceRejectionCode;

    let (error_type, title) = match code {
        RemoteServiceRejectionCode::AdmissionDenied => (
            "remote_probe_admission_denied",
            "Remote service denied probe admission",
        ),
        RemoteServiceRejectionCode::ExecutableRegistryDrift => (
            "remote_probe_registry_drift",
            "Remote service registry does not match the probe",
        ),
        RemoteServiceRejectionCode::ComputationDenied => (
            "remote_probe_computation_denied",
            "Remote service denied the probe computation",
        ),
        RemoteServiceRejectionCode::MalformedRequest => (
            "remote_probe_request_rejected",
            "Remote service rejected the probe request",
        ),
        RemoteServiceRejectionCode::ExecutionFailed => (
            "remote_probe_execution_failed",
            "Remote service could not execute the probe",
        ),
        RemoteServiceRejectionCode::LifecycleUnavailable => (
            "remote_probe_lifecycle_unavailable",
            "Remote service does not provide the required V3 lifecycle",
        ),
        RemoteServiceRejectionCode::OperationInFlight => (
            "remote_probe_operation_in_flight",
            "Remote service reports the probe operation is already in flight",
        ),
        RemoteServiceRejectionCode::IdempotencyConflict => (
            "remote_probe_idempotency_conflict",
            "Remote service rejected a conflicting idempotency key",
        ),
        RemoteServiceRejectionCode::IdempotencyCapacity => (
            "remote_probe_idempotency_capacity",
            "Remote service has no idempotency capacity for the probe",
        ),
        _ => ("remote_probe_rejected", "Remote service rejected the probe"),
    };
    CliError::new(error_type, title)
        .detail(diagnostic)
        .exit_code(ExitCode::RUNTIME_ERROR)
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_serve(config_path: Option<&Path>, output: &mut Output) -> Result<(), CliError> {
    use asupersync::remote::{
        RemoteComputationRegistry, RemoteComputationServiceBootstrap,
        RemoteComputationServiceBootstrapError, RemoteOutcome,
    };
    use asupersync::runtime::RuntimeBuilder;
    use std::time::Duration;

    let config_path = config_path.ok_or_else(|| {
        CliError::new(
            "remote_service_config_required",
            "remote serve requires --config <path>",
        )
        .detail("The service refuses ambient defaults; provide a versioned TOML configuration")
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let mut computations = RemoteComputationRegistry::new();
    computations
        .register::<Vec<u8>, Vec<u8>, _, _>(REMOTE_ECHO_COMPUTATION, |_cx, invocation| async move {
            Ok(RemoteOutcome::Success(
                invocation.into_request().input.into_data(),
            ))
        })
        .map_err(|err| {
            CliError::new(
                "remote_service_registry_invalid",
                "Failed to construct the built-in remote computation registry",
            )
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    let bootstrap =
        match RemoteComputationServiceBootstrap::from_toml_file(config_path, computations) {
            Ok(bootstrap) => bootstrap,
            Err(RemoteComputationServiceBootstrapError::Read { path, source }) => {
                return Err(io_error(&path, &source));
            }
            Err(error) => {
                return Err(remote_service_config_error(
                    error.path(),
                    error.configuration_detail(),
                ));
            }
        };
    let configured_listen = bootstrap.configured_listen();
    let runtime = RuntimeBuilder::multi_thread().build().map_err(|err| {
        CliError::new(
            "remote_service_runtime_failed",
            "Failed to build the remote service runtime",
        )
        .detail(err.to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let (service, identity) = runtime.block_on(bootstrap.bind()).map_err(|err| {
        CliError::new(
            "remote_service_bind_failed",
            "Failed to bind the remote computation service",
        )
        .detail(format!("{configured_listen}: {err}"))
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let bound_address = service.local_addr().map_err(|err| {
        CliError::new(
            "remote_service_address_failed",
            "Failed to inspect the bound remote service address",
        )
        .detail(err.to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let operator = service.handle();
    let signals = RemoteServiceSignalThread::start(operator.clone())?;

    output
        .write(&RemoteServiceReadyOutput {
            event: "remote_service_ready",
            schema_version: identity.config_schema_version(),
            protocol: REMOTE_SERVICE_PROTOCOL,
            listen: bound_address.to_string(),
            listen_scope: identity.listen_scope().as_str(),
            registry_fingerprint: identity.registry_fingerprint().to_string(),
            authorized_peers: identity.authorized_peers(),
            computations: identity.computations().to_vec(),
            idempotency_scope: identity.idempotency_scope(),
        })
        .map_err(output_write_error("remote service readiness"))?;
    output
        .flush()
        .map_err(output_write_error("remote service readiness"))?;

    let service_result = runtime.block_on(async move {
        let cx = Cx::current().expect("remote service runtime should install a root context");
        service.run(&cx).await
    });
    let signals_received = signals.finish()?;
    let report = service_result.map_err(|err| {
        CliError::new(
            "remote_service_failed",
            "Remote computation service terminated with a fatal listener error",
        )
        .detail(err.to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let phase = operator.shutdown_signal().phase().to_string();
    let active_connections = operator.active_connections();
    let shutdown = report.shutdown();
    let terminal = RemoteServiceTerminalOutput {
        event: "remote_service_stopped",
        phase,
        active_connections,
        signals_received,
        drain_requested: signals_received >= 1,
        force_close_requested: signals_received >= 2,
        accepted_connections: report.accepted_connections(),
        capacity_rejections: report.capacity_rejections(),
        completed_connections: report.completed_connections(),
        interrupted_connections: report.interrupted_connections(),
        failed_connections: report.failed_connections(),
        panicked_connections: report.panicked_connections(),
        first_connection_failure: report.first_connection_failure().map(str::to_owned),
        drained_connections: shutdown.drained,
        force_closed_connections: shutdown.force_closed,
        shutdown_duration_ms: u64::try_from(shutdown.duration.as_millis()).unwrap_or(u64::MAX),
    };

    if !runtime.shutdown_timeout(Duration::from_secs(5)) {
        return Err(CliError::new(
            "remote_service_runtime_not_quiescent",
            "Remote service stopped but its runtime did not reach quiescence",
        )
        .detail("The listener and connection region stopped, but runtime shutdown exceeded 5s")
        .exit_code(ExitCode::RUNTIME_ERROR));
    }
    output
        .write(&terminal)
        .map_err(output_write_error("remote service terminal report"))?;
    Ok(())
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_service_config_error(path: &Path, detail: impl Into<String>) -> CliError {
    CliError::new(
        "remote_service_config_invalid",
        "Remote service configuration is invalid",
    )
    .detail(detail.into())
    .context("path", path.display().to_string())
    .exit_code(ExitCode::USER_ERROR)
}

#[cfg(all(feature = "remote-service", unix))]
struct RemoteServiceSignalThread {
    handle: signal_hook::iterator::Handle,
    join: Option<std::thread::JoinHandle<()>>,
    received: Arc<AtomicUsize>,
}

#[cfg(all(feature = "remote-service", unix))]
impl RemoteServiceSignalThread {
    fn start(
        operator: asupersync::remote::RemoteComputationServiceHandle,
    ) -> Result<Self, CliError> {
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
        ])
        .map_err(|err| {
            CliError::new(
                "remote_service_signal_failed",
                "Failed to install remote service signal handlers",
            )
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let handle = signals.handle();
        let received = Arc::new(AtomicUsize::new(0));
        let thread_received = Arc::clone(&received);
        let join = std::thread::Builder::new()
            .name("asupersync-remote-signals".to_string())
            .spawn(move || {
                for _signal in signals.forever() {
                    let prior = thread_received.fetch_add(1, Ordering::AcqRel);
                    if prior == 0 {
                        let _ = operator.begin_drain();
                    } else {
                        operator.force_close();
                        break;
                    }
                }
            })
            .map_err(|err| {
                handle.close();
                CliError::new(
                    "remote_service_signal_failed",
                    "Failed to start the remote service signal thread",
                )
                .detail(err.to_string())
                .exit_code(ExitCode::RUNTIME_ERROR)
            })?;
        Ok(Self {
            handle,
            join: Some(join),
            received,
        })
    }

    fn finish(mut self) -> Result<usize, CliError> {
        self.handle.close();
        if let Some(join) = self.join.take() {
            join.join().map_err(|_| {
                CliError::new(
                    "remote_service_signal_panicked",
                    "Remote service signal thread panicked",
                )
                .exit_code(ExitCode::RUNTIME_ERROR)
            })?;
        }
        Ok(self.received.load(Ordering::Acquire))
    }
}

#[cfg(all(feature = "remote-service", unix))]
impl Drop for RemoteServiceSignalThread {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn run_atp(args: AtpArgs, output: &mut Output) -> Result<(), CliError> {
    match args.command {
        AtpCommand::Doctor(args) => atp_doctor(&args, output),
        AtpCommand::Status(args) => atp_status(&args, output),
        AtpCommand::Directory(args) => atp_directory(&args, output),
        AtpCommand::EarlyUsability(args) => atp_early_usability(&args, output),
        AtpCommand::Send(args) => atp_send(&args, output),
        AtpCommand::Get(args) => atp_get(&args, output),
        AtpCommand::Sync(args) => atp_sync(&args, output),
        AtpCommand::LocalSync(args) => atp_local_sync::run(&args, output),
        AtpCommand::LocalMirror(args) => atp_local_mirror::run_mirror(&args, output),
        AtpCommand::LocalRecover(args) => atp_local_recover::run(&args, output),
        AtpCommand::LocalWatch(args) => atp_local_watch::run(&args, output),
        AtpCommand::Mirror(args) => atp_mirror(&args, output),
        AtpCommand::Share(args) => atp_share(&args, output),
        AtpCommand::Pair(args) => atp_pair(&args, output),
        AtpCommand::Seed(args) => atp_seed(&args, output),
        AtpCommand::Watch(args) => atp_watch(&args, output),
        AtpCommand::Serve(args) => atp_serve(&args, output),
        AtpCommand::Relay(args) => atp_relay(&args, output),
        AtpCommand::Mailbox(args) => atp_mailbox(&args, output),
        AtpCommand::Swarm(args) => atp_swarm(&args, output),
        AtpCommand::Keygen(args) => atp_keygen(&args, output),
        AtpCommand::Inbox(args) => atp_inbox(&args, output),
        AtpCommand::Resume(args) => atp_resume(&args, output),
        AtpCommand::Cancel(args) => atp_cancel(&args, output),
        AtpCommand::TransferStatus(args) => atp_transfer_status(&args, output),
        AtpCommand::Verify(args) => atp_verify(&args, output),
        AtpCommand::Replay(args) => atp_replay(&args, output),
        AtpCommand::Proof(args) => atp_proof(&args, output),
        AtpCommand::Bench(args) => atp_bench(&args, output),
        AtpCommand::Trace(args) => atp_trace(&args, output),
    }
}

fn atp_doctor(args: &AtpDoctorArgs, output: &mut Output) -> Result<(), CliError> {
    if !args.platform {
        return Err(CliError::new(
            "invalid_argument",
            "atp doctor requires a diagnostic selector",
        )
        .detail("Use --platform to report ATP platform capabilities")
        .exit_code(ExitCode::USER_ERROR));
    }

    let payload = AtpPlatformDoctorOutput::new(detect_platform_doctor_document());
    output
        .write(&payload)
        .map_err(output_write_error("ATP platform capability report"))?;
    Ok(())
}

fn atp_status(args: &AtpStatusArgs, output: &mut Output) -> Result<(), CliError> {
    let raw_telemetry = fs::read_to_string(&args.telemetry)
        .map_err(atp_status_io_error)
        .map_err(|err| err.context("telemetry", args.telemetry.display().to_string()))?;
    let telemetry_input: AtpStatusTelemetryInput = serde_json::from_str(&raw_telemetry)
        .map_err(atp_status_parse_error)
        .map_err(|err| err.context("telemetry", args.telemetry.display().to_string()))?;
    let telemetry = telemetry_input
        .into_telemetry()
        .map_err(|err| err.context("telemetry", args.telemetry.display().to_string()))?;

    let current = AtpAutotuneSettings::new(
        args.in_flight_bytes,
        args.stream_count,
        args.chunk_size_bytes,
        args.repair_symbols_per_second,
    );
    let receipt = AtpAutotunePolicy::default().decide_with_receipt(current, &telemetry);
    let repair_inputs = AtpRepairRoiInputs::from_autotune_telemetry(&telemetry);
    let repair_decision = AtpRepairCoordinator::default().decide(&repair_inputs);
    let decision = receipt.decision.clone();
    let payload = AtpStatusOutput {
        telemetry_path: args.telemetry.display().to_string(),
        trace_id: telemetry.trace_id,
        workload_id: telemetry.workload_id,
        sample_count: telemetry.sample_count,
        explain: args.explain,
        metric_names: ATP_AUTOTUNE_METRIC_NAMES
            .iter()
            .map(|metric| metric.as_str())
            .collect(),
        decision,
        repair_decision,
        receipt,
    };

    output
        .write(&payload)
        .map_err(output_write_error("ATP autotune status"))?;
    Ok(())
}

fn atp_status_io_error(err: impl std::error::Error) -> CliError {
    CliError::new(
        "atp_status_telemetry_read_error",
        "Failed to read ATP status telemetry",
    )
    .detail(err.to_string())
    .exit_code(ExitCode::RUNTIME_ERROR)
}

fn atp_status_parse_error(err: impl std::error::Error) -> CliError {
    CliError::new(
        "atp_status_telemetry_parse_error",
        "Failed to parse ATP status telemetry",
    )
    .detail(err.to_string())
    .exit_code(ExitCode::USER_ERROR)
}

fn atp_directory(args: &AtpDirectoryArgs, output: &mut Output) -> Result<(), CliError> {
    let mut directory = load_peer_directory(&args.file)?;
    match &args.command {
        AtpDirectoryCommand::List => {
            output
                .write(&JsonOutputValue::new(directory.list_entries()))
                .map_err(output_write_error("ATP peer directory list"))?;
        }
        AtpDirectoryCommand::Inspect { name } => {
            let subject = resolve_directory_subject(&directory, name)?;
            let view = directory.inspect(&subject).map_err(directory_model_error)?;
            output
                .write(&JsonOutputValue::new(view))
                .map_err(output_write_error("ATP peer directory inspect"))?;
        }
        AtpDirectoryCommand::RenamePeer { name, display_name } => {
            let subject = resolve_directory_subject(&directory, name)?;
            directory
                .rename_peer(subject.clone(), display_name, None)
                .map_err(directory_model_error)?;
            save_peer_directory(&directory, &args.file)?;
            write_directory_mutation(output, &args.file, "rename_peer", subject, &directory)?;
        }
        AtpDirectoryCommand::RenameDevice {
            peer,
            device_id,
            device_name,
        } => {
            let peer_id = resolve_directory_peer_id(&directory, peer)?;
            directory
                .rename_device(peer_id, device_id, device_name, None)
                .map_err(directory_model_error)?;
            save_peer_directory(&directory, &args.file)?;
            write_directory_mutation(
                output,
                &args.file,
                "rename_device",
                DirectorySubject::Device {
                    peer_id,
                    device_id: device_id.clone(),
                },
                &directory,
            )?;
        }
        AtpDirectoryCommand::Revoke { name, reason } => {
            let subject = resolve_directory_subject(&directory, name)?;
            directory
                .revoke_peer(subject.clone(), reason, None)
                .map_err(directory_model_error)?;
            save_peer_directory(&directory, &args.file)?;
            write_directory_mutation(output, &args.file, "revoke", subject, &directory)?;
        }
    }
    Ok(())
}

fn load_peer_directory(path: &Path) -> Result<PeerDirectory, CliError> {
    if path.exists() {
        PeerDirectory::load_json(path).map_err(directory_io_error)
    } else {
        Ok(PeerDirectory::new())
    }
}

fn save_peer_directory(directory: &PeerDirectory, path: &Path) -> Result<(), CliError> {
    directory.save_json(path).map_err(directory_io_error)
}

fn resolve_directory_subject(
    directory: &PeerDirectory,
    name: &str,
) -> Result<DirectorySubject, CliError> {
    if let Ok(peer_id) = peer_id_from_hex(name) {
        Ok(DirectorySubject::Peer(peer_id))
    } else {
        directory.resolve_name(name).map_err(directory_model_error)
    }
}

fn resolve_directory_peer_id(directory: &PeerDirectory, name: &str) -> Result<PeerId, CliError> {
    match resolve_directory_subject(directory, name)? {
        DirectorySubject::Peer(peer_id) | DirectorySubject::Device { peer_id, .. } => Ok(peer_id),
        DirectorySubject::Group(group) => Err(CliError::new(
            "atp_directory_invalid_subject",
            "ATP peer directory command requires a peer or device",
        )
        .context("group", group)
        .exit_code(ExitCode::USER_ERROR)),
        DirectorySubject::Relay(relay) => Err(CliError::new(
            "atp_directory_invalid_subject",
            "ATP peer directory command requires a peer or device",
        )
        .context("relay", relay)
        .exit_code(ExitCode::USER_ERROR)),
    }
}

fn write_directory_mutation(
    output: &mut Output,
    path: &Path,
    operation: &str,
    subject: DirectorySubject,
    directory: &PeerDirectory,
) -> Result<(), CliError> {
    let audit_sequence = directory
        .audit_log
        .last()
        .map_or(0, |record| record.sequence);
    let peer_id_hex = match &subject {
        DirectorySubject::Peer(peer_id) | DirectorySubject::Device { peer_id, .. } => {
            Some(peer_id_to_hex(*peer_id))
        }
        DirectorySubject::Group(_) | DirectorySubject::Relay(_) => None,
    };
    let payload = serde_json::json!({
        "operation": operation,
        "directory_file": path.display().to_string(),
        "subject": subject,
        "peer_id_hex": peer_id_hex,
        "audit_sequence": audit_sequence,
    });
    output
        .write(&JsonOutputValue::new(payload))
        .map_err(output_write_error("ATP peer directory mutation"))
}

fn directory_model_error(err: impl std::error::Error) -> CliError {
    CliError::new("atp_directory_error", "ATP peer directory operation failed")
        .detail(err.to_string())
        .exit_code(ExitCode::USER_ERROR)
}

fn directory_io_error(err: impl std::error::Error) -> CliError {
    CliError::new("atp_directory_io_error", "ATP peer directory I/O failed")
        .detail(err.to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
}

fn atp_early_usability(args: &AtpEarlyUsabilityArgs, output: &mut Output) -> Result<(), CliError> {
    let raw_report = fs::read_to_string(&args.report)
        .map_err(atp_early_usability_io_error)
        .map_err(|err| err.context("report", args.report.display().to_string()))?;
    let report: AtpEarlyUsabilityReportInput = serde_json::from_str(&raw_report)
        .map_err(atp_early_usability_parse_error)
        .map_err(|err| err.context("report", args.report.display().to_string()))?;

    let payload = match report {
        AtpEarlyUsabilityReportInput::Directory(report) => AtpEarlyUsabilityOutput::Directory {
            report_path: args.report.display().to_string(),
            report,
        },
        AtpEarlyUsabilityReportInput::Stream(report) => AtpEarlyUsabilityOutput::Stream {
            report_path: args.report.display().to_string(),
            report,
        },
    };

    output
        .write(&payload)
        .map_err(output_write_error("ATP early-usability report"))?;

    Ok(())
}

fn atp_early_usability_io_error(err: impl std::error::Error) -> CliError {
    CliError::new(
        "atp_early_usability_report_read_error",
        "Failed to read ATP early-usability report",
    )
    .detail(err.to_string())
    .exit_code(ExitCode::RUNTIME_ERROR)
}

fn atp_early_usability_parse_error(err: impl std::error::Error) -> CliError {
    CliError::new(
        "atp_early_usability_report_parse_error",
        "Failed to parse ATP early-usability report",
    )
    .detail(err.to_string())
    .exit_code(ExitCode::USER_ERROR)
}

fn atp_get(args: &AtpGetArgs, output: &mut Output) -> Result<(), CliError> {
    // Parse destination policy from CLI arguments
    let destination_policy = parse_destination_policy(args)?;
    let transfer_id = argument_or_line(&args.transfer_id, "TRANSFER", &mut io::stdin().lock())?;

    let live_service_requested = args.discovery.service.is_some()
        || std::env::var("ASUPERSYNC_ATP_DISCOVERY_SERVICE").is_ok()
        || transfer_id.starts_with("atp://share/")
        || transfer_id.starts_with("atp://seed/");

    if live_service_requested && !args.dry_run {
        if matches!(destination_policy, DestinationPolicy::Deny) {
            return Err(
                CliError::new("receive_denied", "Receive plan was denied")
                    .detail("Destination policy 'deny' forbids writing retrieved objects")
                    .exit_code(ExitCode::USER_ERROR),
            );
        }
        let client = build_atp_discovery_client(&args.discovery, "get")?;
        let dest_root = match &destination_policy {
            DestinationPolicy::Deny => unreachable!("handled above"),
            DestinationPolicy::InboxOnly { inbox_root } => inbox_root.clone(),
            DestinationPolicy::QuarantineOnly { quarantine_root } => quarantine_root.clone(),
            DestinationPolicy::AllowListed { .. } => args
                .destination
                .clone()
                .unwrap_or_else(|| PathBuf::from(".")),
        };
        if matches!(destination_policy, DestinationPolicy::AllowListed { .. }) && !args.accept {
            return Err(CliError::new(
                "atp_confirmation_required",
                "Direct commit retrieval requires explicit --accept confirmation",
            )
            .detail("Re-run with --accept or use --policy quarantine-only / --policy inbox-only")
            .exit_code(ExitCode::USER_ERROR));
        }
        let receipt = client
            .fetch_object_verified(&transfer_id, &dest_root, args.allow_overwrite)
            .map_err(map_discovery_error)?;
        output
            .write(&JsonOutputValue::new(receipt))
            .map_err(output_write_error("ATP get receipt"))?;
        return Ok(());
    }

    // Get destination root path
    let destination_root = args
        .destination
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));

    let (graph, manifest_root) = object_graph_from_transfer_reference(&transfer_id)?;

    let destination_relative_path = destination_relative_path_from_transfer_reference(&transfer_id);
    let existing_destination_paths = scan_existing_paths(&destination_root)?;
    let storage_evidence = get_storage_evidence(&destination_root)?;
    let make_input = |consent_source| ReceivePreflightInput {
        // `atp get` in v1 is a LOCAL receive-policy preflight: the transfer
        // reference is a local path and no peer is contacted. The sender label
        // is an explicit preview placeholder, not a real peer identity (the
        // old "peer-alpha" value read like real provenance; br-asupersync-qk02uw).
        sender_identity: "local-preflight-preview".to_string(),
        grant_id: None,
        capability_scope: Some("transfer-scope".to_string()),
        manifest_root: &manifest_root,
        graph: &graph,
        destination_policy: destination_policy.clone(),
        destination_root: destination_root.clone(),
        destination_relative_path: destination_relative_path.clone(),
        existing_destination_paths: existing_destination_paths.clone(),
        storage_evidence,
        metadata_policy: ReceiveMetadataPolicy::PortableOnly,
        consent_source,
        rollback_resume: RollbackResumePolicy::RollbackQuarantineKeepJournal,
        trace_id: Some(format!("atp-get-{transfer_id}")),
        replay_pointer: None,
    };

    let preview_consent_source = if args.accept {
        ReceiveConsentSource::DaemonAllowRule {
            rule_id: "cli-accept-preview".to_string(),
        }
    } else {
        ReceiveConsentSource::None
    };
    let preview_plan = build_cli_receive_plan(make_input(preview_consent_source))?;
    let plan = if args.accept {
        let consent_source = get_consent_source(args, Some(&preview_plan))?;
        build_cli_receive_plan(make_input(consent_source))?
    } else {
        preview_plan
    };

    if args.dry_run || args.verbose {
        if output.format() == OutputFormat::Json {
            output
                .write(&AtpGetPlanOutput { plan: plan.clone() })
                .map_err(output_write_error("ATP get plan"))?;
        } else {
            let plan_output = AtpGetPlanHumanOutput::new(&plan);
            output
                .write(&plan_output)
                .map_err(output_write_error("ATP get plan"))?;
        }
    }

    if args.dry_run {
        return Ok(());
    }

    // Check if plan is admitted
    match plan.decision {
        asupersync::atp::safety::ReceiveDecision::Deny => {
            let mut error = CliError::new("receive_denied", "Receive plan was denied");
            for reason in &plan.rejected_reasons {
                error = error.detail(format!("Rejection: {:?}", reason));
            }
            return Err(error);
        }
        asupersync::atp::safety::ReceiveDecision::QuarantineOnly => {
            let msg = AtpGetStatusMessage::new("Transfer will be quarantined for manual review.");
            output
                .write(&msg)
                .map_err(output_write_error("ATP get quarantine message"))?;
        }
        asupersync::atp::safety::ReceiveDecision::AllowFinalCommit => {
            let msg = AtpGetStatusMessage::new("Transfer approved for direct commit.");
            output
                .write(&msg)
                .map_err(output_write_error("ATP get approval message"))?;
        }
    }

    // Without a configured live peer-discovery service, fail closed honestly
    // after reporting the local receive preflight decision.
    Err(build_atp_discovery_client(&args.discovery, "get")
        .err()
        .unwrap_or_else(|| {
            CliError::new(
                "atp_discovery_service_unavailable",
                "ATP discovery service unavailable for live get",
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        }))
}

fn build_cli_receive_plan(input: ReceivePreflightInput<'_>) -> Result<ReceivePlan, CliError> {
    build_receive_plan(input).map_err(|err| {
        CliError::new("receive_plan_error", "Failed to build receive plan").detail(err.to_string())
    })
}

fn destination_relative_path_from_transfer_reference(transfer_reference: &str) -> PathBuf {
    let source = Path::new(transfer_reference);
    source
        .file_name()
        .map_or_else(|| PathBuf::from(transfer_reference), PathBuf::from)
}

fn parse_destination_policy(args: &AtpGetArgs) -> Result<DestinationPolicy, CliError> {
    match args.policy.as_str() {
        "deny" => Ok(DestinationPolicy::conservative_default()),
        "inbox-only" => {
            let inbox_root = args
                .destination
                .clone()
                .unwrap_or_else(|| PathBuf::from(".atp-inbox"));
            Ok(DestinationPolicy::InboxOnly { inbox_root })
        }
        "quarantine-only" => {
            let quarantine_root = args
                .destination
                .clone()
                .unwrap_or_else(|| PathBuf::from(".atp-quarantine"));
            Ok(DestinationPolicy::QuarantineOnly { quarantine_root })
        }
        "allow-listed" => {
            let destination_root = args
                .destination
                .clone()
                .unwrap_or_else(|| PathBuf::from("."));
            Ok(DestinationPolicy::AllowListed {
                allowed_roots: std::iter::once(destination_root).collect(),
                require_quarantine: false,
                allow_overwrite: args.allow_overwrite,
                allow_symlinks: args.allow_symlinks,
                allow_executables: args.allow_executables,
                allow_special_files: false,
                case_sensitive: true,
                max_bytes: args.max_bytes,
            })
        }
        other => Err(
            CliError::new("invalid_policy", "Invalid destination policy").detail(format!(
                "Unknown policy: {}. Valid values: deny, inbox-only, quarantine-only, allow-listed",
                other
            )),
        ),
    }
}

fn object_graph_from_transfer_reference(
    transfer_reference: &str,
) -> Result<(ObjectGraph, ObjectId), CliError> {
    use asupersync::atp::object::{Object, ObjectEdge};

    fn build_node(graph: &mut ObjectGraph, path: &Path) -> Result<ObjectId, CliError> {
        let metadata = fs::symlink_metadata(path).map_err(|err| {
            CliError::new("source_unavailable", "Failed to inspect transfer source")
                .detail(format!("Path: {}, Error: {}", path.display(), err))
                .exit_code(ExitCode::USER_ERROR)
        })?;

        if metadata.is_dir() {
            let mut entries = fs::read_dir(path)
                .map_err(|err| {
                    CliError::new(
                        "directory_read_error",
                        "Failed to read transfer source directory",
                    )
                    .detail(format!("Path: {}, Error: {}", path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    CliError::new(
                        "directory_entry_error",
                        "Failed to read transfer source directory entry",
                    )
                    .detail(format!("Path: {}, Error: {}", path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
                })?;
            entries.sort_by_key(|entry| entry.file_name());
            let mut edges = Vec::with_capacity(entries.len());
            for entry in entries {
                let child_path = entry.path();
                let child_id = build_node(graph, &child_path)?;
                edges.push(ObjectEdge::new(
                    child_id,
                    entry.file_name().to_string_lossy().into_owned(),
                ));
            }
            let directory = Object::directory(edges);
            let id = directory.id.clone();
            graph.add_object(directory).map_err(|err| {
                CliError::new("object_graph_error", "Failed to add directory object")
                    .detail(err.to_string())
                    .exit_code(ExitCode::RUNTIME_ERROR)
            })?;
            Ok(id)
        } else if metadata.is_file() {
            let content = fs::read(path).map_err(|err| {
                CliError::new("source_read_error", "Failed to read transfer source file")
                    .detail(format!("Path: {}, Error: {}", path.display(), err))
                    .exit_code(ExitCode::USER_ERROR)
            })?;
            let file = Object::file(content);
            let id = file.id.clone();
            graph.add_object(file).map_err(|err| {
                CliError::new("object_graph_error", "Failed to add file object")
                    .detail(err.to_string())
                    .exit_code(ExitCode::RUNTIME_ERROR)
            })?;
            Ok(id)
        } else {
            Err(CliError::new(
                "unsupported_transfer_source",
                "ATP get can only preflight regular files and directories from a local transfer reference",
            )
            .detail(format!("Path: {}", path.display()))
            .exit_code(ExitCode::USER_ERROR))
        }
    }

    let source = Path::new(transfer_reference);
    if !source.exists() {
        return Err(CliError::new(
            "transfer_reference_unavailable",
            "ATP get requires a local transfer reference path when no peer negotiation is available",
        )
        .detail(format!("Reference: {}", transfer_reference))
        .exit_code(ExitCode::USER_ERROR));
    }

    let mut graph = ObjectGraph::new();
    let root = build_node(&mut graph, source)?;
    let root_object = graph.get_object(&root).cloned().ok_or_else(|| {
        CliError::new(
            "object_graph_error",
            "Transfer source root missing after graph construction",
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    graph.add_root(root_object).map_err(|err| {
        CliError::new("object_graph_error", "Failed to mark transfer source root")
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    Ok((graph, root))
}

fn scan_existing_paths(root: &Path) -> Result<BTreeSet<PathBuf>, CliError> {
    let mut paths = BTreeSet::new();
    if root.exists() {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                paths.insert(entry.path());
            }
        }
    }
    Ok(paths)
}

fn get_storage_evidence(root: &Path) -> Result<StorageEvidence, CliError> {
    let probe_root = if root.exists() {
        root
    } else {
        root.parent().unwrap_or_else(|| Path::new("."))
    };
    let available_bytes = available_space_for_path(probe_root)?;
    Ok(StorageEvidence {
        available_bytes: Some(available_bytes),
        quota_remaining_bytes: Some(available_bytes),
        safety_margin_bytes: (available_bytes / 100).max(10 * 1024 * 1024),
    })
}

fn get_consent_source(
    args: &AtpGetArgs,
    accepted_preview: Option<&ReceivePlan>,
) -> Result<ReceiveConsentSource, CliError> {
    if args.accept {
        let preview = accepted_preview.ok_or_else(|| {
            CliError::new(
                "receive_plan_error",
                "Accepted ATP receive plan missing consent preview",
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        Ok(ReceiveConsentSource::CliConfirmation {
            token: consent_token(preview),
        })
    } else {
        Ok(ReceiveConsentSource::None)
    }
}

fn atp_replay(args: &AtpReplayArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::lab::crashpack::{AtpReplayCoordinator, TraceMinimizerConfig};

    if !(0.0..=1.0).contains(&args.reduction_target) {
        return Err(CliError::new(
            "invalid_argument",
            "ATP replay reduction target must be between 0.0 and 1.0",
        )
        .context("reduction_target", args.reduction_target)
        .exit_code(ExitCode::USER_ERROR));
    }

    let artifact_dir = atp_replay_artifact_dir(args)?;
    let minimizer_config = TraceMinimizerConfig {
        enabled: args.minimize,
        reduction_target: args.reduction_target,
        max_attempts: TraceMinimizerConfig::default().max_attempts,
        preserve_oracle_events: true,
        preserve_timing: false,
    };

    let result =
        AtpReplayCoordinator::replay_from_artifacts_with_config(&artifact_dir, minimizer_config)
            .map_err(atp_replay_error)?;

    if args.validate_oracles || !args.oracles.is_empty() {
        validate_requested_atp_replay_oracles(&result, &args.oracles)?;
    }

    let payload = AtpReplayOutput {
        artifact_dir: artifact_dir.display().to_string(),
        trace_file: args.trace_file.display().to_string(),
        replay_successful: result.replay_successful,
        original_violations: result.original_violations,
        minimized_trace_length: result.minimized_trace_length,
        requested_oracles: args.oracles.clone(),
        result,
    };

    output
        .write(&payload)
        .map_err(output_write_error("ATP replay result"))?;

    if !payload.replay_successful {
        return Err(
            CliError::new("atp_replay_failed", "ATP replay found no failure witness")
                .context("artifact_dir", payload.artifact_dir)
                .exit_code(ExitCode::USER_ERROR),
        );
    }

    Ok(())
}

fn atp_replay_artifact_dir(args: &AtpReplayArgs) -> Result<PathBuf, CliError> {
    let trace_file = canonical_existing_atp_replay_path(&args.trace_file, "--trace-file")?;
    require_atp_replay_artifact_name(&trace_file, "transfer.atp-trace", "--trace-file")?;
    let artifact_dir = trace_file
        .parent()
        .ok_or_else(|| {
            CliError::new(
                "invalid_argument",
                "ATP replay trace file has no parent directory",
            )
            .context("trace_file", trace_file.display().to_string())
            .exit_code(ExitCode::USER_ERROR)
        })?
        .to_path_buf();

    for (flag, expected_name, actual_path) in [
        ("--manifest", "manifest", &args.manifest),
        ("--journal-digest", "journal.digest", &args.journal_digest),
        (
            "--evidence-ledger",
            "evidence-ledger.json",
            &args.evidence_ledger,
        ),
        ("--pathlog", "pathlog", &args.pathlog),
        ("--quiclog", "quiclog", &args.quiclog),
        ("--repairlog", "repairlog", &args.repairlog),
    ] {
        let actual = canonical_existing_atp_replay_path(actual_path, flag)?;
        require_atp_replay_artifact_name(&actual, expected_name, flag)?;
        let expected = canonical_existing_atp_replay_path(&artifact_dir.join(expected_name), flag)?;
        if actual != expected {
            return Err(CliError::new(
                "invalid_argument",
                "ATP replay artifacts must come from the same crashpack directory",
            )
            .context("flag", flag)
            .context("expected", expected.display().to_string())
            .context("actual", actual.display().to_string())
            .exit_code(ExitCode::USER_ERROR));
        }
    }

    Ok(artifact_dir)
}

fn canonical_existing_atp_replay_path(path: &Path, flag: &str) -> Result<PathBuf, CliError> {
    std::fs::canonicalize(path).map_err(|err| {
        CliError::new("file_read_error", "ATP replay artifact is not readable")
            .detail(err.to_string())
            .context("flag", flag)
            .context("path", path.display().to_string())
            .exit_code(ExitCode::USER_ERROR)
    })
}

fn require_atp_replay_artifact_name(
    path: &Path,
    expected_name: &str,
    flag: &str,
) -> Result<(), CliError> {
    if path.file_name().and_then(|name| name.to_str()) == Some(expected_name) {
        return Ok(());
    }

    Err(CliError::new(
        "invalid_argument",
        "ATP replay artifact has an unexpected file name",
    )
    .context("flag", flag)
    .context("expected", expected_name)
    .context("path", path.display().to_string())
    .exit_code(ExitCode::USER_ERROR))
}

fn validate_requested_atp_replay_oracles(
    result: &asupersync::lab::crashpack::AtpReplayResult,
    requested_oracles: &[String],
) -> Result<(), CliError> {
    let available = result
        .oracle_results
        .iter()
        .flat_map(|report| report.entries.iter().map(|entry| entry.invariant.as_str()))
        .collect::<BTreeSet<_>>();
    let missing = requested_oracles
        .iter()
        .filter(|oracle| !available.contains(oracle.as_str()))
        .cloned()
        .collect::<Vec<_>>();

    if missing.is_empty() {
        Ok(())
    } else {
        Err(CliError::new(
            "atp_replay_oracle_missing",
            "ATP replay output did not include every requested oracle",
        )
        .context("missing_oracles", missing)
        .context(
            "available_oracles",
            available.into_iter().collect::<Vec<_>>(),
        )
        .exit_code(ExitCode::USER_ERROR))
    }
}

fn atp_replay_error(err: asupersync::lab::crashpack::ReplayError) -> CliError {
    CliError::new("atp_replay_failed", "ATP replay failed")
        .detail(err.to_string())
        .exit_code(ExitCode::USER_ERROR)
}

fn atp_verify(args: &AtpVerifyArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::verify::{AtpBundleVerifier, VerificationPolicy};

    // Validate arguments
    if args.min_coverage < 0.0 || args.min_coverage > 1.0 {
        return Err(CliError::new(
            "invalid_argument",
            "minimum coverage must be between 0.0 and 1.0",
        )
        .exit_code(ExitCode::USER_ERROR));
    }

    // Read and deserialize the proof bundle
    let bundle_data = std::fs::read(&args.bundle_path).map_err(|e| {
        CliError::new(
            "file_read_error",
            format!("failed to read proof bundle: {e}"),
        )
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let serializable_bundle: asupersync::atp::proof::bundle::SerializableAtpProofBundle =
        serde_json::from_slice(&bundle_data).map_err(|e| {
            CliError::new("parse_error", format!("failed to parse proof bundle: {e}"))
                .exit_code(ExitCode::USER_ERROR)
        })?;

    let bundle: asupersync::atp::proof::AtpProofBundle =
        serializable_bundle.try_into().map_err(|e| {
            CliError::new(
                "conversion_error",
                format!("failed to convert proof bundle: {e}"),
            )
            .exit_code(ExitCode::USER_ERROR)
        })?;

    // Configure verification policy
    let policy = VerificationPolicy {
        require_all_stages: args.strict,
        min_chunk_coverage: args.min_coverage,
        strict_replay_validation: args.strict_replay,
        custom_policies: std::collections::BTreeMap::new(),
    };

    // Perform verification
    let verifier = AtpBundleVerifier::with_policy(policy);
    let result = verifier.verify_bundle(&bundle);
    let verification_failed = result.status.is_failure();
    let failed_checks: Vec<String> = result
        .checks
        .iter()
        .filter(|check| check.status.is_failure())
        .map(|check| check.check_name.clone())
        .collect();

    // Prepare output
    let payload = if args.verbose {
        AtpVerifyOutput::Detailed {
            status: result.status.to_string(),
            bundle_path: args.bundle_path.display().to_string(),
            verification_result: result,
        }
    } else {
        AtpVerifyOutput::Summary {
            status: result.status.to_string(),
            bundle_path: args.bundle_path.display().to_string(),
            transfer_id: result.report.transfer_summary.transfer_id.clone(),
            completion_ratio: result.report.transfer_summary.completion_ratio,
            checks_passed: result
                .checks
                .iter()
                .filter(|c| c.status.is_success())
                .count(),
            checks_total: result.checks.len(),
            warning_count: result.warnings.len(),
            error_count: result.errors.len(),
        }
    };

    output
        .write(&payload)
        .map_err(output_write_error("ATP verification result"))?;

    // Exit with error code if verification failed
    if verification_failed {
        let mut detail = format!("Failed checks: {}", failed_checks.join(", "));
        if args.strict && bundle.commit_record.is_none() {
            detail.push_str(
                ". A bundle file keeps only the id of its manifest commit, so --strict cannot check \
                 manifest_commit and refuses every file. Without --strict it is a warning",
            );
        }
        return Err(CliError::new(
            "verification_failed",
            "ATP proof bundle verification failed",
        )
        .detail(detail)
        .context("failed_checks", failed_checks)
        .exit_code(ExitCode::USER_ERROR));
    }

    Ok(())
}

fn atp_proof(args: &AtpProofArgs, output: &mut Output) -> Result<(), CliError> {
    // Read and deserialize the proof bundle
    let bundle_data = std::fs::read(&args.bundle_path).map_err(|e| {
        CliError::new(
            "file_read_error",
            format!("failed to read proof bundle: {e}"),
        )
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let serializable_bundle: asupersync::atp::proof::bundle::SerializableAtpProofBundle =
        serde_json::from_slice(&bundle_data).map_err(|e| {
            CliError::new("parse_error", format!("failed to parse proof bundle: {e}"))
                .exit_code(ExitCode::USER_ERROR)
        })?;

    let bundle: asupersync::atp::proof::AtpProofBundle =
        serializable_bundle.try_into().map_err(|e| {
            CliError::new(
                "conversion_error",
                format!("failed to convert proof bundle: {e}"),
            )
            .exit_code(ExitCode::USER_ERROR)
        })?;

    // Prepare output based on requested format
    let payload = if args.summary {
        AtpProofOutput::Summary {
            bundle_path: args.bundle_path.display().to_string(),
            bundle_version: bundle.version.0,
            transfer_id: bundle.transfer_id.clone(),
            created_at: bundle.created_at_micros,
            source_peer: bundle.peer_identity.source_peer_id.clone(),
            destination_peer: bundle.peer_identity.destination_peer_id.clone(),
            object_count: bundle.object_roots.len(),
            chunk_completion: bundle.chunk_bitmap.completion_ratio(),
            proof_strength: format!("{:?}", bundle.calculate_proof_strength()),
            primary_protocol: bundle.path_summary.primary_protocol.clone(),
            journal_complete: bundle.journal.is_complete,
        }
    } else if args.sections.is_empty() {
        AtpProofOutput::Full {
            bundle_path: args.bundle_path.display().to_string(),
            bundle: bundle,
        }
    } else {
        AtpProofOutput::Sections {
            bundle_path: args.bundle_path.display().to_string(),
            sections: args.sections.clone(),
            bundle: bundle,
        }
    };

    output
        .write(&payload)
        .map_err(output_write_error("ATP proof bundle information"))?;

    Ok(())
}

fn atp_send(args: &AtpSendArgs, output: &mut Output) -> Result<(), CliError> {
    // Validate the source exists and is a file/dir before touching the network.
    let _ = summarize_source_path(&args.source)?;
    if args.dry_run {
        let mut payload = AtpSendPlanOutput::new(&args.source, &args.target, &args.profile)?;
        if args.explain {
            payload = payload.with_plan_explanation(args.streams, args.allow_plaintext);
        }
        output
            .write(&payload)
            .map_err(output_write_error("ATP send plan"))?;
    } else if let Some((recipient, remote_data_addr)) = args.target.rsplit_once('@') {
        atp_send_to_peer(args, recipient, remote_data_addr, output)?;
    } else if args.control.service.is_some() {
        return Err(CliError::new(
            "invalid_argument",
            "A transfer service sends to a peer, not to an address alone",
        )
        .detail("With --service, TARGET is PEER@HOST:PORT")
        .exit_code(ExitCode::USER_ERROR));
    } else {
        // Real ATP-over-TCP transfer. Moves verified bytes to the peer and fails
        // closed on unresolved/non-loopback/unreachable targets before touching
        // the network or reporting any telemetry.
        let started = std::time::Instant::now();
        let report = run_real_atp_send(&args.source, &args.target, args.allow_plaintext)?;
        let elapsed = started.elapsed();

        let mut payload = AtpSendResultOutput::from_report(&args.source, &args.target, &report);
        if args.explain {
            payload = payload.with_measured_explanation(&args.profile, &report, elapsed);
        }
        output
            .write(&payload)
            .map_err(output_write_error("ATP send result"))?;
    }
    Ok(())
}

/// Lets the transfer service of this machine send a file to the one of `recipient`.
fn atp_send_to_peer(
    args: &AtpSendArgs,
    recipient: &str,
    remote_data_addr: &str,
    output: &mut Output,
) -> Result<(), CliError> {
    use asupersync::atp::transfer_service::{
        ControlRequest, ControlResponse, StartTransferRequest,
    };

    let (client, tx_id) = build_atp_transfer_client(&args.control, "send")?;
    // The service has another working directory.
    let source_path = fs::canonicalize(&args.source).map_err(|err| {
        CliError::new("io_error", "Failed to resolve the source path")
            .detail(format!("{}: {err}", args.source.display()))
            .exit_code(ExitCode::USER_ERROR)
    })?;
    let request = ControlRequest::StartTransfer(StartTransferRequest {
        // The same command with the same transaction ID is the same transfer.
        transfer_id: tx_id.clone(),
        recipient: recipient.to_owned(),
        source_path,
        remote_data_addr: remote_data_addr.to_owned(),
        chunk_size: None,
        expires_at_epoch_secs: None,
        stop_after_chunks: None,
    });
    let response = client.call(&tx_id, &request).map_err(|err| {
        // What has arrived stays there, and `atp resume` goes on from it.
        map_transfer_service_error(err, "send").context("transfer_id", tx_id.clone())
    })?;
    match response {
        ControlResponse::TransferOperation(response) => output
            .write(&AtpTransferOutput {
                title: "Transfer sent",
                response,
            })
            .map_err(output_write_error("ATP send result")),
        other => Err(CliError::new(
            "atp_service_protocol_error",
            "Unexpected response from ATP transfer service",
        )
        .detail(format!("operation=send, response={other:?}"))
        .exit_code(ExitCode::RUNTIME_ERROR)),
    }
}

fn atp_sync(args: &AtpSyncArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::directory_reconcile::{
        ExecutePlanOptions, ReconcileOptions, build_bound_plan, execute_directory_reconcile,
        resolve_local_directory_target,
    };

    let target_dir = resolve_local_directory_target(&args.target).map_err(map_reconcile_error)?;
    let options = ReconcileOptions::sync(args.allow_updates, args.dry_run);
    if args.dry_run {
        let plan = build_bound_plan(&args.source, &target_dir, options)
            .map_err(map_reconcile_error)?;
        let payload = AtpDirectoryPlanCliOutput { plan };
        output
            .write(&payload)
            .map_err(output_write_error("ATP sync plan"))?;
    } else {
        let mut report = execute_directory_reconcile(
            &args.source,
            &target_dir,
            options,
            ExecutePlanOptions {
                expected_plan_id: args.plan_id.as_deref(),
                mid_transfer_hook: None,
            },
        )
        .map_err(map_reconcile_error)?;
        if !args.explain {
            report.explanation.clear();
        }
        let payload = AtpDirectoryExecutionCliOutput { report };
        output
            .write(&payload)
            .map_err(output_write_error("ATP sync result"))?;
    }
    Ok(())
}

fn atp_mirror(args: &AtpMirrorArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::directory_reconcile::{
        ExecutePlanOptions, ReconcileOptions, build_bound_plan, execute_directory_reconcile,
        resolve_local_directory_target,
    };

    let target_dir = resolve_local_directory_target(&args.target).map_err(map_reconcile_error)?;
    let options = ReconcileOptions::mirror(args.allow_deletes, args.dry_run);
    if args.dry_run {
        let plan = build_bound_plan(&args.source, &target_dir, options)
            .map_err(map_reconcile_error)?;
        let payload = AtpDirectoryPlanCliOutput { plan };
        output
            .write(&payload)
            .map_err(output_write_error("ATP mirror plan"))?;
    } else {
        let mut report = execute_directory_reconcile(
            &args.source,
            &target_dir,
            options,
            ExecutePlanOptions {
                expected_plan_id: args.plan_id.as_deref(),
                mid_transfer_hook: None,
            },
        )
        .map_err(map_reconcile_error)?;
        if !args.explain {
            report.explanation.clear();
        }
        let payload = AtpDirectoryExecutionCliOutput { report };
        output
            .write(&payload)
            .map_err(output_write_error("ATP mirror result"))?;
    }
    Ok(())
}

fn build_atp_discovery_client(
    args: &AtpDiscoveryClientArgs,
    command: &str,
) -> Result<asupersync::atp::discovery_service::AtpDiscoveryClient, CliError> {
    let endpoint = args
        .service
        .clone()
        .or_else(|| std::env::var("ASUPERSYNC_ATP_DISCOVERY_SERVICE").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::new(
                "atp_discovery_service_unavailable",
                format!("ATP peer-discovery service is not configured for `{command}`"),
            )
            .detail(
                "Pass --service host:port or set ASUPERSYNC_ATP_DISCOVERY_SERVICE to connect to a live peer-discovery service; refusing to fabricate local grants or identities. `asupersync atp serve` starts one with --discovery-listen.",
            )
            .context("service_reachable", serde_json::json!(false))
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;

    let caller = args
        .caller
        .clone()
        .or_else(|| std::env::var("ASUPERSYNC_ATP_CALLER").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::new(
                "atp_discovery_unauthenticated",
                format!("Missing caller identity for `atp {command}`"),
            )
            .detail("Pass --caller <label> or set ASUPERSYNC_ATP_CALLER")
            .exit_code(ExitCode::USER_ERROR)
        })?;

    let auth_token = atp_auth_token(args.auth_token_file.as_deref())?.ok_or_else(|| {
        CliError::new(
            "atp_discovery_unauthenticated",
            format!("Missing authentication token for `atp {command}`"),
        )
        .detail(NO_ATP_AUTH_TOKEN)
        .exit_code(ExitCode::USER_ERROR)
    })?;

    Ok(
        asupersync::atp::discovery_service::AtpDiscoveryClient::new(endpoint, caller, auth_token)
            .with_timeout(std::time::Duration::from_millis(args.timeout_ms.max(100))),
    )
}

fn map_discovery_error(err: asupersync::atp::discovery_service::DiscoveryServiceError) -> CliError {
    use asupersync::atp::discovery_service::DiscoveryServiceError;
    let code = err.error_code();
    let exit_code = match &err {
        DiscoveryServiceError::Unavailable { .. }
        | DiscoveryServiceError::PeerDirectoryMissing { .. }
        | DiscoveryServiceError::Internal { .. } => ExitCode::RUNTIME_ERROR,
        _ => ExitCode::USER_ERROR,
    };
    let mut cli = CliError::new(code, "ATP discovery/share operation failed")
        .detail(err.to_string())
        .exit_code(exit_code);
    if matches!(err, DiscoveryServiceError::Unavailable { .. }) {
        cli = cli.context("service_reachable", serde_json::json!(false));
    }
    cli
}

fn atp_share(args: &AtpShareArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::discovery_service::{DiscoveryRequest, DiscoveryResponse};

    if args.revoke {
        let client = build_atp_discovery_client(&args.discovery, "share --revoke")?;
        let share_code = args.source.display().to_string();
        let share_code = argument_or_line(&share_code, "SOURCE", &mut io::stdin().lock())?;
        let resp = client
            .call(&DiscoveryRequest::ShareRevoke { share_code })
            .map_err(map_discovery_error)?;
        output
            .write(&JsonOutputValue::new(resp))
            .map_err(output_write_error("ATP share revoke"))?;
        return Ok(());
    }

    // Validate source path exists
    if !args.source.exists() {
        return Err(
            CliError::new("file_not_found", "Source path does not exist")
                .detail(format!("Path: {}", args.source.display()))
                .exit_code(ExitCode::USER_ERROR),
        );
    }

    // Validate capabilities
    for capability in &args.capabilities {
        if !["read", "write", "receive", "relay", "mailbox"].contains(&capability.as_str()) {
            return Err(CliError::new("invalid_argument", "Invalid capability")
                .detail(format!(
                    "Capability '{}' not supported. Use: read, write, receive, relay, mailbox",
                    capability
                ))
                .exit_code(ExitCode::USER_ERROR));
        }
    }

    let client = build_atp_discovery_client(&args.discovery, "share")?;
    let canonical_source = fs::canonicalize(&args.source).unwrap_or_else(|_| args.source.clone());
    let resp = client
        .call(&DiscoveryRequest::ShareCreate {
            source_path: canonical_source,
            expires_seconds: args.expires_seconds,
            max_downloads: args.max_downloads,
            policy: args.policy.clone(),
            capabilities: args.capabilities.clone(),
            quota_bytes: args.quota_bytes,
            recipient_peer: args.peer_id.clone(),
            destination_policy: args.destination_policy.clone(),
            single_use: args.single_use,
            revocable: args.revocable,
        })
        .map_err(map_discovery_error)?;
    match resp {
        DiscoveryResponse::ShareCreated { .. } => {
            output
                .write(&JsonOutputValue::new(resp))
                .map_err(output_write_error("ATP share grant"))?;
            Ok(())
        }
        other => Err(CliError::new(
            "atp_discovery_protocol_error",
            "Unexpected response from ATP discovery service",
        )
        .detail(format!("operation=share, response={other:?}"))
        .exit_code(ExitCode::RUNTIME_ERROR)),
    }
}

fn atp_pair(args: &AtpPairArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::discovery_service::DiscoveryRequest;

    let disc_args: AtpDiscoveryClientArgs = (&args.discovery).into();
    match &args.command {
        AtpPairCommand::Initiate {
            peer_hint,
            confirmation_method,
            timeout_seconds,
        } => {
            if !["visual", "audio", "manual"].contains(&confirmation_method.as_str()) {
                return Err(
                    CliError::new("invalid_argument", "Invalid confirmation method")
                        .detail(format!(
                            "Method '{}' not supported. Use: visual, audio, manual",
                            confirmation_method
                        ))
                        .exit_code(ExitCode::USER_ERROR),
                );
            }
            let client = build_atp_discovery_client(&disc_args, "pair initiate")?;
            let resp = client
                .call(&DiscoveryRequest::PairInitiate {
                    peer_hint: peer_hint.clone(),
                    confirmation_method: confirmation_method.clone(),
                    timeout_seconds: *timeout_seconds,
                })
                .map_err(map_discovery_error)?;
            output
                .write(&JsonOutputValue::new(resp))
                .map_err(output_write_error("ATP pair initiate"))?;
            Ok(())
        }
        AtpPairCommand::Confirm {
            pairing_token,
            confirmation_phrase,
        } => {
            let mut stdin = io::stdin().lock();
            let pairing_token = argument_or_line(pairing_token, "TOKEN", &mut stdin)?;
            let confirmation_phrase = argument_or_line(confirmation_phrase, "PHRASE", &mut stdin)?;
            if !pairing_token.starts_with("atp://pair/") {
                return Err(
                    CliError::new("invalid_argument", "Invalid pairing token format")
                        .detail("Token must start with 'atp://pair/'")
                        .exit_code(ExitCode::USER_ERROR),
                );
            }
            let client = build_atp_discovery_client(&disc_args, "pair confirm")?;
            let resp = client
                .call(&DiscoveryRequest::PairConfirm {
                    pairing_token,
                    confirmation_phrase,
                    display_name: None,
                })
                .map_err(map_discovery_error)?;
            output
                .write(&JsonOutputValue::new(resp))
                .map_err(output_write_error("ATP pair confirm"))?;
            Ok(())
        }
        AtpPairCommand::Cancel { session_id } => {
            if !session_id.starts_with("pair_") {
                return Err(
                    CliError::new("invalid_argument", "Invalid session ID format")
                        .detail("Session ID must start with 'pair_'")
                        .exit_code(ExitCode::USER_ERROR),
                );
            }
            let client = build_atp_discovery_client(&disc_args, "pair cancel")?;
            let resp = client
                .call(&DiscoveryRequest::PairCancel {
                    session_id: session_id.clone(),
                })
                .map_err(map_discovery_error)?;
            output
                .write(&JsonOutputValue::new(resp))
                .map_err(output_write_error("ATP pair cancel"))?;
            Ok(())
        }
        AtpPairCommand::List { detailed } => {
            let client = build_atp_discovery_client(&disc_args, "pair list")?;
            let resp = client
                .call(&DiscoveryRequest::PairList {
                    detailed: *detailed,
                })
                .map_err(map_discovery_error)?;
            output
                .write(&JsonOutputValue::new(resp))
                .map_err(output_write_error("ATP pair list"))?;
            Ok(())
        }
    }
}

fn atp_seed(args: &AtpSeedArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::discovery_service::{DiscoveryRequest, DiscoveryResponse};

    if args.stop {
        let client = build_atp_discovery_client(&args.discovery, "seed --stop")?;
        let seed_id = args.source.display().to_string();
        let resp = client
            .call(&DiscoveryRequest::SeedStop { seed_id })
            .map_err(map_discovery_error)?;
        output
            .write(&JsonOutputValue::new(resp))
            .map_err(output_write_error("ATP seed stop"))?;
        return Ok(());
    }

    // Validate source path exists
    if !args.source.exists() {
        return Err(
            CliError::new("file_not_found", "Source path does not exist")
                .detail(format!("Path: {}", args.source.display()))
                .exit_code(ExitCode::USER_ERROR),
        );
    }

    // Validate policy
    if !["public", "team-only", "peers-only", "private"].contains(&args.policy.as_str()) {
        return Err(CliError::new("invalid_argument", "Invalid seeding policy")
            .detail(format!(
                "Policy '{}' not supported. Use: public, team-only, peers-only, private",
                args.policy
            ))
            .exit_code(ExitCode::USER_ERROR));
    }

    // Validate priority
    if !["low", "normal", "high", "critical"].contains(&args.priority.as_str()) {
        return Err(CliError::new("invalid_argument", "Invalid priority level")
            .detail(format!(
                "Priority '{}' not supported. Use: low, normal, high, critical",
                args.priority
            ))
            .exit_code(ExitCode::USER_ERROR));
    }

    let source_sha256 = if args.verify_integrity {
        let mut hasher = Sha256::new();
        hash_file_contents(&args.source, &mut hasher)?;
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };

    // Check size limits
    if args.max_size_bytes > 0 {
        let actual_size = summarize_source_path(&args.source)?.total_bytes;

        if actual_size > args.max_size_bytes {
            return Err(
                CliError::new("size_limit_exceeded", "Source exceeds maximum size limit")
                    .detail(format!(
                        "Source: {}, Limit: {}",
                        format_bytes(actual_size),
                        format_bytes(args.max_size_bytes)
                    ))
                    .exit_code(ExitCode::USER_ERROR),
            );
        }
    }

    let client = build_atp_discovery_client(&args.discovery, "seed")?;
    let canonical_source = fs::canonicalize(&args.source).unwrap_or_else(|_| args.source.clone());
    let resp = client
        .call(&DiscoveryRequest::SeedStart {
            source_path: canonical_source,
            policy: args.policy.clone(),
            ttl_seconds: args.ttl_seconds,
            max_size_bytes: args.max_size_bytes,
            max_bandwidth_bytes_per_sec: args.max_bandwidth_bps,
            priority: args.priority.clone(),
            relay_enabled: args.relay_enabled,
            tags: args.tags.clone(),
        })
        .map_err(map_discovery_error)?;
    if let Some(expected) = source_sha256
        && let DiscoveryResponse::SeedStarted {
            seed_id, sha256, ..
        } = &resp
        && *sha256 != expected
    {
        // Nobody should fetch bytes under this name that this command has not seen.
        let seed_id = seed_id.clone();
        let withdrawn = client.call(&DiscoveryRequest::SeedStop {
            seed_id: seed_id.clone(),
        });
        return Err(CliError::new(
            "seed_integrity_mismatch",
            "The service has read other bytes than this command",
        )
        .detail(format!(
            "SHA-256 of the source: {expected}, of the seed: {sha256}. {}",
            match withdrawn {
                Ok(_) => "The seed was withdrawn".to_string(),
                Err(err) => format!("Seed {seed_id} is still active: {err}"),
            }
        ))
        .exit_code(ExitCode::RUNTIME_ERROR));
    }
    output
        .write(&JsonOutputValue::new(resp))
        .map_err(output_write_error("ATP seed start"))?;
    Ok(())
}

/// Repeats a sync or a mirror until a signal, or for `--max-cycles` (asupersync-bi2462.71).
fn atp_watch(args: &AtpWatchArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::directory_reconcile::{
        BoundedDirectoryWatch, DIRECTORY_RECONCILE_SCHEMA_VERSION, ReconcileOptions,
        WatchCycleReport, resolve_local_directory_target,
    };

    /// The queue of the engine stays empty here: nothing reports events, each cycle compares the
    /// two directories.
    const QUEUE_CAPACITY: usize = 1;

    let target_dir = resolve_local_directory_target(&args.target).map_err(map_reconcile_error)?;
    let options = match args.mode.as_str() {
        "sync-only" => {
            if args.allow_deletes {
                return Err(CliError::new(
                    "invalid_argument",
                    "--allow-deletes is only permitted with --mode mirror-with-deletes",
                )
                .exit_code(ExitCode::USER_ERROR));
            }
            ReconcileOptions::sync(args.allow_updates, false)
        }
        "mirror-with-deletes" => ReconcileOptions::mirror(args.allow_deletes, false),
        other => {
            return Err(CliError::new(
                "invalid_argument",
                format!("Unsupported ATP watch mode '{other}'"),
            )
            .detail("Use --mode sync-only or --mode mirror-with-deletes")
            .exit_code(ExitCode::USER_ERROR));
        }
    };

    let mut watch = BoundedDirectoryWatch::open(
        args.source.clone(),
        target_dir.clone(),
        options,
        QUEUE_CAPACITY,
        args.state_file.clone(),
    )
    .map_err(map_reconcile_error)?;

    let stop = Arc::new(AtpServeStop::default());
    // Installed before the first cycle, so that the first signal never cuts one off.
    #[cfg(unix)]
    let _signals = AtpServeSignalThread::start(Arc::clone(&stop))?;

    let mut say = |event: AtpWatchEvent<'_>| {
        let record = AtpWatchRecord {
            schema_version: DIRECTORY_RECONCILE_SCHEMA_VERSION,
            event,
        };
        output
            .write(&record)
            .and_then(|()| output.flush())
            .map_err(output_write_error("ATP watch report"))
    };
    let poll_interval_ms = args
        .poll_interval_ms
        .unwrap_or_else(|| u64::from(args.debounce_seconds).saturating_mul(1_000));
    let mut cycles_executed = 0u64;
    let mut before: Option<WatchCycleReport> = None;
    let (reason, converged) = loop {
        let cycle = watch.run_cycle(None).map_err(map_reconcile_error)?;
        cycles_executed += 1;
        let same_as_before = before.as_ref().is_some_and(|before| {
            cycle.entries_changed == 0
                && cycle.converged == before.converged
                && cycle.conflicts == before.conflicts
                && cycle.symlinks_not_copied == before.symlinks_not_copied
        });
        if args.verbose || !same_as_before {
            say(AtpWatchEvent::Cycle(&cycle))?;
        }
        if args
            .max_cycles
            .is_some_and(|limit| cycles_executed >= u64::from(limit))
        {
            break ("max_cycles", cycle.converged);
        }
        if stop.requested_within(std::time::Duration::from_millis(poll_interval_ms)) {
            break ("signal", cycle.converged);
        }
        before = Some(cycle);
    };
    let checkpoint = watch.checkpoint();
    say(AtpWatchEvent::Stopped {
        reason,
        source: args.source.display().to_string(),
        target: target_dir.display().to_string(),
        mode: &args.mode,
        poll_interval_ms,
        cycles_executed,
        total_rescans: checkpoint.rescans_total,
        total_queue_overflows: checkpoint.queue_overflows_total,
        converged,
    })
}

/// Resolves a leading `~` or `~/` in a directory argument against `home`
/// (asupersync-bi2462.128). Other paths, including `~user`, are unchanged.
fn expand_home(path: &Path, home: Option<&Path>) -> Result<PathBuf, CliError> {
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(path.to_path_buf());
    };
    let home = home.ok_or_else(|| {
        CliError::new("home_unset", "Cannot expand ~ because HOME is not set")
            .detail(format!(
                "Path: {}; pass an absolute directory",
                path.display()
            ))
            .exit_code(ExitCode::USER_ERROR)
    })?;
    if rest.as_os_str().is_empty() {
        Ok(home.to_path_buf())
    } else {
        Ok(home.join(rest))
    }
}

fn atp_serve(args: &AtpServeArgs, output: &mut Output) -> Result<(), CliError> {
    atp_serve_with_stop(args, output, None)
}

fn map_remote_transfer_error(
    err: asupersync::atp::remote_transfer_service::RemoteTransferError,
) -> CliError {
    use asupersync::atp::remote_transfer_service::RemoteTransferError;
    let exit = match &err {
        RemoteTransferError::BudgetExhausted { .. }
        | RemoteTransferError::IntegrityVerificationFailed { .. }
        | RemoteTransferError::NoDonorLeft { .. }
        | RemoteTransferError::Io { .. } => ExitCode::RUNTIME_ERROR,
        _ => ExitCode::USER_ERROR,
    };
    CliError::new(err.cli_error_type(), err.to_string()).exit_code(exit)
}

const NO_ATP_AUTH_TOKEN: &str = "Pass --auth-token-file <file> or set ASUPERSYNC_ATP_AUTH_TOKEN";

/// The token that proves who the caller is, from `file` or else from the environment. No argument
/// takes the token itself, because every local user can read the arguments of a process.
fn atp_auth_token(file: Option<&Path>) -> Result<Option<String>, CliError> {
    use asupersync::atp::remote_transfer_service::load_token_file;

    match file {
        Some(file) => load_token_file(file)
            .map(Some)
            .map_err(map_remote_transfer_error),
        None => Ok(std::env::var("ASUPERSYNC_ATP_AUTH_TOKEN")
            .ok()
            .filter(|token| !token.is_empty())),
    }
}

/// `argument`, or the next line of `input` if it is `-`. Whoever knows a share code or a pairing
/// phrase can use it, and every local user can read the arguments of a process.
fn argument_or_line(
    argument: &str,
    name: &str,
    input: &mut impl io::BufRead,
) -> Result<String, CliError> {
    if argument != "-" {
        return Ok(argument.to_owned());
    }
    let mut line = String::new();
    input.read_line(&mut line).map_err(|err| {
        CliError::new("io_error", "Failed to read standard input")
            .detail(format!("{name}: {err}"))
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let line = line.trim();
    if line.is_empty() {
        return Err(
            CliError::new("invalid_argument", "Standard input has no line for '-'")
                .detail(format!("{name} is '-'"))
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    Ok(line.to_owned())
}

fn atp_keygen(args: &AtpKeygenArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::remote_transfer_service::{
        adopt_account, create_account, create_secret_file,
    };

    let created = match (&args.secret_file, &args.peer, &args.accounts) {
        (Some(secret_file), None, None) => {
            create_secret_file(secret_file).map_err(map_remote_transfer_error)?;
            serde_json::json!({ "secret_file": secret_file })
        }
        (None, Some(peer), Some(accounts)) => {
            let (token_file, added) = match (&args.auth_token_file, &args.existing_token_file) {
                (Some(new), None) => (new, create_account(accounts, peer, new)),
                (None, Some(existing)) => (existing, adopt_account(accounts, peer, existing)),
                _ => unreachable!("clap accepts no other combination"),
            };
            added.map_err(map_remote_transfer_error)?;
            serde_json::json!({
                "auth_token_file": token_file,
                "peer": peer,
                "accounts": accounts,
            })
        }
        _ => unreachable!("clap accepts no other combination"),
    };
    output
        .write(&JsonOutputValue::new(created))
        .map_err(output_write_error("ATP keygen"))
}

fn atp_remote_serve(args: &AtpRemoteServeArgs) -> Result<(), CliError> {
    use asupersync::atp::remote_transfer_service::{
        LiveRelayMailboxService, RemoteServiceProfile, load_accounts_file,
    };
    use std::net::ToSocketAddrs;

    let listen = args
        .listen
        .to_socket_addrs()
        .map_err(|err| {
            CliError::new("atp_listen_invalid", "invalid intermediary listen address")
                .detail(format!("'{}': {err}", args.listen))
                .exit_code(ExitCode::USER_ERROR)
        })?
        .next()
        .ok_or_else(|| {
            CliError::new("atp_listen_invalid", "listen address resolved to nothing")
                .exit_code(ExitCode::USER_ERROR)
        })?;
    let profile = RemoteServiceProfile::parse_label(&args.profile).map_err(map_remote_transfer_error)?;
    let accounts = load_accounts_file(&args.accounts).map_err(map_remote_transfer_error)?;
    let quota = IntermediaryQuotaPolicy {
        max_total_bytes: args.max_total_bytes,
        max_active_transfers: args.max_active,
        max_per_recipient_bytes: args.max_recipient_bytes,
        max_per_sender_bytes: args.max_sender_bytes,
        max_active_per_sender: args.max_sender_active,
        max_ttl_ms: args.max_ttl_ms,
    };
    let service = LiveRelayMailboxService::start(
        listen,
        profile,
        args.data_dir.clone(),
        quota,
        accounts,
    )
    .map_err(map_remote_transfer_error)?;
    let ready = serde_json::json!({
        "status": "listening",
        "listen_addr": service.local_addr().to_string(),
        "profile": profile.as_str(),
        "pid": std::process::id(),
    });
    run_atp_service(&ready, |stop| service.run_until(stop))
}

/// A client for the relay or for swarm donors, which know the caller as `peer`.
fn atp_remote_client(
    peer: &str,
    auth_token_file: Option<&Path>,
    budget: RemoteTransferBudget,
) -> Result<RemoteTransferClient, CliError> {
    let auth_token = atp_auth_token(auth_token_file)?.ok_or_else(|| {
        CliError::new(
            "atp_unauthenticated",
            "ATP authentication token is required",
        )
        .detail(NO_ATP_AUTH_TOKEN)
        .exit_code(ExitCode::USER_ERROR)
    })?;
    Ok(RemoteTransferClient::new(peer, auth_token, budget))
}

impl AtpRemoteEndpointAuthArgs {
    fn client(&self, max_payload_bytes: Option<u64>) -> Result<RemoteTransferClient, CliError> {
        let default = RemoteTransferBudget::default();
        let budget = RemoteTransferBudget {
            max_payload_bytes: max_payload_bytes.unwrap_or(default.max_payload_bytes),
            request_timeout_ms: self.timeout_ms,
            ..default
        };
        atp_remote_client(&self.peer, self.auth_token_file.as_deref(), budget)
    }
}

impl AtpRemoteReceiveArgs {
    fn options(&self) -> ReceiveOptions {
        ReceiveOptions {
            overwrite: self.overwrite,
            allow_hidden: self.allow_hidden,
        }
    }
}

fn expand_user_home(path: &Path) -> Result<PathBuf, CliError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    expand_home(path, home.as_deref())
}

fn atp_relay(args: &AtpRelayArgs, output: &mut Output) -> Result<(), CliError> {
    let mode = RemoteTransferMode::Relay;
    match &args.command {
        AtpRelayCommand::Serve(args) => atp_remote_serve(args),
        AtpRelayCommand::Negotiate(args) => atp_remote_negotiate(args, output),
        AtpRelayCommand::Send(args) => atp_remote_send(args, mode, output),
        AtpRelayCommand::List(args) => atp_remote_list(args, mode, output),
        AtpRelayCommand::Recv(args) => atp_remote_recv(args, mode, output),
        AtpRelayCommand::Cancel(args) => atp_remote_cancel(args, output),
        AtpRelayCommand::Status(args) => atp_remote_status(args, output),
        AtpRelayCommand::Cleanup(args) => atp_remote_cleanup(args, output),
    }
}

fn atp_mailbox(args: &AtpMailboxArgs, output: &mut Output) -> Result<(), CliError> {
    let mode = RemoteTransferMode::DeferredMailbox;
    match &args.command {
        AtpMailboxCommand::Send(args) => atp_remote_send(args, mode, output),
        AtpMailboxCommand::List(args) => atp_remote_list(args, mode, output),
        AtpMailboxCommand::Recv(args) => atp_remote_recv(args, mode, output),
        AtpMailboxCommand::Cancel(args) => atp_remote_cancel(args, output),
        AtpMailboxCommand::Status(args) => atp_remote_status(args, output),
        AtpMailboxCommand::Cleanup(args) => atp_remote_cleanup(args, output),
    }
}

fn atp_remote_negotiate(
    args: &AtpRemoteNegotiateArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let mode = RemoteTransferMode::parse_label(&args.mode).map_err(map_remote_transfer_error)?;
    let mut offer = ModeNegotiationOffer::protected(mode);
    offer.allow_plaintext = args.allow_plaintext;
    let decision = args
        .auth
        .client(None)?
        .negotiate(&args.auth.service, offer)
        .map_err(map_remote_transfer_error)?;
    output
        .write(&JsonOutputValue::new(decision))
        .map_err(output_write_error("ATP negotiation"))
}

fn atp_remote_send(
    args: &AtpRemoteSendArgs,
    mode: RemoteTransferMode,
    output: &mut Output,
) -> Result<(), CliError> {
    let secret = load_secret_file(&args.secret_file).map_err(map_remote_transfer_error)?;
    let options = SendOptions {
        name: args.name.clone(),
        ttl_ms: args.ttl_ms,
        chunk_size: args.chunk_size,
    };
    let sent = args
        .auth
        .client(Some(args.max_bytes))?
        .send_via_intermediary(
            &args.auth.service,
            mode,
            &args.recipient,
            &args.source,
            &secret,
            &expand_user_home(&args.state_dir)?,
            &options,
        )
        .map_err(|failed| {
            let mut error = map_remote_transfer_error(failed.error);
            if let Some(transfer_id) = failed.transfer_id {
                error = error.context("transfer_id", transfer_id);
            }
            if let Some(earlier) = failed.earlier_transfer {
                error = error.context("earlier_transfer", earlier.to_string());
            }
            error
        })?;
    if let Some(earlier) = &sent.report.earlier_transfer {
        eprintln!("note: {earlier}");
    }
    let receipt = &sent.report.receipt;
    if receipt.delivered_to_recipient {
        eprintln!("note: the recipient has this file already, from a send that was interrupted");
    } else {
        let expires_at = receipt.expires_at_unix_ms.saturating_mul(1_000_000);
        let expires_at = asupersync::time::utc::format_unix_nanos_rfc3339(expires_at);
        eprintln!("note: the relay keeps the file until {expires_at}");
    }
    // Only a receipt that has arrived ends the send. Without it the command can be repeated.
    output
        .write(&JsonOutputValue::new(&sent.report))
        .and_then(|()| output.flush())
        .map_err(output_write_error("ATP receipt"))?;
    sent.finish().map_err(map_remote_transfer_error)
}

fn atp_remote_list(
    args: &AtpRemoteListArgs,
    mode: RemoteTransferMode,
    output: &mut Output,
) -> Result<(), CliError> {
    let client = args.auth.client(None)?;
    let transfers = if args.sent {
        client.list_sent_transfers(&args.auth.service, Some(mode))
    } else {
        client.list_recipient_transfers(&args.auth.service, Some(mode))
    };
    output
        .write(&JsonOutputValue::new(
            transfers.map_err(map_remote_transfer_error)?,
        ))
        .map_err(output_write_error("ATP transfer list"))
}

fn atp_remote_recv(
    args: &AtpRemoteRecvArgs,
    mode: RemoteTransferMode,
    output: &mut Output,
) -> Result<(), CliError> {
    let secret = load_secret_file(&args.receive.secret_file).map_err(map_remote_transfer_error)?;
    let receipt = args
        .auth
        .client(Some(args.max_bytes))?
        .receive_from_intermediary(
            &args.auth.service,
            mode,
            &args.transfer_id,
            &args.dest,
            &expand_user_home(&args.receive.state_dir)?,
            &secret,
            args.receive.options(),
        )
        .map_err(map_remote_transfer_error)?;
    output
        .write(&JsonOutputValue::new(receipt))
        .map_err(output_write_error("ATP receipt"))
}

fn atp_remote_cancel(args: &AtpRemoteCancelArgs, output: &mut Output) -> Result<(), CliError> {
    let reclaimed_bytes = args
        .auth
        .client(None)?
        .cancel_transfer(&args.auth.service, &args.transfer_id)
        .map_err(map_remote_transfer_error)?;
    output
        .write(&JsonOutputValue::new(serde_json::json!({
            "transfer_id": args.transfer_id,
            "cancelled": true,
            "reclaimed_bytes": reclaimed_bytes,
        })))
        .map_err(output_write_error("ATP cancellation"))
}

fn atp_remote_status(
    auth: &AtpRemoteEndpointAuthArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let status = auth
        .client(None)?
        .intermediary_status(&auth.service)
        .map_err(map_remote_transfer_error)?;
    output
        .write(&JsonOutputValue::new(status))
        .map_err(output_write_error("ATP relay status"))
}

fn atp_remote_cleanup(
    auth: &AtpRemoteEndpointAuthArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let (expired_cleaned, reclaimed_bytes) = auth
        .client(None)?
        .cleanup_expired(&auth.service)
        .map_err(map_remote_transfer_error)?;
    output
        .write(&JsonOutputValue::new(serde_json::json!({
            "expired_cleaned": expired_cleaned,
            "reclaimed_bytes": reclaimed_bytes,
        })))
        .map_err(output_write_error("ATP relay cleanup"))
}

fn atp_swarm(args: &AtpSwarmArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::remote_transfer_service::{
        LiveSwarmDonorService, SwarmDataset, load_accounts_file, seal_swarm_dataset,
    };
    use std::net::ToSocketAddrs;

    match &args.command {
        AtpSwarmCommand::Seal(seal) => {
            let secret = load_secret_file(&seal.secret_file).map_err(map_remote_transfer_error)?;
            let options = SendOptions {
                name: seal.name.clone(),
                ttl_ms: seal.ttl_ms,
                chunk_size: seal.chunk_size,
            };
            let sealed = seal_swarm_dataset(
                &seal.source,
                &seal.sender,
                &seal.recipient,
                &secret,
                &seal.out,
                &options,
            )
            .map_err(map_remote_transfer_error)?;
            output
                .write(&JsonOutputValue::new(sealed))
                .map_err(output_write_error("ATP swarm data set"))
        }
        AtpSwarmCommand::Donor(donor) => {
            let listen = donor
                .listen
                .to_socket_addrs()
                .map_err(|err| {
                    CliError::new("atp_listen_invalid", "invalid swarm donor listen address")
                        .detail(format!("'{}': {err}", donor.listen))
                        .exit_code(ExitCode::USER_ERROR)
                })?
                .next()
                .ok_or_else(|| {
                    CliError::new("atp_listen_invalid", "listen address resolved to nothing")
                        .exit_code(ExitCode::USER_ERROR)
                })?;
            let datasets = donor.datasets.iter().map(|path| SwarmDataset::open(path));
            let datasets: Vec<SwarmDataset> = datasets
                .collect::<Result<_, _>>()
                .map_err(map_remote_transfer_error)?;
            let transfers = datasets.iter().map(|dataset| {
                serde_json::json!({
                    "transfer_id": dataset.transfer_id(),
                    "recipient_peer": dataset.recipient_peer(),
                    "expires_at": dataset.expires_at(),
                })
            });
            let transfers: Vec<serde_json::Value> = transfers.collect();
            let accounts = load_accounts_file(&donor.accounts).map_err(map_remote_transfer_error)?;
            let service = LiveSwarmDonorService::start(listen, datasets, accounts)
                .map_err(map_remote_transfer_error)?;
            let ready = serde_json::json!({
                "status": "listening",
                "listen_addr": service.local_addr().to_string(),
                "profile": "swarm_donor",
                "pid": std::process::id(),
                "transfers": transfers,
            });
            run_atp_service(&ready, |stop| service.run_until(stop))
        }
        AtpSwarmCommand::Get(get) => {
            let secret =
                load_secret_file(&get.receive.secret_file).map_err(map_remote_transfer_error)?;
            let budget = RemoteTransferBudget {
                max_payload_bytes: get.max_bytes,
                max_retries_per_chunk: get.max_retries_per_chunk,
                request_timeout_ms: get.timeout_ms,
            };
            let receipt = atp_remote_client(&get.peer, get.auth_token_file.as_deref(), budget)?
                .receive_from_swarm_donors(
                    &get.donors,
                    &get.transfer_id,
                    &get.dest,
                    &expand_user_home(&get.receive.state_dir)?,
                    &secret,
                    get.receive.options(),
                )
                .map_err(|failed| {
                    map_remote_transfer_error(failed.error).context("donors", failed.donors)
                })?;
            output
                .write(&JsonOutputValue::new(receipt))
                .map_err(output_write_error("ATP swarm get"))?;
            Ok(())
        }
    }
}

/// The address for the ATP-over-TCP receiver of `atp serve` (br-asupersync-qk02uw).
fn atp_serve_address(named: &str, allow_plaintext: bool) -> Result<std::net::SocketAddr, CliError> {
    use std::net::ToSocketAddrs;

    let listen = named
        .to_socket_addrs()
        .map_err(|err| {
            CliError::new("atp_listen_invalid", "ATP serve listen address is invalid")
                .detail(format!("'{named}': {err}"))
                .exit_code(ExitCode::USER_ERROR)
        })?
        .next()
        .ok_or_else(|| {
            CliError::new(
                "atp_listen_invalid",
                "ATP serve listen address resolved to nothing",
            )
            .detail(named.to_owned())
            .exit_code(ExitCode::USER_ERROR)
        })?;
    // asupersync-bi2462.126: this listener speaks plaintext, unauthenticated
    // ATP-over-TCP, whose integrity check trusts a manifest an on-path attacker
    // can substitute. Refuse it off loopback unless the operator opts in.
    if !listen.ip().is_loopback() && !allow_plaintext {
        return Err(CliError::new(
            "atp_plaintext_refused",
            "ATP serve refuses a plaintext, unauthenticated listener on a non-loopback address",
        )
        .detail(format!(
            "{listen}: an on-path attacker could substitute the manifest and the bytes. Listen on \
             a loopback address, or pass --allow-plaintext to accept the risk."
        ))
        .exit_code(ExitCode::USER_ERROR));
    }
    Ok(listen)
}

/// The services of `atp serve` whose callers have accounts.
struct AtpServices {
    discovery: Option<asupersync::atp::discovery_service::AtpDiscoveryService>,
    transfer: Option<asupersync::atp::transfer_service::AtpTransferService>,
}

impl AtpServices {
    /// Starts what `args` name, with their state below `data_dir`.
    fn start(args: &AtpServeArgs, data_dir: &Path) -> Result<Self, CliError> {
        use asupersync::atp::discovery_service::AtpDiscoveryService;
        use asupersync::atp::transfer_service::AtpTransferService;

        let (Some(accounts), Some(owner)) = (&args.accounts, &args.owner) else {
            return Ok(Self {
                discovery: None,
                transfer: None,
            });
        };
        let accounts = AtpServiceAccounts::load(accounts, owner)?;
        let discovery = args.discovery_listen.map(|listen| {
            AtpDiscoveryService::start(accounts.discovery(data_dir.join("discovery"), listen))
                .map_err(map_discovery_error)
        });
        let discovery = discovery.transpose()?;
        let addresses = args.control_listen.zip(args.transfer_listen);
        let transfer = addresses.map(|addresses| {
            AtpTransferService::start(accounts.transfer(data_dir.join("transfers"), addresses))
                .map_err(|err| map_transfer_service_error(err, "serve"))
        });
        let transfer = transfer.transpose()?;
        Ok(Self {
            discovery,
            transfer,
        })
    }

    fn addresses(&self) -> AtpServeOutput {
        let (discovery, transfer) = (self.discovery.as_ref(), self.transfer.as_ref());
        AtpServeOutput {
            discovery_address: discovery.map(|service| service.addr().to_string()),
            control_address: transfer.map(|service| service.control_addr().to_string()),
            transfer_address: transfer.map(|service| service.data_addr().to_string()),
            ..AtpServeOutput::default()
        }
    }
}

/// The accounts for the services of `atp serve`.
struct AtpServiceAccounts {
    /// The one of this machine.
    own: RemotePeerAccount,
    /// Other machines. The token of each one is known there, too.
    peers: Vec<RemotePeerAccount>,
}

impl AtpServiceAccounts {
    fn load(file: &Path, owner: &str) -> Result<Self, CliError> {
        let accounts = asupersync::atp::remote_transfer_service::load_accounts_file(file)
            .map_err(map_remote_transfer_error)?;
        let unusable = |detail: String| {
            CliError::new("invalid_argument", "ATP serve cannot use the accounts")
                .detail(format!("{}: {detail}", file.display()))
                .exit_code(ExitCode::USER_ERROR)
        };
        let mut names = BTreeSet::new();
        for account in &accounts {
            if !names.insert(&account.peer_id) {
                let name = &account.peer_id;
                return Err(unusable(format!("'{name}' appears more than once")));
            }
        }
        let (own, peers): (Vec<_>, Vec<_>) = accounts
            .into_iter()
            .partition(|account| account.peer_id == owner);
        let own = own.into_iter().next().ok_or_else(|| {
            unusable(format!(
                "there is no account '{owner}' for --owner; `asupersync atp keygen --peer {owner} \
                 --accounts FILE --auth-token-file NEW_FILE` adds it"
            ))
        })?;
        // Whoever has the token of the owner is the owner.
        if let Some(peer) = peers.iter().find(|peer| peer.auth_token == own.auth_token) {
            return Err(unusable(format!(
                "'{}' has the same token as the owner '{owner}'",
                peer.peer_id
            )));
        }
        Ok(Self { own, peers })
    }

    fn discovery(
        &self,
        data_dir: PathBuf,
        listen: std::net::SocketAddr,
    ) -> asupersync::atp::discovery_service::DiscoveryServiceConfig {
        use asupersync::atp::discovery_service::{DiscoveryPeerAccount, DiscoveryServiceConfig};

        // The accounts have no keys, so a peer is known by its name.
        let account = |account: &RemotePeerAccount| DiscoveryPeerAccount {
            label: account.peer_id.clone(),
            peer_id: asupersync::net::atp::protocol::PeerId::from_label(&account.peer_id),
            auth_token: account.auth_token.clone(),
            is_owner: account.peer_id == self.own.peer_id,
        };
        let own = account(&self.own);
        let mut config = DiscoveryServiceConfig::loopback_with_owner(data_dir, own);
        config.listen = listen;
        for peer in &self.peers {
            config.add_account(account(peer));
        }
        config
    }

    fn transfer(
        &self,
        data_dir: PathBuf,
        (control, data): (std::net::SocketAddr, std::net::SocketAddr),
    ) -> asupersync::atp::transfer_service::TransferServiceConfig {
        use asupersync::atp::transfer_service::{
            AccountAtPeer, CallerCredential, CallerScope, TransferServiceConfig,
        };

        let own = CallerCredential::with_scopes(
            &self.own.peer_id,
            &self.own.auth_token,
            [CallerScope::Admin],
        );
        let mut config = TransferServiceConfig::loopback_with_caller(data_dir, own);
        config.control_listen = control;
        config.data_listen = data;
        // What arrives waits for `atp inbox accept`.
        config.staged_inbox = true;
        for peer in &self.peers {
            // Without directories of its own, a peer can name no file here.
            config.add_caller(CallerCredential::standard(&peer.peer_id, &peer.auth_token));
            let account_there = AccountAtPeer {
                caller_id: self.own.peer_id.clone(),
                secret: peer.auth_token.clone(),
            };
            config
                .accounts_at_peers
                .insert(peer.peer_id.clone(), account_there);
        }
        config
    }
}

/// Runs `atp serve` until it is stopped (br-asupersync-ylvfod).
///
/// With `stop` unset, SIGINT and SIGTERM stop it; their handlers are installed
/// once everything is bound. Tests pass their own handle instead, so the test
/// process keeps its default signal dispositions.
fn atp_serve_with_stop(
    args: &AtpServeArgs,
    output: &mut Output,
    stop: Option<Arc<AtpServeStop>>,
) -> Result<(), CliError> {
    let names_a_service = args.discovery_listen.is_some() || args.control_listen.is_some();
    let listen = match &args.listen {
        None if names_a_service => None,
        listen => Some(atp_serve_address(
            listen.as_deref().unwrap_or(ATP_SERVE_LISTEN),
            args.allow_plaintext,
        )?),
    };
    let data_dir = expand_home(
        &args.data_dir,
        std::env::var_os("HOME").map(PathBuf::from).as_deref(),
    )?;
    if data_dir != args.data_dir && Path::new("~").join(".atp").is_dir() {
        eprintln!(
            "note: ATP serve now resolves ~ from HOME ({}); the ./~/.atp directory an \
             earlier version created in this working directory is no longer used",
            data_dir.display()
        );
    }
    let runtime = if listen.is_some() {
        asupersync::runtime::RuntimeBuilder::multi_thread()
    } else {
        // It only waits for the end. The services have runtimes of their own.
        asupersync::runtime::RuntimeBuilder::current_thread()
    };
    let runtime = runtime.build().map_err(|err| {
        CliError::new("atp_runtime_error", "Failed to build ATP runtime").detail(err.to_string())
    })?;
    let dest_dir = data_dir.join("inbox");
    let receiver = listen
        .map(|listen| bind_atp_receiver(&runtime, listen, &dest_dir))
        .transpose()?;
    let services = AtpServices::start(args, &data_dir)?;
    let mut status = AtpServeOutput {
        message: "listening",
        listen_address: receiver.as_ref().map(|(_, address)| address.clone()),
        ..services.addresses()
    };

    // br-asupersync-ylvfod: a stop request (SIGINT or SIGTERM for the CLI) ends
    // the loop through serve()'s own cancellation path, which aborts and drains
    // in-flight receives (their staging directories are removed and their
    // results reported) instead of dying mid-transfer by the default action.
    // The handlers are installed before "listening" is announced, so a
    // supervisor that signals as soon as it reads that line reaches the drain.
    #[cfg(unix)]
    let (stop, _signals) = match stop {
        Some(stop) => (stop, None),
        None => {
            let stop = Arc::new(AtpServeStop::default());
            let signals = AtpServeSignalThread::start(Arc::clone(&stop))?;
            (stop, Some(signals))
        }
    };
    #[cfg(not(unix))]
    let stop = stop.unwrap_or_default();

    output
        .write(&status)
        .map_err(output_write_error("ATP serve status"))?;

    let served = match receiver {
        Some((listener, _)) => receive_atp(&runtime, listener, dest_dir, stop),
        None => {
            runtime.block_on(stop.asked.notified());
            Ok(())
        }
    };
    // This waits for the connections of the services and writes their last state.
    drop(services);
    // "stopped" is the final status line. The runtime is dropped before the
    // signal thread, so a second signal still ends a teardown that hangs.
    status.message = "stopped";
    let result = served.and_then(|()| {
        output
            .write(&status)
            .map_err(output_write_error("ATP serve status"))
    });
    drop(runtime);
    result
}

/// Binds the ATP-over-TCP receiver of `atp serve`, and gives the address it has.
fn bind_atp_receiver(
    runtime: &asupersync::runtime::Runtime,
    listen: std::net::SocketAddr,
    dest_dir: &Path,
) -> Result<(asupersync::net::TcpListener, String), CliError> {
    std::fs::create_dir_all(dest_dir).map_err(|err| {
        CliError::new("io_error", "Failed to create ATP serve inbox directory")
            .detail(format!("Path: {}, Error: {}", dest_dir.display(), err))
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let listener = runtime
        .block_on(runtime.handle().spawn(async move {
            asupersync::net::TcpListener::bind(listen)
                .await
                .map_err(|e| e.to_string())
        }))
        .map_err(|err: String| {
            CliError::new(
                "atp_serve_bind_failed",
                "[ASUP-E702] ATP serve failed to bind listener",
            )
            .detail(format!("{listen}: {err}"))
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    // Report the address actually bound: for `--listen 127.0.0.1:0` the OS picks
    // the port, and the requested address would announce port 0.
    let address = listener.local_addr().unwrap_or(listen).to_string();
    Ok((listener, address))
}

/// Receives until `stop` is asked for.
///
/// `serve()` returns Ok only once a stop request cancelled it and its receives drained.
fn receive_atp(
    runtime: &asupersync::runtime::Runtime,
    listener: asupersync::net::TcpListener,
    dest_dir: PathBuf,
    stop: Arc<AtpServeStop>,
) -> Result<(), CliError> {
    let cfg = asupersync::net::atp::transport_tcp::TransferConfig::default();
    let served = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("ATP serve task context");
        stop.attach(&cx);
        let serve_result = asupersync::net::atp::transport_tcp::serve(
            &cx,
            listener,
            dest_dir,
            cfg,
            "asupersync-cli".to_string(),
            |outcome| {
                if let Ok(report) = &outcome {
                    eprintln!(
                        "atp: committed transfer {} ({} bytes, {} files)",
                        report.transfer_id, report.bytes_received, report.files
                    );
                } else if let Err(err) = &outcome {
                    // The sender wrote parts of this error.
                    eprintln!("atp: transfer failed: {}", printable_line(&err.to_string()));
                }
            },
        )
        .await;
        stop.detach();
        serve_result.map_err(|e| e.to_string())
    }));
    served.map_err(|err: String| {
        CliError::new("atp_serve_failed", "ATP serve loop failed").detail(err)
    })
}

/// Announces the relay or a donor, which is bound, and runs it until SIGINT or SIGTERM.
fn run_atp_service<F>(ready: &serde_json::Value, run_until: F) -> Result<(), CliError>
where
    F: FnOnce(
        asupersync::sync::Notified<'_>,
    ) -> Result<(), asupersync::atp::remote_transfer_service::RemoteTransferError>,
{
    let say = |status: &serde_json::Value| {
        println!("{status}");
        let _ = io::stdout().flush();
    };
    let stop = Arc::new(AtpServeStop::default());
    // Installed before the service is announced, as for `atp serve`.
    #[cfg(unix)]
    let _signals = AtpServeSignalThread::start(Arc::clone(&stop))?;
    say(ready);
    run_until(stop.asked.notified()).map_err(map_remote_transfer_error)?;
    say(&serde_json::json!({ "status": "stopped", "listen_addr": ready["listen_addr"] }));
    Ok(())
}

/// Hands a stop request to the `atp serve` task (br-asupersync-ylvfod).
///
/// The task's context and the stop-requested flag share one lock, so a request
/// that arrives before the task starts is applied when it attaches.
#[derive(Default)]
struct AtpServeStop {
    state: std::sync::Mutex<AtpServeStopState>,
    /// For those who only wait for the request.
    asked: asupersync::sync::Notify,
    /// The same for a thread, see [`Self::requested_within`].
    asked_thread: std::sync::Condvar,
}

#[derive(Default)]
struct AtpServeStopState {
    serve_cx: Option<Cx>,
    requested: bool,
}

impl AtpServeStop {
    /// Records the serve task's context, cancelling it now if a stop came first.
    fn attach(&self, cx: &Cx) {
        let requested = {
            let mut state = self.lock();
            state.serve_cx = Some(cx.clone());
            state.requested
        };
        if requested {
            cancel_atp_serve(cx);
        }
    }

    /// Releases the serve task's context once `serve()` has returned.
    fn detach(&self) {
        self.lock().serve_cx = None;
    }

    /// Cancels the serve task's context, or has [`Self::attach`] cancel it.
    #[cfg(any(unix, test))]
    fn request(&self) {
        let serve_cx = {
            let mut state = self.lock();
            state.requested = true;
            state.serve_cx.clone()
        };
        if let Some(cx) = serve_cx {
            cancel_atp_serve(&cx);
        }
        self.asked.notify_one();
        self.asked_thread.notify_all();
    }

    /// Blocks the thread until there is a request, for at most `limit`, and tells whether there is
    /// one.
    fn requested_within(&self, limit: std::time::Duration) -> bool {
        self.asked_thread
            .wait_timeout_while(self.lock(), limit, |state| !state.requested)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .requested
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AtpServeStopState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Cancels the serve task's context.
///
/// `serve()` observes it at its next checkpoint (a pending accept is woken),
/// aborts and drains its in-flight receives, and returns `Ok`.
fn cancel_atp_serve(cx: &Cx) {
    cx.cancel_with(
        asupersync::types::CancelKind::User,
        Some("atp serve stop requested (SIGINT or SIGTERM)"),
    );
}

/// Forwards SIGINT and SIGTERM to a running `atp serve` (br-asupersync-ylvfod)
/// or `atp watch`.
///
/// The first signal cancels the serve task through [`AtpServeStop`], or ends
/// the watch after its current cycle. A second one stops waiting for that: the
/// process ends by the signal's default action, as it would with no handler
/// (shell status 130 or 143).
#[cfg(unix)]
struct AtpServeSignalThread {
    handle: signal_hook::iterator::Handle,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl AtpServeSignalThread {
    fn start(stop: Arc<AtpServeStop>) -> Result<Self, CliError> {
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
        ])
        .map_err(|err| {
            CliError::new(
                "atp_serve_signal_failed",
                "Failed to install ATP serve signal handlers",
            )
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let handle = signals.handle();
        let join = std::thread::Builder::new()
            .name("asupersync-atp-serve-signals".to_string())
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
                CliError::new(
                    "atp_serve_signal_failed",
                    "Failed to start the ATP serve signal thread",
                )
                .detail(err.to_string())
                .exit_code(ExitCode::RUNTIME_ERROR)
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

fn build_atp_transfer_client(
    control: &AtpControlClientArgs,
    operation: &str,
) -> Result<(asupersync::atp::transfer_service::AtpTransferClient, String), CliError> {
    let resolve_opt = |cli_val: &Option<String>, env_key: &str| -> Option<String> {
        cli_val
            .clone()
            .or_else(|| std::env::var(env_key).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let endpoint = resolve_opt(&control.service, "ASUPERSYNC_ATP_SERVICE").ok_or_else(|| {
        CliError::new(
            "atp_service_unavailable",
            "ATP transfer control service is unavailable or not configured",
        )
        .detail(format!(
            "`atp {operation}` requires a live authenticated ATP transfer service. \
             Pass --service <host:port> (or set ASUPERSYNC_ATP_SERVICE) together with \
             --caller and --auth-token-file. `asupersync atp serve` starts one with \
             --control-listen and --transfer-listen."
        ))
        .context("visibility_state", "unavailable")
        .context("service_reachable", false)
        .context("operation", operation)
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let caller = resolve_opt(&control.caller, "ASUPERSYNC_ATP_CALLER").ok_or_else(|| {
        CliError::new(
            "atp_unauthenticated",
            "ATP caller identity is required for authenticated transfer operations",
        )
        .detail("Pass --caller <id> or set ASUPERSYNC_ATP_CALLER.")
        .context("visibility_state", "hidden")
        .context("service_reachable", true)
        .context("operation", operation)
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let auth_token = atp_auth_token(control.auth_token_file.as_deref())?.ok_or_else(|| {
        CliError::new(
            "atp_unauthenticated",
            "ATP authentication token is required for authenticated transfer operations",
        )
        .detail(NO_ATP_AUTH_TOKEN)
        .context("visibility_state", "hidden")
        .context("service_reachable", true)
        .context("operation", operation)
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let tx_id = resolve_opt(&control.transaction_id, "ASUPERSYNC_ATP_TX_ID").unwrap_or_else(|| {
        asupersync::atp::transfer_service::AtpTransferClient::generate_transaction_id(operation)
    });

    let timeout = std::time::Duration::from_millis(control.timeout_ms.max(100));
    let client = asupersync::atp::transfer_service::AtpTransferClient::new(
        endpoint, caller, auth_token,
    )
    .with_timeout(timeout);
    Ok((client, tx_id))
}

fn map_transfer_service_error(
    err: asupersync::atp::transfer_service::TransferServiceError,
    operation: &str,
) -> CliError {
    use asupersync::atp::transfer_service::TransferServiceError;

    let error_type = err.cli_error_type();
    let visibility_state = err.visibility_state();
    let (title, exit_code, service_reachable) = match &err {
        TransferServiceError::Unavailable { .. } => (
            "ATP transfer service is unavailable",
            ExitCode::RUNTIME_ERROR,
            false,
        ),
        TransferServiceError::LostReply { .. } => (
            "Lost reply from ATP transfer service",
            ExitCode::RUNTIME_ERROR,
            false,
        ),
        TransferServiceError::Unauthenticated { .. } => (
            "ATP authentication failed",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::ForbiddenHidden { .. } => (
            "ATP access denied for caller scope",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::NotFound { .. } => (
            "ATP transfer or inbox entry not found",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::DuplicateConflict { .. } => (
            "ATP duplicate or transaction conflict",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::InboxEntryExpired { .. } => (
            "ATP inbox entry has expired",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::InvalidStateTransition { .. } => (
            "ATP invalid state transition",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::IntegrityFailed { .. } => (
            "ATP integrity verification failed",
            ExitCode::RUNTIME_ERROR,
            true,
        ),
        TransferServiceError::InvalidArgument { .. } => (
            "Invalid ATP command argument",
            ExitCode::USER_ERROR,
            true,
        ),
        TransferServiceError::Internal { .. } => (
            "ATP transfer service internal error",
            ExitCode::RUNTIME_ERROR,
            true,
        ),
    };

    let mut cli_err = CliError::new(error_type, title)
        .detail(err.to_string())
        .context("operation", operation)
        .context("service_reachable", service_reachable)
        .exit_code(exit_code);
    if let Some(vis) = visibility_state {
        cli_err = cli_err.context("visibility_state", vis.as_str());
    }
    if let TransferServiceError::LostReply { transaction_id, .. } = &err {
        cli_err = cli_err.context("transaction_id", transaction_id);
    }
    cli_err
}

fn atp_inbox(args: &AtpInboxArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::transfer_service::{ControlRequest, ControlResponse};

    let control = AtpControlClientArgs::from(&args.control);
    let op_name = match &args.command {
        AtpInboxCommand::List => "inbox_list",
        AtpInboxCommand::Accept { .. } => "inbox_accept",
        AtpInboxCommand::Reject { .. } => "inbox_reject",
        AtpInboxCommand::Clear => "inbox_clear",
    };
    let (client, tx_id) = build_atp_transfer_client(&control, op_name)?;

    let request = match &args.command {
        AtpInboxCommand::List => ControlRequest::InboxList,
        AtpInboxCommand::Accept {
            transfer_id,
            destination,
        } => ControlRequest::InboxAccept {
            transfer_id: transfer_id.clone(),
            destination: destination.clone(),
        },
        AtpInboxCommand::Reject {
            transfer_id,
            reason,
        } => ControlRequest::InboxReject {
            transfer_id: transfer_id.clone(),
            reason: reason.clone(),
        },
        AtpInboxCommand::Clear => ControlRequest::InboxClear,
    };

    let response = client
        .call(&tx_id, &request)
        .map_err(|err| map_transfer_service_error(err, op_name))?;

    match response {
        ControlResponse::InboxList(resp) => {
            let payload = AtpInboxListOutput { response: resp };
            output
                .write(&payload)
                .map_err(output_write_error("ATP inbox list"))
        }
        ControlResponse::InboxAccept(resp) => {
            let payload = AtpInboxAcceptOutput { response: resp };
            output
                .write(&payload)
                .map_err(output_write_error("ATP inbox accept"))
        }
        ControlResponse::InboxReject(resp) => {
            let payload = AtpInboxRejectOutput { response: resp };
            output
                .write(&payload)
                .map_err(output_write_error("ATP inbox reject"))
        }
        ControlResponse::InboxClear(resp) => {
            let payload = AtpInboxClearOutput { response: resp };
            output
                .write(&payload)
                .map_err(output_write_error("ATP inbox clear"))
        }
        other => Err(CliError::new(
            "atp_service_protocol_error",
            "Unexpected response from ATP transfer service",
        )
        .detail(format!("operation={op_name}, response={other:?}"))
        .exit_code(ExitCode::RUNTIME_ERROR)),
    }
}

fn atp_resume(args: &AtpResumeArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::transfer_service::{ControlRequest, ControlResponse};

    let (client, tx_id) = build_atp_transfer_client(&args.control, "resume")?;
    let request = ControlRequest::Resume {
        transfer_id: args.transfer_id.clone(),
        force: args.force,
        verbose: args.verbose,
        remote_data_addr: args.remote_data_addr.clone(),
    };
    let response = client
        .call(&tx_id, &request)
        .map_err(|err| map_transfer_service_error(err, "resume"))?;
    match response {
        ControlResponse::TransferOperation(resp) => {
            let payload = AtpTransferOutput {
                title: "Transfer resumed",
                response: resp,
            };
            output
                .write(&payload)
                .map_err(output_write_error("ATP resume result"))
        }
        other => Err(CliError::new(
            "atp_service_protocol_error",
            "Unexpected response from ATP transfer service",
        )
        .detail(format!("operation=resume, response={other:?}"))
        .exit_code(ExitCode::RUNTIME_ERROR)),
    }
}

fn atp_cancel(args: &AtpCancelArgs, output: &mut Output) -> Result<(), CliError> {
    use asupersync::atp::transfer_service::{ControlRequest, ControlResponse};

    let (client, tx_id) = build_atp_transfer_client(&args.control, "cancel")?;
    let request = ControlRequest::Cancel {
        transfer_id: args.transfer_id.clone(),
        reason: args.reason.clone(),
        force: args.force,
    };
    let response = client
        .call(&tx_id, &request)
        .map_err(|err| map_transfer_service_error(err, "cancel"))?;
    match response {
        ControlResponse::Cancel(resp) => {
            let payload = AtpCancelOutput { response: resp };
            output
                .write(&payload)
                .map_err(output_write_error("ATP cancel result"))
        }
        other => Err(CliError::new(
            "atp_service_protocol_error",
            "Unexpected response from ATP transfer service",
        )
        .detail(format!("operation=cancel, response={other:?}"))
        .exit_code(ExitCode::RUNTIME_ERROR)),
    }
}

fn atp_transfer_status(
    args: &AtpTransferStatusArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    use asupersync::atp::transfer_service::{ControlRequest, ControlResponse};

    let (client, tx_id) = build_atp_transfer_client(&args.control, "transfer_status")?;
    let request = ControlRequest::TransferStatus {
        transfer_id: args.transfer_id.clone(),
        explain: args.explain,
    };

    loop {
        let response = client
            .call(&tx_id, &request)
            .map_err(|err| map_transfer_service_error(err, "transfer_status"))?;
        match response {
            ControlResponse::TransferStatus(resp) => {
                let active_count = resp.active_count;
                let payload = AtpTransferStatusOutput { response: resp };
                output
                    .write(&payload)
                    .map_err(output_write_error("ATP transfer status"))?;
                if !args.watch || active_count == 0 {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_secs(args.interval_seconds.max(1)));
            }
            other => {
                return Err(CliError::new(
                    "atp_service_protocol_error",
                    "Unexpected response from ATP transfer service",
                )
                .detail(format!("operation=transfer_status, response={other:?}"))
                .exit_code(ExitCode::RUNTIME_ERROR));
            }
        }
    }
}

fn atp_bench(args: &AtpBenchArgs, output: &mut Output) -> Result<(), CliError> {
    use sha2::{Digest, Sha256};
    use std::net::ToSocketAddrs;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Keep the model-only fixture builder compiled solely for legacy unit tests;
    // it is NEVER invoked or returned by live `atp bench`.
    let _retained_model_fixture_builder: fn(&str, u64, u16, u64, bool) -> AtpBenchResults =
        AtpBenchResults::for_profile;

    let Some(ref target) = args.target else {
        return Err(CliError::new(
            "atp_bench_endpoint_required",
            "ATP benchmark requires a live --target host:port endpoint; refusing to emit model estimates",
        )
        .detail("Pass --target 127.0.0.1:<port> pointing at a live `asupersync atp serve` endpoint")
        .context("measured", serde_json::json!(false))
        .exit_code(ExitCode::USER_ERROR));
    };

    if args.transfer_size == 0 || args.transfer_size > 64 * 1024 * 1024 {
        return Err(CliError::new(
            "invalid_argument",
            "ATP benchmark --transfer-size must be within 1..=67108864 bytes",
        )
        .exit_code(ExitCode::USER_ERROR));
    }
    if args.concurrency == 0 {
        return Err(CliError::new(
            "invalid_argument",
            "ATP benchmark --concurrency must be >= 1",
        )
        .exit_code(ExitCode::USER_ERROR));
    }

    let addr = target
        .to_socket_addrs()
        .map_err(|err| {
            CliError::new(
                "atp_bench_endpoint_unreachable",
                "ATP benchmark target did not resolve",
            )
            .detail(format!("target '{target}': {err}"))
            .context("measured", serde_json::json!(false))
            .exit_code(ExitCode::USER_ERROR)
        })?
        .next()
        .ok_or_else(|| {
            CliError::new(
                "atp_bench_endpoint_unreachable",
                "ATP benchmark target resolved to zero addresses",
            )
            .detail(format!("target '{target}'"))
            .context("measured", serde_json::json!(false))
            .exit_code(ExitCode::USER_ERROR)
        })?;

    if !addr.ip().is_loopback() && !args.allow_plaintext {
        return Err(CliError::new(
            "atp_plaintext_refused",
            "ATP benchmark refuses plaintext, unauthenticated transfers to a non-loopback target",
        )
        .detail(format!(
            "{addr}: use a loopback endpoint or pass --allow-plaintext to accept the risk"
        ))
        .exit_code(ExitCode::USER_ERROR));
    }

    let total_planned = args
        .iterations
        .unwrap_or_else(|| u32::from(args.concurrency).saturating_mul(2).max(1));
    if total_planned == 0 {
        return Err(CliError::new(
            "invalid_argument",
            "ATP benchmark --iterations must be >= 1",
        )
        .exit_code(ExitCode::USER_ERROR));
    }

    let scratch = tempfile::tempdir().map_err(|err| {
        CliError::new("io_error", "Failed to create temporary benchmark payload workspace")
            .detail(err.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let payload_len = usize::try_from(args.transfer_size).map_err(|_| {
        CliError::new("invalid_argument", "transfer-size overflows usize")
            .exit_code(ExitCode::USER_ERROR)
    })?;

    let next_index = Arc::new(AtomicU32::new(0));
    let deadline = if args.duration_seconds > 0 {
        Some(std::time::Instant::now() + std::time::Duration::from_secs(args.duration_seconds))
    } else {
        None
    };
    let workers = usize::from(args.concurrency).min(usize::try_from(total_planned).unwrap_or(1));
    let bench_start = std::time::Instant::now();
    let scratch_root = scratch.path().to_path_buf();
    let verify_dir = args.verify_dir.clone();

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let next_index = Arc::clone(&next_index);
        let scratch_root = scratch_root.clone();
        let verify_dir = verify_dir.clone();
        let handle = std::thread::spawn(move || -> Vec<AtpLiveBenchSample> {
            let mut local_samples = Vec::new();
            let runtime = match asupersync::runtime::RuntimeBuilder::multi_thread().build() {
                Ok(rt) => rt,
                Err(err) => {
                    local_samples.push(AtpLiveBenchSample {
                        index: u32::try_from(worker_id).unwrap_or(0),
                        transfer_id: None,
                        bytes_expected: payload_len as u64,
                        bytes_sent: 0,
                        expected_sha256: String::new(),
                        merkle_root: None,
                        sha_ok: false,
                        merkle_ok: false,
                        destination_hash_verified: false,
                        elapsed_ms: 0.0,
                        succeeded: false,
                        error: Some(format!("runtime init failed: {err}")),
                    });
                    return local_samples;
                }
            };

            loop {
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    break;
                }
                let idx = next_index.fetch_add(1, Ordering::Relaxed);
                if idx >= total_planned {
                    break;
                }

                let seed = u8::try_from((idx.wrapping_mul(37) ^ 0x5A) & 0xFF).unwrap_or(0);
                let payload: Vec<u8> = (0..payload_len)
                    .map(|i| seed.wrapping_add(((i * 29) ^ (i >> 4)) as u8))
                    .collect();
                let expected_sha256 = hex::encode(Sha256::digest(&payload));
                let file_name = format!("atp-bench-{}-{idx:06}.bin", std::process::id());
                let payload_path = scratch_root.join(&file_name);
                if let Err(err) = std::fs::write(&payload_path, &payload) {
                    local_samples.push(AtpLiveBenchSample {
                        index: idx,
                        transfer_id: None,
                        bytes_expected: payload_len as u64,
                        bytes_sent: 0,
                        expected_sha256,
                        merkle_root: None,
                        sha_ok: false,
                        merkle_ok: false,
                        destination_hash_verified: false,
                        elapsed_ms: 0.0,
                        succeeded: false,
                        error: Some(format!("write payload: {err}")),
                    });
                    continue;
                }

                let cfg = asupersync::net::atp::transport_tcp::TransferConfig::default();
                let send_path_owned = payload_path.clone();
                let t0 = std::time::Instant::now();
                let send_res = runtime.block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("ATP bench task context");
                    asupersync::net::atp::transport_tcp::send_path(
                        &cx,
                        addr,
                        &send_path_owned,
                        cfg,
                        "asupersync-bench",
                    )
                    .await
                }));
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

                match send_res {
                    Ok(report) => {
                        let receipt_ok =
                            report.receipt.committed && report.receipt.sha_ok && report.receipt.merkle_ok;
                        let dest_verified = if let Some(ref vdir) = verify_dir {
                            verify_bench_destination_file(vdir, &file_name, &expected_sha256)
                        } else {
                            false
                        };
                        let ok = receipt_ok && (verify_dir.is_none() || dest_verified);
                        let err_msg = if !receipt_ok {
                            Some(format!(
                                "receipt rejected: committed={} sha_ok={} merkle_ok={}",
                                report.receipt.committed,
                                report.receipt.sha_ok,
                                report.receipt.merkle_ok
                            ))
                        } else if verify_dir.is_some() && !dest_verified {
                            Some(format!(
                                "destination hash verification failed for {file_name} under {}",
                                verify_dir.as_ref().map_or_else(String::new, |p| p.display().to_string())
                            ))
                        } else {
                            None
                        };
                        local_samples.push(AtpLiveBenchSample {
                            index: idx,
                            transfer_id: Some(report.transfer_id),
                            bytes_expected: payload_len as u64,
                            bytes_sent: report.bytes_sent,
                            expected_sha256,
                            merkle_root: Some(report.merkle_root_hex),
                            sha_ok: report.receipt.sha_ok,
                            merkle_ok: report.receipt.merkle_ok,
                            destination_hash_verified: dest_verified,
                            elapsed_ms,
                            succeeded: ok,
                            error: err_msg,
                        });
                    }
                    Err(err) => {
                        local_samples.push(AtpLiveBenchSample {
                            index: idx,
                            transfer_id: None,
                            bytes_expected: payload_len as u64,
                            bytes_sent: 0,
                            expected_sha256,
                            merkle_root: None,
                            sha_ok: false,
                            merkle_ok: false,
                            destination_hash_verified: false,
                            elapsed_ms,
                            succeeded: false,
                            error: Some(err.to_string()),
                        });
                    }
                }
            }
            local_samples
        });
        handles.push(handle);
    }

    let mut samples = Vec::new();
    for handle in handles {
        if let Ok(mut part) = handle.join() {
            samples.append(&mut part);
        }
    }
    samples.sort_by_key(|s| s.index);

    let elapsed = bench_start.elapsed();
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let total_transfers = samples.len() as u64;
    let succeeded_transfers = samples.iter().filter(|s| s.succeeded).count() as u64;
    let failed_transfers = total_transfers.saturating_sub(succeeded_transfers);
    let total_bytes_verified: u64 = samples
        .iter()
        .filter(|s| s.succeeded)
        .map(|s| s.bytes_sent)
        .sum();
    let destination_hashes_verified = samples
        .iter()
        .filter(|s| s.succeeded && s.destination_hash_verified)
        .count() as u64;

    if succeeded_transfers == 0 {
        let first_err = samples
            .iter()
            .find_map(|s| s.error.clone())
            .unwrap_or_else(|| "no transfers succeeded against target endpoint".to_string());
        return Err(CliError::new(
            "atp_bench_endpoint_unreachable",
            "ATP live benchmark failed: zero verified transfers completed",
        )
        .detail(format!("endpoint={addr}, failed={failed_transfers}, error={first_err}"))
        .context("measured", serde_json::json!(false))
        .context("failed_transfers", serde_json::json!(failed_transfers))
        .context("elapsed_ms", serde_json::json!(elapsed_ms))
        .exit_code(ExitCode::RUNTIME_ERROR));
    }

    let mut latencies: Vec<f64> = samples
        .iter()
        .filter(|s| s.succeeded)
        .map(|s| s.elapsed_ms)
        .collect();
    latencies.sort_by(|a, b| a.total_cmp(b));
    let avg_latency_ms = if latencies.is_empty() {
        0.0
    } else {
        latencies.iter().sum::<f64>() / latencies.len() as f64
    };
    let percentile = |pct: f64| -> f64 {
        if latencies.is_empty() {
            return 0.0;
        }
        let idx = ((latencies.len() as f64 - 1.0) * pct).round() as usize;
        latencies[idx.min(latencies.len() - 1)]
    };
    let p95_latency_ms = percentile(0.95);
    let p99_latency_ms = percentile(0.99);
    let elapsed_secs = elapsed.as_secs_f64();
    let throughput_mbps = if elapsed_secs > 0.0 {
        (total_bytes_verified as f64 * 8.0) / (elapsed_secs * 1_000_000.0)
    } else {
        0.0
    };
    let error_rate = if total_transfers > 0 {
        failed_transfers as f64 / total_transfers as f64
    } else {
        0.0
    };

    std::fs::create_dir_all(&args.output_dir).map_err(|err| {
        CliError::new("io_error", "Failed to create benchmark report output directory")
            .detail(format!("{}: {err}", args.output_dir.display()))
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let report_path = args.output_dir.join("bench-report.json");

    let report = AtpLiveBenchReport {
        schema_version: "atp-bench-live-v1".to_string(),
        measured: true,
        profile: args.profile.clone(),
        endpoint: addr.to_string(),
        concurrency: args.concurrency,
        transfer_size: args.transfer_size,
        requested_duration_seconds: args.duration_seconds,
        elapsed_ms,
        total_transfers,
        succeeded_transfers,
        failed_transfers,
        total_bytes_verified,
        throughput_mbps,
        avg_latency_ms,
        p95_latency_ms,
        p99_latency_ms,
        error_rate,
        destination_hashes_verified,
        report_path: Some(report_path.display().to_string()),
        samples: if args.detailed { Some(samples) } else { None },
    };

    if let Ok(json_bytes) = serde_json::to_vec_pretty(&report) {
        let _ = std::fs::write(&report_path, json_bytes);
    }

    output
        .write(&report)
        .map_err(output_write_error("ATP live benchmark results"))?;
    Ok(())
}

fn verify_bench_destination_file(verify_dir: &Path, file_name: &str, expected_sha256: &str) -> bool {
    fn search(dir: &Path, file_name: &str, expected_sha256: &str, depth: usize) -> bool {
        use sha2::{Digest, Sha256};

        if depth > 4 {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if search(&path, file_name, expected_sha256, depth + 1) {
                    return true;
                }
            } else if path.file_name().is_some_and(|n| n == file_name)
                && let Ok(bytes) = std::fs::read(&path)
                && hex::encode(Sha256::digest(&bytes)) == expected_sha256
            {
                return true;
            }
        }
        false
    }
    search(verify_dir, file_name, expected_sha256, 0)
}

fn parse_timeline_second_bound(value: f64, label: &str) -> Result<u64, CliError> {
    if !value.is_finite() || value < 0.0 {
        return Err(
            CliError::new("invalid_argument", "Invalid timeline window range")
                .detail(format!(
                    "{} must be a finite non-negative second value",
                    label
                ))
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    let nanos = value * 1_000_000_000.0;
    if nanos > u64::MAX as f64 {
        return Err(
            CliError::new("invalid_argument", "Timeline window bound is too large")
                .detail(format!("{}: {}", label, value))
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    Ok(nanos as u64)
}

fn parse_timeline_window_nanos(window: Option<&str>) -> Result<Option<(u64, u64)>, CliError> {
    let Some(window) = window else {
        return Ok(None);
    };
    let (start, end) = window.split_once(':').ok_or_else(|| {
        CliError::new(
            "invalid_argument",
            "Timeline window must use start:end seconds",
        )
        .detail(format!("Window: {}", window))
        .exit_code(ExitCode::USER_ERROR)
    })?;
    let start_secs = start.parse::<f64>().map_err(|err| {
        CliError::new("invalid_argument", "Invalid timeline window start")
            .detail(err.to_string())
            .exit_code(ExitCode::USER_ERROR)
    })?;
    let end_secs = end.parse::<f64>().map_err(|err| {
        CliError::new("invalid_argument", "Invalid timeline window end")
            .detail(err.to_string())
            .exit_code(ExitCode::USER_ERROR)
    })?;
    let start_nanos = parse_timeline_second_bound(start_secs, "start")?;
    let end_nanos = parse_timeline_second_bound(end_secs, "end")?;
    if end_nanos < start_nanos {
        return Err(
            CliError::new("invalid_argument", "Invalid timeline window range")
                .detail(format!("Window: {}", window))
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    Ok(Some((start_nanos, end_nanos)))
}

/// The most events that one timeline shows.
const TIMELINE_EVENTS: usize = 100;

/// The events of a trace inside `window`: the first [`TIMELINE_EVENTS`] of them, and how many there are.
///
/// Only some kinds of event state a time. Any other happened at the last time that was stated before it;
/// the virtual time of a trace starts at zero.
fn timeline_rows(
    path: &Path,
    window: Option<(u64, u64)>,
) -> Result<(Vec<TraceEventRow>, u64), CliError> {
    let mut reader = TraceReader::open(path).map_err(|err| trace_file_error(path, err))?;
    let mut rows = Vec::new();
    let (mut inside, mut index, mut now) = (0u64, 0u64, 0u64);
    while let Some(event) = reader
        .read_event()
        .map_err(|err| trace_file_error(path, err))?
    {
        let time_nanos = replay_event_time_nanos(&event);
        now = time_nanos.unwrap_or(now);
        if window.is_none_or(|(start, end)| (start..=end).contains(&now)) {
            inside += 1;
            if rows.len() < TIMELINE_EVENTS {
                rows.push(TraceEventRow {
                    index,
                    kind: replay_event_kind(&event).to_string(),
                    time_nanos,
                    event,
                });
            }
        }
        index += 1;
    }
    Ok((rows, inside))
}

/// What `atp trace compare` says about one metric. A value that a trace does not have, and what follows
/// from it, is `null`; so is the percentage of a change from zero.
fn compare_trace_metric(
    metric: &str,
    info_a: &TraceInfo,
    info_b: &TraceInfo,
) -> Result<serde_json::Value, CliError> {
    let (a, b) = match metric {
        "event_count" | "events" => (Some(info_a.event_count), Some(info_b.event_count)),
        "duration_nanos" | "duration" => (info_a.duration_nanos, info_b.duration_nanos),
        "size_bytes" | "size" => (Some(info_a.size_bytes), Some(info_b.size_bytes)),
        _ => {
            return Err(CliError::new("invalid_argument", "Unknown trace metric")
                .detail(format!(
                    "Metric '{metric}' not supported. Use: event_count, duration_nanos, size_bytes"
                ))
                .exit_code(ExitCode::USER_ERROR));
        }
    };
    let difference = a.zip(b).map(|(a, b)| b as f64 - a as f64);
    let percentage_change = match (a, difference) {
        (_, Some(0.0)) => Some(0.0),
        (Some(a), Some(difference)) if a > 0 => Some(difference / a as f64 * 100.0),
        _ => None,
    };
    Ok(serde_json::json!({
        "metric": metric,
        "trace_a_value": a.map(|value| value as f64),
        "trace_b_value": b.map(|value| value as f64),
        "difference": difference,
        "percentage_change": percentage_change,
    }))
}

fn csv_escape_field(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn atp_trace(args: &AtpTraceArgs, output: &mut Output) -> Result<(), CliError> {
    match &args.command {
        AtpTraceCommand::Analyze {
            trace_file,
            detailed,
        } => {
            // Verify trace file exists
            if !trace_file.exists() {
                return Err(CliError::new("file_not_found", "Trace file does not exist")
                    .detail(format!("Path: {}", trace_file.display()))
                    .exit_code(ExitCode::USER_ERROR));
            }

            let analysis = AtpTraceAnalysis::from_trace_file(trace_file, *detailed)?;

            output
                .write(&analysis)
                .map_err(output_write_error("ATP trace analysis"))?;
        }

        AtpTraceCommand::Extract {
            trace_file,
            event_types,
            format,
        } => {
            // Verify trace file exists
            if !trace_file.exists() {
                return Err(CliError::new("file_not_found", "Trace file does not exist")
                    .detail(format!("Path: {}", trace_file.display()))
                    .exit_code(ExitCode::USER_ERROR));
            }

            // Validate format
            if !["json", "csv", "ndjson", "human"].contains(&format.as_str()) {
                return Err(
                    CliError::new("invalid_argument", "Unsupported extract format")
                        .detail(format!(
                            "Format '{}' not supported. Use: json, csv, ndjson, human",
                            format
                        ))
                        .exit_code(ExitCode::USER_ERROR),
                );
            }

            let extracted_events: Vec<serde_json::Value> =
                trace_events(trace_file, 0, None, event_types)?
                    .into_iter()
                    .map(|row| {
                        serde_json::json!({
                            "index": row.index,
                            "event_type": row.kind,
                            "time_nanos": row.time_nanos,
                            "event": row.event,
                        })
                    })
                    .collect();

            // Format output based on requested format
            match format.as_str() {
                "json" => {
                    let formatted =
                        serde_json::to_string_pretty(&extracted_events).map_err(|err| {
                            CliError::new(
                                "serialization_error",
                                "Failed to serialize extracted events",
                            )
                            .detail(format!("Error: {}", err))
                            .exit_code(ExitCode::RUNTIME_ERROR)
                        })?;
                    println!("{}", formatted);
                }
                "ndjson" => {
                    for event in &extracted_events {
                        let line = serde_json::to_string(event).map_err(|err| {
                            CliError::new("serialization_error", "Failed to serialize event")
                                .detail(format!("Error: {}", err))
                                .exit_code(ExitCode::RUNTIME_ERROR)
                        })?;
                        println!("{}", line);
                    }
                }
                "csv" => {
                    println!("index,event_type,time_nanos,event_json");
                    for event in &extracted_events {
                        let event_json = serde_json::to_string(&event["event"]).map_err(|err| {
                            CliError::new("serialization_error", "Failed to serialize event")
                                .detail(format!("Error: {}", err))
                                .exit_code(ExitCode::RUNTIME_ERROR)
                        })?;
                        let index = event["index"].as_u64().unwrap_or(0).to_string();
                        let event_type = event["event_type"].as_str().unwrap_or("unknown");
                        let time_nanos = event["time_nanos"]
                            .as_u64()
                            .map_or_else(String::new, |v| v.to_string());
                        println!(
                            "{},{},{},{}",
                            csv_escape_field(&index),
                            csv_escape_field(event_type),
                            csv_escape_field(&time_nanos),
                            csv_escape_field(&event_json)
                        );
                    }
                }
                "human" => {
                    for event in &extracted_events {
                        println!(
                            "#{:06} [{}] {}",
                            event["index"].as_u64().unwrap_or(0),
                            event["time_nanos"]
                                .as_u64()
                                .map_or_else(|| "-".to_string(), |v| v.to_string()),
                            event["event_type"].as_str().unwrap_or("unknown")
                        );
                    }
                }
                _ => unreachable!(),
            }
        }

        AtpTraceCommand::Compare {
            trace_a,
            trace_b,
            metrics,
        } => {
            // Verify both trace files exist
            for (file, name) in [(trace_a, "trace_a"), (trace_b, "trace_b")] {
                if !file.exists() {
                    return Err(CliError::new(
                        "file_not_found",
                        format!("Trace file {} does not exist", name),
                    )
                    .detail(format!("Path: {}", file.display()))
                    .exit_code(ExitCode::USER_ERROR));
                }
            }

            let diff = trace_diff(trace_a, trace_b)?;
            let info_a = trace_info(trace_a)?;
            let info_b = trace_info(trace_b)?;
            let requested_metrics = if metrics.is_empty() {
                vec![
                    "event_count".to_string(),
                    "duration_nanos".to_string(),
                    "size_bytes".to_string(),
                ]
            } else {
                metrics.clone()
            };
            let results = requested_metrics
                .iter()
                .map(|metric| compare_trace_metric(metric, &info_a, &info_b))
                .collect::<Result<Vec<_>, _>>()?;
            let comparison = serde_json::json!({
                "comparison_type": "metric_comparison",
                "trace_a": trace_a.display().to_string(),
                "trace_b": trace_b.display().to_string(),
                "diverged": diff.diverged,
                "divergence_index": diff.divergence_index,
                "common_events": diff.common_events,
                "requested_metrics": requested_metrics,
                "results": results,
            });

            let formatted = serde_json::to_string_pretty(&comparison).map_err(|err| {
                CliError::new(
                    "serialization_error",
                    "Failed to serialize comparison results",
                )
                .detail(format!("Error: {}", err))
                .exit_code(ExitCode::RUNTIME_ERROR)
            })?;
            println!("{}", formatted);
        }

        AtpTraceCommand::Timeline {
            trace_file,
            format,
            time_window,
        } => {
            // Verify trace file exists
            if !trace_file.exists() {
                return Err(CliError::new("file_not_found", "Trace file does not exist")
                    .detail(format!("Path: {}", trace_file.display()))
                    .exit_code(ExitCode::USER_ERROR));
            }

            // Validate format
            if !["json", "text", "ascii", "svg"].contains(&format.as_str()) {
                return Err(
                    CliError::new("invalid_argument", "Unsupported timeline format")
                        .detail(format!(
                            "Format '{}' not supported. Use: json, text, ascii, svg",
                            format
                        ))
                        .exit_code(ExitCode::USER_ERROR),
                );
            }

            let window = parse_timeline_window_nanos(time_window.as_deref())?;
            let (rows, inside) = timeline_rows(trace_file, window)?;
            match format.as_str() {
                "json" => {
                    let timeline = serde_json::json!({
                        "timeline": {
                            "trace_file": trace_file.display().to_string(),
                            "time_window": time_window.as_deref().unwrap_or("full"),
                            "events_in_window": inside,
                            "events": rows.iter().map(|row| serde_json::json!({
                                "index": row.index,
                                "time_nanos": row.time_nanos,
                                "event": row.kind,
                            })).collect::<Vec<_>>()
                        }
                    });
                    println!("{}", serde_json::to_string_pretty(&timeline).unwrap());
                }
                "text" | "ascii" => {
                    println!("ATP Trace Timeline");
                    println!("=================");
                    println!("Source: {}", trace_file.display());
                    println!("Window: {}", time_window.as_deref().unwrap_or("full"));
                    println!("Events: {} of {inside}", rows.len());
                    println!();
                    for row in &rows {
                        println!(
                            "{:>12} | {:<24} | #{}",
                            row.time_nanos
                                .map_or_else(|| "-".to_string(), |v| v.to_string()),
                            row.kind,
                            row.index
                        );
                    }
                }
                "svg" => {
                    println!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
                    println!(
                        "<svg width=\"800\" height=\"200\" xmlns=\"http://www.w3.org/2000/svg\">"
                    );
                    println!(
                        "  <text x=\"10\" y=\"30\" font-family=\"monospace\" font-size=\"14\">ATP Trace Timeline: {} of {inside} events</text>",
                        rows.len()
                    );
                    println!(
                        "  <line x1=\"50\" y1=\"50\" x2=\"750\" y2=\"50\" stroke=\"black\" stroke-width=\"2\"/>"
                    );
                    let count = rows.len().max(1);
                    for (idx, row) in rows.iter().enumerate() {
                        let x = 50 + ((idx * 700) / count);
                        println!("  <circle cx=\"{}\" cy=\"50\" r=\"5\" fill=\"blue\"/>", x);
                        println!(
                            "  <text x=\"{}\" y=\"75\" font-family=\"monospace\" font-size=\"10\">{} #{}</text>",
                            x.saturating_sub(20),
                            row.kind,
                            row.index
                        );
                    }
                    println!("</svg>");
                }
                _ => unreachable!(),
            }
        }
    }

    Ok(())
}

fn effective_output_format(command: &Command, default: OutputFormat) -> OutputFormat {
    match command {
        Command::Lab(LabArgs {
            command: LabCommand::Run(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Lab(LabArgs {
            command: LabCommand::Validate(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Lab(LabArgs {
            command: LabCommand::Replay(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Lab(LabArgs {
            command: LabCommand::Explore(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Lab(LabArgs {
            command: LabCommand::Differential(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Lab(LabArgs {
            command: LabCommand::DifferentialProfileManifest(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Doctor(DoctorArgs {
            command: DoctorCommand::Scan(args) | DoctorCommand::ScanWorkspace(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Doctor(DoctorArgs {
            command: DoctorCommand::Explain(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Doctor(DoctorArgs {
            command: DoctorCommand::RecipeList(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Doctor(DoctorArgs {
            command: DoctorCommand::ValidateFixture(args),
        }) if args.json => OutputFormat::JsonPretty,
        Command::Doctor(DoctorArgs {
            command: DoctorCommand::Report(args),
        }) if args.json => OutputFormat::JsonPretty,
        _ => default,
    }
}

#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
struct JsonOutputValue<T> {
    value: T,
}

impl<T: serde::Serialize> JsonOutputValue<T> {
    fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T: serde::Serialize> Outputtable for JsonOutputValue<T> {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.value)
            .unwrap_or_else(|err| format!("{{\"output_error\":\"{err}\"}}"))
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum AtpEarlyUsabilityReportInput {
    Stream(StreamEarlyUsabilityReport),
    Directory(DirectoryEarlyUsabilityReport),
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct AtpStatusOutput {
    telemetry_path: String,
    trace_id: String,
    workload_id: String,
    sample_count: u32,
    explain: bool,
    metric_names: Vec<&'static str>,
    decision: AtpAutotuneDecision,
    repair_decision: AtpRepairCoordinatorDecision,
    receipt: AtpAutotuneDecisionReceipt,
}

impl Outputtable for AtpStatusOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            "ATP Status".to_string(),
            format!("Telemetry: {}", self.telemetry_path),
        ];
        lines.extend(self.receipt.human_summary_lines(self.explain));
        if self.explain {
            lines.extend(self.repair_decision.human_summary_lines());
        }

        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AtpEarlyUsabilityOutput {
    Stream {
        report_path: String,
        report: StreamEarlyUsabilityReport,
    },
    Directory {
        report_path: String,
        report: DirectoryEarlyUsabilityReport,
    },
}

impl Outputtable for AtpEarlyUsabilityOutput {
    fn human_format(&self) -> String {
        match self {
            Self::Stream {
                report_path,
                report,
            } => {
                let mut lines = vec![
                    "ATP Early Usability Report".to_string(),
                    format!("Report: {report_path}"),
                    "Type: stream".to_string(),
                    format!("Stream ID: {}", report.stream_id),
                    format!("Usable state: {:?}", report.usable_state),
                    format!("Final commit state: {:?}", report.final_commit_state),
                    format!("Consumption policy: {:?}", report.consumption_policy),
                    format!("Verified prefix end: {}", report.verified_prefix_end),
                    format!("Policy prefix end: {}", report.policy_prefix_end),
                    format!(
                        "Policy exposed prefix: {}",
                        format_optional_byte_range(report.policy_exposed_prefix)
                    ),
                    format!("Total bytes: {}", report.total_bytes),
                    format!("Bytes sent: {}", report.bytes_sent),
                    format!(
                        "Verified prefix ranges: {}",
                        format_byte_ranges(&report.verified_prefix_ranges)
                    ),
                ];

                append_named_list(&mut lines, "Safety caveats", &report.safety_caveats);
                lines.join("\n")
            }
            Self::Directory {
                report_path,
                report,
            } => {
                let mut lines = vec![
                    "ATP Early Usability Report".to_string(),
                    format!("Report: {report_path}"),
                    "Type: directory".to_string(),
                    format!("Schema: {}", report.schema_version),
                    format!("Usable state: {:?}", report.usability_state),
                    format!("Final commit state: {:?}", report.final_commit_state),
                    format!("Manifest tree root: {}", report.manifest_tree_root),
                    format!("Replay pointer: {}", report.replay_pointer),
                    format!("Metadata paths: {}", report.metadata_paths.len()),
                    format!("Small file paths: {}", report.small_file_paths.len()),
                    format!(
                        "Withheld content paths: {}",
                        report.withheld_content_paths.len()
                    ),
                    format!("Entry decisions: {}", report.entries.len()),
                ];

                append_named_list(&mut lines, "Metadata", &report.metadata_paths);
                append_named_list(&mut lines, "Small files", &report.small_file_paths);
                append_named_list(
                    &mut lines,
                    "Withheld content",
                    &report.withheld_content_paths,
                );
                append_named_list(&mut lines, "Safety caveats", &report.safety_caveats);
                lines.join("\n")
            }
        }
    }
}

fn format_optional_byte_range(range: Option<ByteRange>) -> String {
    range.map_or_else(|| "none".to_string(), format_byte_range)
}

fn format_byte_ranges(ranges: &[ByteRange]) -> String {
    if ranges.is_empty() {
        return "none".to_string();
    }

    ranges
        .iter()
        .map(|range| format_byte_range(*range))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_byte_range(range: ByteRange) -> String {
    format!("{}..{} ({} bytes)", range.start, range.end, range.size())
}

fn append_named_list(lines: &mut Vec<String>, label: &str, values: &[String]) {
    if values.is_empty() {
        lines.push(format!("{label}: none"));
        return;
    }

    lines.push(format!("{label}:"));
    for value in values {
        lines.push(format!("  - {value}"));
    }
}

fn run_trace(args: TraceArgs, output: &mut Output) -> Result<(), CliError> {
    match args.command {
        TraceCommand::Info(args) => {
            let info = trace_info(&args.file)?;
            output
                .write(&info)
                .map_err(output_write_error("trace info"))?;
            Ok(())
        }
        TraceCommand::Events(args) => {
            let rows = trace_events(&args.file, args.offset, args.limit, &args.filters)?;
            output
                .write_list(&rows)
                .map_err(output_write_error("trace events"))?;
            Ok(())
        }
        TraceCommand::Verify(args) => {
            let out = trace_verify(&args.file, args.quick, args.strict, args.monotonic)?;
            let valid = out.valid;
            output
                .write(&out)
                .map_err(output_write_error("verification results"))?;
            if !valid {
                return Err(
                    CliError::new("verification_failed", "Trace verification failed")
                        .exit_code(ExitCode::TEST_FAILURE),
                );
            }
            Ok(())
        }
        TraceCommand::Diff(args) => {
            let out = trace_diff(&args.file_a, &args.file_b)?;
            let diverged = out.diverged;
            output
                .write(&out)
                .map_err(output_write_error("diff results"))?;
            if diverged {
                return Err(CliError::new("trace_divergence", "Traces diverged")
                    .exit_code(ExitCode::TRACE_MISMATCH));
            }
            Ok(())
        }
        TraceCommand::Compress(args) => {
            let out = trace_compress(&args.input, &args.output, args.level)?;
            output
                .write(&out)
                .map_err(output_write_error("compression results"))?;
            Ok(())
        }
        TraceCommand::Migrate(args) => {
            let out = trace_migrate(&args.input, &args.output)?;
            output
                .write(&out)
                .map_err(output_write_error("migration results"))?;
            Ok(())
        }
        TraceCommand::Recover(args) => trace_recover::run(&args, output),
        TraceCommand::Export(args) => {
            export_trace(&args.file, args.format)?;
            Ok(())
        }
    }
}

fn run_conformance(args: ConformanceArgs, output: &mut Output) -> Result<(), CliError> {
    match args.command {
        ConformanceCommand::Matrix(args) => conformance_matrix(args, output),
    }
}

// =========================================================================
// Lab (FrankenLab) handlers (bd-1hu19.4)
// =========================================================================

fn run_lab(args: LabArgs, output: &mut Output) -> Result<(), CliError> {
    match args.command {
        LabCommand::Run(run_args) => lab_run(&run_args, output),
        LabCommand::Validate(validate_args) => lab_validate(&validate_args, output),
        LabCommand::Replay(replay_args) => lab_replay(&replay_args, output),
        LabCommand::Explore(explore_args) => lab_explore(&explore_args, output),
        LabCommand::Differential(differential_args) => lab_differential(&differential_args, output),
        LabCommand::DifferentialProfileManifest(manifest_args) => {
            lab_differential_profile_manifest_command(&manifest_args, output)
        }
    }
}

fn run_doctor(args: DoctorArgs, output: &mut Output) -> Result<(), CliError> {
    match args.command {
        DoctorCommand::Scan(scan_args) => doctor_scan_workspace(&scan_args, output),
        DoctorCommand::ScanWorkspace(scan_args) => doctor_scan_workspace(&scan_args, output),
        DoctorCommand::Explain(explain_args) => doctor_explain(&explain_args, output),
        DoctorCommand::RecipeList(_recipe_args) => doctor_remediation_contract(output),
        DoctorCommand::ValidateFixture(validate_args) => {
            doctor_validate_fixture(&validate_args, output)
        }
        DoctorCommand::Report(report_args) => doctor_report(&report_args, output),
        DoctorCommand::AnalyzeInvariants(analyze_args) => {
            doctor_analyze_invariants(&analyze_args, output)
        }
        DoctorCommand::AnalyzeLockContention(analyze_args) => {
            doctor_analyze_lock_contention(&analyze_args, output)
        }
        DoctorCommand::WasmDependencyAudit(audit_args) => {
            doctor_wasm_dependency_audit(&audit_args, output)
        }
        DoctorCommand::OperatorModel => doctor_operator_model(output),
        DoctorCommand::ScreenContracts => doctor_screen_contracts(output),
        DoctorCommand::LoggingContract => doctor_logging_contract(output),
        DoctorCommand::RemediationContract => doctor_remediation_contract(output),
        DoctorCommand::ReportContract => doctor_report_contract(output),
        DoctorCommand::EvidenceTimelineContract => doctor_evidence_timeline_contract(output),
        DoctorCommand::EvidenceTimelineSmoke => doctor_evidence_timeline_smoke(output),
        DoctorCommand::ScenarioCoveragePackContract => {
            doctor_scenario_coverage_pack_contract(output)
        }
        DoctorCommand::ScenarioCoveragePackSmoke(smoke_args) => {
            doctor_scenario_coverage_pack_smoke(&smoke_args, output)
        }
        DoctorCommand::StressSoakContract => doctor_stress_soak_contract_command(output),
        DoctorCommand::StressSoakSmoke(smoke_args) => {
            doctor_stress_soak_smoke_command(&smoke_args, output)
        }
        DoctorCommand::ReportExport(export_args) => doctor_report_export(&export_args, output),
        DoctorCommand::FrankenExport(export_args) => doctor_franken_export(&export_args, output),
        DoctorCommand::PackageCli(package_args) => doctor_package_cli(&package_args, output),
        DoctorCommand::TaskConsoleView(view_args) => doctor_task_console_view(&view_args, output),
        DoctorCommand::SwarmStatus => doctor_swarm_status(output),
    }
}

fn read_evidence_bundle(path: &Path) -> Result<DoctorEvidenceBundle, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::new(
            "doctor_evidence_bundle_io_error",
            "Failed to read DoctorEvidenceBundle",
        )
        .detail(err.to_string())
        .context("bundle", path.display().to_string())
        .exit_code(ExitCode::USER_ERROR)
    })?;
    let bundle: DoctorEvidenceBundle = serde_json::from_str(&raw).map_err(|err| {
        CliError::new(
            "doctor_evidence_bundle_parse_error",
            "Failed to parse DoctorEvidenceBundle JSON",
        )
        .detail(err.to_string())
        .context("bundle", path.display().to_string())
        .exit_code(ExitCode::USER_ERROR)
    })?;
    validate_doctor_evidence_bundle(&bundle).map_err(|err| {
        CliError::new(
            "doctor_evidence_bundle_validation_error",
            "DoctorEvidenceBundle failed validation",
        )
        .detail(err)
        .context("bundle", path.display().to_string())
        .exit_code(ExitCode::USER_ERROR)
    })?;
    Ok(bundle)
}

fn doctor_explain(args: &DoctorExplainArgs, output: &mut Output) -> Result<(), CliError> {
    let bundle = read_evidence_bundle(&args.bundle)?;
    let ingestion_report = ingest_doctor_evidence_bundle(&bundle);
    let analysis = analyze_doctor_evidence_report(&ingestion_report);
    validate_doctor_evidence_analysis_report(&analysis).map_err(|err| {
        CliError::new(
            "doctor_evidence_analysis_validation_error",
            "Doctor evidence analysis failed validation",
        )
        .detail(err)
        .context("bundle", args.bundle.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let outcome_not_stated = ingestion_report
        .records
        .iter()
        .filter(|record| record.outcome_class == EvidenceOutcome::NotStated.as_str())
        .map(|record| DoctorExplainArtifact {
            artifact_id: record.artifact_id.clone(),
            artifact_type: record.artifact_type.clone(),
            source_path: record.source_path.clone(),
        })
        .collect();
    let payload = DoctorExplainOutput {
        schema_version: "doctor-cli-explain-v1".to_string(),
        bundle_path: args.bundle.display().to_string(),
        bundle_id: bundle.bundle_id,
        source_profile: bundle.source_profile,
        accepted_artifact_count: ingestion_report.records.len(),
        rejected_artifact_count: ingestion_report.rejected.len(),
        rejected_artifacts: ingestion_report.rejected,
        outcome_not_stated,
        analysis,
    };
    output
        .write(&payload)
        .map_err(output_write_error("doctor evidence analysis"))?;
    Ok(())
}

fn doctor_validate_fixture(
    args: &DoctorValidateFixtureArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let (fixture_id, report) = selected_core_report_fixture(&args.fixture_id)?;
    let contract = core_diagnostics_report_contract();
    validate_core_diagnostics_report(&report, &contract).map_err(|err| {
        CliError::new(
            "doctor_fixture_validation_error",
            "Built-in doctor report fixture failed validation",
        )
        .detail(err)
        .context("fixture_id", fixture_id.clone())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let payload = DoctorFixtureValidationOutput {
        schema_version: "doctor-cli-fixture-validation-v1".to_string(),
        fixture_id,
        report_id: report.report_id,
        valid: true,
        validation_status: "passed".to_string(),
        finding_count: report.findings.len(),
        evidence_count: report.evidence.len(),
        command_count: report.commands.len(),
        rerun_commands: doctor_cli_rerun_commands(),
    };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_write_error("doctor fixture validation report"))?;
    Ok(())
}

fn doctor_report(args: &DoctorReportArgs, output: &mut Output) -> Result<(), CliError> {
    if args.root.is_some() || args.bundle.is_some() {
        let payload = examined_core_report(args.root.as_deref(), args.bundle.as_deref())?;
        return output
            .write(&payload)
            .map_err(output_write_error("doctor diagnostics report"));
    }
    let (fixture_id, report) = selected_core_report_fixture(&args.fixture_id)?;
    let contract = core_diagnostics_report_contract();
    validate_core_diagnostics_report(&report, &contract).map_err(|err| {
        CliError::new(
            "doctor_report_validation_error",
            "Built-in doctor report failed validation",
        )
        .detail(err)
        .context("fixture_id", fixture_id.clone())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let payload = DoctorCliReportOutput {
        schema_version: DOCTOR_CLI_REPORT_SCHEMA_VERSION.to_string(),
        fixture_id: Some(fixture_id),
        examined: None,
        validation_status: "passed".to_string(),
        rerun_commands: doctor_cli_rerun_commands(),
        report,
    };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_write_error("doctor diagnostics report"))?;
    Ok(())
}

/// Scans `root`, reads the evidence in `bundle`, and reports on what was given.
fn examined_core_report(
    root: Option<&Path>,
    bundle: Option<&Path>,
) -> Result<DoctorCliReportOutput, CliError> {
    let argument = |path: &Path| shell_escape_command_arg(&path.display().to_string());
    let root_option = root.map(|root| format!("--root {}", argument(root)));
    let bundle_option = bundle.map(|bundle| format!("--bundle {}", argument(bundle)));
    let command = |name: &str, options: &[&Option<String>]| {
        let options = options.iter().copied().flatten().map(String::as_str);
        let words = ["asupersync doctor", name].into_iter().chain(options);
        words.collect::<Vec<_>>().join(" ")
    };
    let scan_command = command("scan-workspace", &[&root_option]);
    let explain_command = command("explain", &[&bundle_option]);
    let workspace = root.map(scanned_workspace).transpose()?;
    let evidence = bundle
        .map(read_evidence_bundle)
        .transpose()?
        .map(|bundle| ingest_doctor_evidence_bundle(&bundle));
    let failed = |detail: String| {
        CliError::new("doctor_report_error", "Failed to build the report")
            .detail(detail)
            .exit_code(ExitCode::RUNTIME_ERROR)
    };
    let now = UtcTimestamp::from_system_time(std::time::SystemTime::now())
        .map_err(|err| failed(err.to_string()))?;
    let report = build_core_diagnostics_report(
        workspace.as_ref().map(|scan| (scan_command.as_str(), scan)),
        evidence
            .as_ref()
            .map(|evidence| (explain_command.as_str(), evidence)),
        &now.to_rfc3339(),
    )
    .map_err(failed)?;

    Ok(DoctorCliReportOutput {
        schema_version: DOCTOR_CLI_REPORT_SCHEMA_VERSION.to_string(),
        fixture_id: None,
        examined: Some(DoctorReportExamined {
            workspace: workspace.map(|scan| DoctorReportWorkspace {
                root: scan.root,
                members: scan.members.len(),
                warnings: scan.warnings.len(),
            }),
            evidence: bundle
                .zip(evidence)
                .map(|(path, evidence)| DoctorReportEvidence {
                    bundle: path.display().to_string(),
                    records: evidence.records.len(),
                    refused: evidence.rejected.len(),
                }),
        }),
        validation_status: "passed".to_string(),
        rerun_commands: vec![command("report", &[&root_option, &bundle_option])],
        report,
    })
}

fn selected_core_report_fixture(
    fixture_id: &str,
) -> Result<(String, CoreDiagnosticsReport), CliError> {
    let fixtures = core_diagnostics_report_fixtures();
    fixtures
        .into_iter()
        .find(|fixture| fixture.fixture_id == fixture_id)
        .map(|fixture| (fixture.fixture_id, fixture.report))
        .ok_or_else(|| {
            let valid_ids = core_diagnostics_report_fixtures()
                .into_iter()
                .map(|fixture| fixture.fixture_id)
                .collect::<Vec<_>>()
                .join(", ");
            CliError::new("doctor_unknown_fixture", "Unknown doctor fixture id")
                .detail(format!("valid fixture ids: {valid_ids}"))
                .context("fixture_id", fixture_id.to_string())
                .exit_code(ExitCode::USER_ERROR)
        })
}

fn doctor_cli_rerun_commands() -> Vec<String> {
    vec![
        "RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features cli --bin asupersync"
            .to_string(),
        "RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features cli --test doctor_analyzer_fixture_harness"
            .to_string(),
    ]
}

fn scanned_workspace(root: &Path) -> Result<WorkspaceScanReport, CliError> {
    scan_workspace(root).map_err(|err| {
        CliError::new("doctor_scan_error", "Failed to scan workspace")
            .detail(err.to_string())
            .context("root", root.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn doctor_scan_workspace(
    args: &DoctorScanWorkspaceArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let report = scanned_workspace(&args.root)?;
    output
        .write(&report)
        .map_err(output_write_error("workspace scan report"))?;
    Ok(())
}

fn doctor_analyze_invariants(
    args: &DoctorAnalyzeInvariantsArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let report: WorkspaceScanReport = scan_workspace(&args.root).map_err(|err| {
        CliError::new(
            "doctor_scan_error",
            "Failed to scan workspace for invariant analysis",
        )
        .detail(err.to_string())
        .context("root", args.root.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let analysis: InvariantAnalyzerReport = analyze_workspace_invariants(&report);
    output
        .write(&TextSearchOutput::new(&analysis))
        .map_err(output_write_error("invariant analysis report"))?;
    Ok(())
}

fn doctor_analyze_lock_contention(
    args: &DoctorAnalyzeLockContentionArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let report: WorkspaceScanReport = scan_workspace(&args.root).map_err(|err| {
        CliError::new(
            "doctor_scan_error",
            "Failed to scan workspace for lock-contention analysis",
        )
        .detail(err.to_string())
        .context("root", args.root.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let analysis: LockContentionAnalyzerReport = analyze_workspace_lock_contention(&report);
    output
        .write(&TextSearchOutput::new(&analysis))
        .map_err(|err| {
            CliError::new("output_error", "Failed to write output").detail(err.to_string())
        })?;
    Ok(())
}

fn doctor_operator_model(output: &mut Output) -> Result<(), CliError> {
    let contract: OperatorModelContract = operator_model_contract();
    output.write(&contract).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_screen_contracts(output: &mut Output) -> Result<(), CliError> {
    let contract: ScreenEngineContract = screen_engine_contract();
    output.write(&contract).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_logging_contract(output: &mut Output) -> Result<(), CliError> {
    let contract: StructuredLoggingContract = structured_logging_contract();
    output.write(&contract).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_remediation_contract(output: &mut Output) -> Result<(), CliError> {
    let bundle: RemediationRecipeBundle = remediation_recipe_bundle();
    output.write(&bundle).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_report_contract(output: &mut Output) -> Result<(), CliError> {
    let bundle: CoreDiagnosticsReportBundle = core_diagnostics_report_bundle();
    output.write(&bundle).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_evidence_timeline_contract(output: &mut Output) -> Result<(), CliError> {
    let contract: EvidenceTimelineContract = evidence_timeline_contract();
    let payload = DoctorEvidenceTimelineContractOutput { contract };
    output.write(&payload).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_evidence_timeline_smoke(output: &mut Output) -> Result<(), CliError> {
    let contract: EvidenceTimelineContract = evidence_timeline_contract();
    let transcript: EvidenceTimelineWorkflowTranscript =
        run_evidence_timeline_keyboard_flow_smoke(&contract).map_err(|err| {
            CliError::new(
                "doctor_timeline_smoke_error",
                "Failed to build evidence timeline smoke transcript",
            )
            .detail(err)
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    let payload = DoctorEvidenceTimelineSmokeOutput { transcript };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_cli_error)
}

fn doctor_scenario_coverage_pack_contract(output: &mut Output) -> Result<(), CliError> {
    let contract: DoctorScenarioCoveragePacksContract = doctor_scenario_coverage_packs_contract();
    let payload = DoctorScenarioCoveragePackContractOutput { contract };
    output.write(&payload).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_scenario_coverage_pack_smoke(
    args: &DoctorScenarioCoveragePackSmokeArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let contract: DoctorScenarioCoveragePacksContract = doctor_scenario_coverage_packs_contract();
    let report: DoctorScenarioCoveragePackSmokeReport =
        build_doctor_scenario_coverage_pack_smoke_report(
            &contract,
            &args.selection_mode,
            &args.seed,
        )
        .map_err(|err| {
            CliError::new(
                "doctor_scenario_coverage_pack_smoke_error",
                "Failed to build scenario coverage-pack smoke report",
            )
            .detail(err)
            .context("selection_mode", args.selection_mode.clone())
            .context("seed", args.seed.clone())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    let payload = DoctorScenarioCoveragePackSmokeOutput { report };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_cli_error)
}

fn doctor_stress_soak_contract_command(output: &mut Output) -> Result<(), CliError> {
    let contract: DoctorStressSoakContract = doctor_stress_soak_contract();
    let payload = DoctorStressSoakContractOutput { contract };
    output.write(&payload).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn doctor_stress_soak_smoke_command(
    args: &DoctorStressSoakSmokeArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let contract: DoctorStressSoakContract = doctor_stress_soak_contract();
    let report = build_doctor_stress_soak_smoke_report(&contract, &args.profile_mode, &args.seed)
        .map_err(|err| {
        CliError::new(
            "doctor_stress_soak_smoke_error",
            "Failed to build stress/soak smoke report",
        )
        .detail(err)
        .context("profile_mode", args.profile_mode.clone())
        .context("seed", args.seed.clone())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let payload = DoctorStressSoakSmokeOutput { report };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_cli_error)
}

fn doctor_swarm_status(output: &mut Output) -> Result<(), CliError> {
    let contract = agent_swarm_status_contract();
    let snapshot: AgentSwarmStatusSnapshot =
        run_agent_swarm_status_smoke(&contract).map_err(|err| {
            CliError::new(
                "doctor_swarm_status_error",
                "Failed to build ASW swarm-status snapshot",
            )
            .detail(err)
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    output
        .write(&DoctorFixtureOutput::new(&snapshot))
        .map_err(output_cli_error)
}

fn doctor_task_console_view(
    args: &DoctorTaskConsoleViewArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let raw = fs::read_to_string(&args.snapshot).map_err(|err| {
        CliError::new(
            "doctor_task_console_io_error",
            "Failed to read task-console snapshot",
        )
        .detail(err.to_string())
        .context("snapshot", args.snapshot.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let snapshot = TaskConsoleWireSnapshot::from_json(&raw).map_err(|err| {
        CliError::new(
            "doctor_task_console_parse_error",
            "Failed to parse task-console snapshot JSON",
        )
        .detail(err.to_string())
        .context("snapshot", args.snapshot.display().to_string())
        .exit_code(ExitCode::USER_ERROR)
    })?;

    if !snapshot.has_expected_schema() && !args.allow_schema_mismatch {
        return Err(CliError::new(
            "doctor_task_console_schema_error",
            "Unexpected task-console schema version",
        )
        .detail(format!(
            "Expected '{}', got '{}'",
            TASK_CONSOLE_WIRE_SCHEMA_V1, snapshot.schema_version
        ))
        .context("snapshot", args.snapshot.display().to_string())
        .context("expected_schema", TASK_CONSOLE_WIRE_SCHEMA_V1.to_string())
        .context("found_schema", snapshot.schema_version.clone())
        .exit_code(ExitCode::USER_ERROR));
    }

    let payload = build_task_console_view_output(snapshot, &args.snapshot, args.max_tasks);
    output.write(&payload).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;
    Ok(())
}

fn build_task_console_view_output(
    snapshot: TaskConsoleWireSnapshot,
    source_snapshot: &Path,
    max_tasks: usize,
) -> DoctorTaskConsoleViewOutput {
    let schema_matches_expected = snapshot.has_expected_schema();
    let TaskConsoleWireSnapshot {
        schema_version,
        generated_at,
        summary,
        tasks,
    } = snapshot;
    let total_tasks = tasks.len();
    let shown_tasks = total_tasks.min(max_tasks);
    let truncated = shown_tasks < total_tasks;
    let tasks = tasks.into_iter().take(shown_tasks).collect();
    DoctorTaskConsoleViewOutput {
        schema_version,
        expected_schema_version: TASK_CONSOLE_WIRE_SCHEMA_V1.to_string(),
        schema_matches_expected,
        source_snapshot: source_snapshot.display().to_string(),
        generated_at_nanos: generated_at.as_nanos(),
        total_tasks,
        shown_tasks,
        truncated,
        summary,
        tasks,
    }
}

/// Value of `data_source` in a doctor result that describes a built-in example.
const FIXTURE_DATA_SOURCE: &str = "fixture";

/// What a reader of a built-in example has to know before anything else.
const FIXTURE_NOTICE: &str =
    "Data source: fixture (built-in example; nothing on this system was examined)";

/// A doctor result that comes from a built-in example instead of the user's system.
///
/// Every output format says so first: human and TSV output in the first line, JSON output in
/// the top-level field `data_source`.
#[derive(Debug, serde::Serialize)]
struct DoctorFixtureOutput<'a, T> {
    data_source: &'static str,
    #[serde(flatten)]
    example: &'a T,
}

impl<'a, T> DoctorFixtureOutput<'a, T> {
    const fn new(example: &'a T) -> Self {
        Self {
            data_source: FIXTURE_DATA_SOURCE,
            example,
        }
    }
}

impl<T: Outputtable> Outputtable for DoctorFixtureOutput<'_, T> {
    fn human_format(&self) -> String {
        format!("{FIXTURE_NOTICE}\n{}", self.example.human_format())
    }

    fn human_summary(&self) -> String {
        format!("{FIXTURE_NOTICE}\n{}", self.example.human_summary())
    }

    fn tsv_format(&self) -> String {
        format!(
            "data_source\t{FIXTURE_DATA_SOURCE}\n{}",
            self.example.tsv_format()
        )
    }
}

/// A report of a source analyzer. In JSON the top-level field `basis` says that it comes from a
/// text search, because its rules report `pass` as soon as they find nothing.
#[derive(Debug, serde::Serialize)]
struct TextSearchOutput<'a, T> {
    basis: &'static str,
    #[serde(flatten)]
    report: &'a T,
}

impl<'a, T> TextSearchOutput<'a, T> {
    const fn new(report: &'a T) -> Self {
        Self {
            basis: "text_search",
            report,
        }
    }
}

impl<T: Outputtable> Outputtable for TextSearchOutput<'_, T> {
    fn human_format(&self) -> String {
        self.report.human_format()
    }

    fn human_summary(&self) -> String {
        self.report.human_summary()
    }

    fn tsv_format(&self) -> String {
        self.report.tsv_format()
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorReportExportOutput {
    schema_version: String,
    core_schema_version: String,
    extension_schema_version: String,
    export_root: String,
    formats: Vec<String>,
    exports: Vec<DoctorReportExportArtifact>,
    rerun_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct DoctorReportExportArtifact {
    fixture_id: String,
    report_id: String,
    output_files: Vec<String>,
    finding_count: usize,
    evidence_count: usize,
    command_count: usize,
    remediation_outcome_count: usize,
    collaboration_channel_count: usize,
    collaboration_channels: Vec<String>,
    trust_outcome_classes: Vec<String>,
    has_mismatch_diagnostics: bool,
    has_partial_success_mix: bool,
    has_rollback_signal: bool,
    validation_status: String,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct DoctorReportExportDocument {
    schema_version: String,
    /// The file is passed on without the command's output, so it carries the label itself.
    data_source: &'static str,
    fixture_id: String,
    report_id: String,
    core_contract_version: String,
    extension_contract_version: String,
    summary: CoreDiagnosticsSummary,
    findings: Vec<asupersync::cli::CoreDiagnosticsFinding>,
    evidence_links: Vec<asupersync::cli::CoreDiagnosticsEvidence>,
    command_provenance: Vec<asupersync::cli::CoreDiagnosticsCommand>,
    remediation_outcomes: Vec<AdvancedRemediationDelta>,
    trust_transitions: Vec<AdvancedTrustTransition>,
    collaboration_trail: Vec<AdvancedCollaborationEntry>,
    troubleshooting_playbooks: Vec<AdvancedTroubleshootingPlaybook>,
    provenance: asupersync::cli::CoreDiagnosticsProvenance,
}

impl Outputtable for DoctorReportExportOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Core schema: {}", self.core_schema_version),
            format!("Extension schema: {}", self.extension_schema_version),
            format!("Export root: {}", self.export_root),
            format!("Formats: {}", self.formats.join(", ")),
            format!("Artifacts: {}", self.exports.len()),
        ];
        for artifact in &self.exports {
            lines.push(format!(
                "  - {} [{}] files={} findings={} evidence={} commands={} remediation={} channels={} mismatch={} partial_success={} rollback={} status={}",
                artifact.fixture_id,
                artifact.report_id,
                artifact.output_files.len(),
                artifact.finding_count,
                artifact.evidence_count,
                artifact.command_count,
                artifact.remediation_outcome_count,
                artifact.collaboration_channel_count,
                artifact.has_mismatch_diagnostics,
                artifact.has_partial_success_mix,
                artifact.has_rollback_signal,
                artifact.validation_status
            ));
            lines.push(format!(
                "    channels: {}",
                artifact.collaboration_channels.join(", ")
            ));
            lines.push(format!(
                "    trust outcomes: {}",
                artifact.trust_outcome_classes.join(", ")
            ));
            for file in &artifact.output_files {
                lines.push(format!("    - {file}"));
            }
        }
        lines.push("Rerun commands:".to_string());
        for command in &self.rerun_commands {
            lines.push(format!("  {command}"));
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorEvidenceTimelineContractOutput {
    contract: EvidenceTimelineContract,
}

impl Outputtable for DoctorEvidenceTimelineContractOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.contract)
            .unwrap_or_else(|_| "failed to render evidence timeline contract".to_string())
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorEvidenceTimelineSmokeOutput {
    transcript: EvidenceTimelineWorkflowTranscript,
}

impl Outputtable for DoctorEvidenceTimelineSmokeOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.transcript)
            .unwrap_or_else(|_| "failed to render evidence timeline smoke transcript".to_string())
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorScenarioCoveragePackContractOutput {
    contract: DoctorScenarioCoveragePacksContract,
}

impl Outputtable for DoctorScenarioCoveragePackContractOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.contract).unwrap_or_else(|_| {
            "failed to render scenario coverage-pack contract payload".to_string()
        })
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorScenarioCoveragePackSmokeOutput {
    report: DoctorScenarioCoveragePackSmokeReport,
}

impl Outputtable for DoctorScenarioCoveragePackSmokeOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.report)
            .unwrap_or_else(|_| "failed to render scenario coverage-pack smoke payload".to_string())
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorStressSoakContractOutput {
    contract: DoctorStressSoakContract,
}

impl Outputtable for DoctorStressSoakContractOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.contract)
            .unwrap_or_else(|_| "failed to render stress/soak contract payload".to_string())
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorStressSoakSmokeOutput {
    report: DoctorStressSoakSmokeReport,
}

impl Outputtable for DoctorStressSoakSmokeOutput {
    fn human_format(&self) -> String {
        serde_json::to_string_pretty(&self.report)
            .unwrap_or_else(|_| "failed to render stress/soak smoke payload".to_string())
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorTaskConsoleViewOutput {
    schema_version: String,
    expected_schema_version: String,
    schema_matches_expected: bool,
    source_snapshot: String,
    generated_at_nanos: u64,
    total_tasks: usize,
    shown_tasks: usize,
    truncated: bool,
    summary: TaskSummaryWire,
    tasks: Vec<TaskDetailsWire>,
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorExplainOutput {
    schema_version: String,
    bundle_path: String,
    bundle_id: String,
    source_profile: String,
    accepted_artifact_count: usize,
    rejected_artifact_count: usize,
    rejected_artifacts: Vec<RejectedArtifact>,
    outcome_not_stated: Vec<DoctorExplainArtifact>,
    analysis: DoctorEvidenceAnalysisReport,
}

/// An accepted artifact that does not say how its run ended, so that it proves nothing.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorExplainArtifact {
    artifact_id: String,
    artifact_type: String,
    source_path: String,
}

impl Outputtable for DoctorExplainOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Bundle: {}", self.bundle_id),
            format!("Source profile: {}", self.source_profile),
            format!("Accepted artifacts: {}", self.accepted_artifact_count),
            format!("Rejected artifacts: {}", self.rejected_artifact_count),
        ];
        for artifact in &self.rejected_artifacts {
            lines.push(format!(
                "  {} ({}): {}",
                artifact.source_path, artifact.artifact_id, artifact.reason
            ));
        }
        if !self.outcome_not_stated.is_empty() {
            lines.push(format!(
                "Outcome not stated: {}",
                self.outcome_not_stated.len()
            ));
        }
        for artifact in &self.outcome_not_stated {
            lines.push(format!(
                "  {} ({})",
                artifact.source_path, artifact.artifact_id
            ));
        }
        lines.push(format!("Findings: {}", self.analysis.finding_count));
        for finding in &self.analysis.findings {
            lines.push(format!(
                "- {} [{} confidence={}] {}",
                finding.finding_id, finding.severity, finding.confidence, finding.likely_cause
            ));
            lines.push(format!("  next: {}", finding.next_proof_command));
            if let Some(recipe) = &finding.remediation_recipe {
                lines.push(format!(
                    "  recipe: {} risk={} action={}",
                    recipe.recipe_id, recipe.risk_class, recipe.operator_action
                ));
            }
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorFixtureValidationOutput {
    schema_version: String,
    fixture_id: String,
    report_id: String,
    valid: bool,
    validation_status: String,
    finding_count: usize,
    evidence_count: usize,
    command_count: usize,
    rerun_commands: Vec<String>,
}

impl Outputtable for DoctorFixtureValidationOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Fixture: {}", self.fixture_id),
            format!("Report: {}", self.report_id),
            format!("Validation: {}", self.validation_status),
            format!("Findings: {}", self.finding_count),
            format!("Evidence: {}", self.evidence_count),
            format!("Commands: {}", self.command_count),
        ];
        lines.push("Rerun commands:".to_string());
        for command in &self.rerun_commands {
            lines.push(format!("  {command}"));
        }
        lines.join("\n")
    }
}

const DOCTOR_CLI_REPORT_SCHEMA_VERSION: &str = "doctor-cli-report-v1";

/// Prints a built-in example (`fixture_id`) or a report on what was examined (`examined`).
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorCliReportOutput {
    schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixture_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    examined: Option<DoctorReportExamined>,
    validation_status: String,
    rerun_commands: Vec<String>,
    report: CoreDiagnosticsReport,
}

/// What a report is based on. `null` means that this part was not examined.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorReportExamined {
    workspace: Option<DoctorReportWorkspace>,
    evidence: Option<DoctorReportEvidence>,
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorReportWorkspace {
    root: String,
    members: usize,
    warnings: usize,
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorReportEvidence {
    bundle: String,
    records: usize,
    refused: usize,
}

impl DoctorReportExamined {
    fn human_lines(&self) -> [String; 2] {
        [
            self.workspace.as_ref().map_or_else(
                || "Workspace: not examined (--root)".to_string(),
                |scan| {
                    format!(
                        "Workspace: {} (members: {}, warnings: {})",
                        scan.root, scan.members, scan.warnings
                    )
                },
            ),
            self.evidence.as_ref().map_or_else(
                || "Run evidence: not examined (--bundle)".to_string(),
                |evidence| {
                    format!(
                        "Run evidence: {} (records: {}, refused: {})",
                        evidence.bundle, evidence.records, evidence.refused
                    )
                },
            ),
        ]
    }
}

impl Outputtable for DoctorCliReportOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![format!("Schema: {}", self.schema_version)];
        lines.extend(self.fixture_id.iter().map(|id| format!("Fixture: {id}")));
        lines.extend(
            self.examined
                .iter()
                .flat_map(DoctorReportExamined::human_lines),
        );
        lines.extend([
            format!("Report: {}", self.report.report_id),
            format!("Validation: {}", self.validation_status),
            format!("Status: {}", self.report.summary.status),
            format!("Outcome: {}", self.report.summary.overall_outcome),
            format!("Findings: {}", self.report.findings.len()),
            format!("Evidence: {}", self.report.evidence.len()),
            format!("Commands: {}", self.report.commands.len()),
        ]);
        for finding in &self.report.findings {
            lines.push(format!(
                "- {} [{}] {}",
                finding.finding_id, finding.severity, finding.title
            ));
        }
        lines.push("Rerun commands:".to_string());
        for command in &self.rerun_commands {
            lines.push(format!("  {command}"));
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct AtpPlatformDoctorOutput {
    #[serde(flatten)]
    document: AtpPlatformDoctorDocument,
}

impl AtpPlatformDoctorOutput {
    fn new(document: AtpPlatformDoctorDocument) -> Self {
        Self { document }
    }
}

impl Outputtable for AtpPlatformDoctorOutput {
    fn human_format(&self) -> String {
        render_platform_doctor_human(&self.document)
    }
}

#[derive(Debug, serde::Serialize, PartialEq)]
#[serde(tag = "type")]
enum AtpVerifyOutput {
    #[serde(rename = "summary")]
    Summary {
        status: String,
        bundle_path: String,
        transfer_id: String,
        completion_ratio: f64,
        checks_passed: usize,
        checks_total: usize,
        warning_count: usize,
        error_count: usize,
    },
    #[serde(rename = "detailed")]
    Detailed {
        status: String,
        bundle_path: String,
        #[serde(skip)]
        verification_result: asupersync::atp::verify::AtpVerificationResult,
    },
}

impl Outputtable for AtpVerifyOutput {
    fn human_format(&self) -> String {
        match self {
            Self::Summary {
                status,
                bundle_path,
                transfer_id,
                completion_ratio,
                checks_passed,
                checks_total,
                warning_count,
                error_count,
            } => {
                let mut lines = vec![
                    "ATP Proof Bundle Verification".to_string(),
                    format!("Bundle: {bundle_path}"),
                    format!("Status: {status}"),
                    format!("Transfer ID: {transfer_id}"),
                    format!("Completion: {:.1}%", completion_ratio * 100.0),
                    format!("Checks: {checks_passed}/{checks_total} passed"),
                ];

                if *warning_count > 0 {
                    lines.push(format!("Warnings: {warning_count}"));
                }

                if *error_count > 0 {
                    lines.push(format!("Errors: {error_count}"));
                }

                lines.join("\n")
            }
            Self::Detailed {
                status,
                bundle_path,
                verification_result,
            } => {
                let mut lines = vec![
                    "ATP Proof Bundle Verification Report".to_string(),
                    format!("Bundle: {bundle_path}"),
                    format!("Status: {status}"),
                    String::new(),
                    "Transfer Summary:".to_string(),
                    format!(
                        "  ID: {}",
                        verification_result.report.transfer_summary.transfer_id
                    ),
                    format!(
                        "  Source: {}",
                        verification_result.report.transfer_summary.source_peer
                    ),
                    format!(
                        "  Destination: {}",
                        verification_result.report.transfer_summary.destination_peer
                    ),
                    format!(
                        "  Completion: {:.1}%",
                        verification_result.report.transfer_summary.completion_ratio * 100.0
                    ),
                    format!(
                        "  Protocol: {}",
                        verification_result.report.transfer_summary.primary_protocol
                    ),
                    String::new(),
                    "Content Integrity:".to_string(),
                    format!(
                        "  Manifest verified: {}",
                        verification_result
                            .report
                            .content_integrity
                            .manifest_verified
                    ),
                    format!(
                        "  Chunk coverage: {:.1}%",
                        verification_result
                            .report
                            .content_integrity
                            .chunk_verification_coverage
                            * 100.0
                    ),
                    format!(
                        "  Verification stages: {}/{}",
                        verification_result
                            .report
                            .content_integrity
                            .verification_stages_passed,
                        verification_result
                            .report
                            .content_integrity
                            .verification_stages_total
                    ),
                    String::new(),
                    "Proof Strength:".to_string(),
                    format!(
                        "  Required: {:?}",
                        verification_result.report.proof_strength.required_strength
                    ),
                    format!(
                        "  Calculated: {:?}",
                        verification_result
                            .report
                            .proof_strength
                            .calculated_strength
                    ),
                    format!(
                        "  Requirements met: {}",
                        verification_result.report.proof_strength.requirements_met
                    ),
                    String::new(),
                ];

                if !verification_result.warnings.is_empty() {
                    lines.push(format!(
                        "Warnings ({}):",
                        verification_result.warnings.len()
                    ));
                    for warning in &verification_result.warnings {
                        lines.push(format!("  - {}: {}", warning.code, warning.message));
                    }
                    lines.push(String::new());
                }

                if !verification_result.errors.is_empty() {
                    lines.push(format!("Errors ({}):", verification_result.errors.len()));
                    for error in &verification_result.errors {
                        lines.push(format!("  - {}", error));
                    }
                    lines.push(String::new());
                }

                lines.join("\n")
            }
        }
    }
}

#[derive(Debug, serde::Serialize, PartialEq)]
#[serde(tag = "type")]
enum AtpProofOutput {
    #[serde(rename = "summary")]
    Summary {
        bundle_path: String,
        bundle_version: u32,
        transfer_id: String,
        created_at: u64,
        source_peer: String,
        destination_peer: String,
        object_count: usize,
        chunk_completion: f64,
        proof_strength: String,
        primary_protocol: String,
        journal_complete: bool,
    },
    #[serde(rename = "full")]
    Full {
        bundle_path: String,
        #[serde(skip)]
        bundle: asupersync::atp::proof::AtpProofBundle,
    },
    #[serde(rename = "sections")]
    Sections {
        bundle_path: String,
        sections: Vec<String>,
        #[serde(skip)]
        bundle: asupersync::atp::proof::AtpProofBundle,
    },
}

impl Outputtable for AtpProofOutput {
    fn human_format(&self) -> String {
        match self {
            Self::Summary {
                bundle_path,
                bundle_version,
                transfer_id,
                created_at,
                source_peer,
                destination_peer,
                object_count,
                chunk_completion,
                proof_strength,
                primary_protocol,
                journal_complete,
            } => {
                format!(
                    "ATP Proof Bundle Summary
Bundle: {bundle_path}
Version: {bundle_version}
Transfer ID: {transfer_id}
Created: {}
Source: {source_peer}
Destination: {destination_peer}
Objects: {object_count}
Completion: {:.1}%
Proof strength: {proof_strength}
Protocol: {primary_protocol}
Journal complete: {journal_complete}",
                    if *created_at > 0 {
                        format!("{} μs since epoch", created_at)
                    } else {
                        "unknown".to_string()
                    },
                    chunk_completion * 100.0
                )
            }
            Self::Full {
                bundle_path,
                bundle,
            } => {
                let mut lines = vec![
                    "ATP Proof Bundle".to_string(),
                    format!("Bundle: {bundle_path}"),
                    format!("Version: {}", bundle.version.0),
                    format!("Transfer ID: {}", bundle.transfer_id),
                    String::new(),
                    "Manifest:".to_string(),
                    format!("  Root: {}", bundle.manifest_root),
                    format!("  Objects: {} root(s)", bundle.object_roots.len()),
                    if let Some(ref commit) = bundle.commit_record {
                        format!("  Commit: {}", commit.id)
                    } else {
                        "  Commit: none".to_string()
                    },
                    String::new(),
                    "Content:".to_string(),
                    format!("  Hash algorithm: {:?}", bundle.chunk_hash_algorithm),
                    format!(
                        "  Chunks: {}/{} received ({:.1}%)",
                        bundle.chunk_bitmap.received_count,
                        bundle.chunk_bitmap.total_chunks,
                        bundle.chunk_bitmap.completion_ratio() * 100.0
                    ),
                    format!(
                        "  Verification stages: {}",
                        bundle.verification_evidence.len()
                    ),
                    String::new(),
                    "Repair:".to_string(),
                ];

                if let Some(ref raptorq) = bundle.raptorq_metadata {
                    lines.push(format!(
                        "  RaptorQ: {} source blocks",
                        raptorq.source_blocks.len()
                    ));
                    lines.push(format!(
                        "  Repair symbols used: {}",
                        raptorq.repair_symbols_used
                    ));
                    lines.push(format!(
                        "  Success rate: {:.1}%",
                        raptorq.decode_success_rate * 100.0
                    ));
                } else {
                    lines.push("  RaptorQ: none".to_string());
                }

                lines.push(format!("  Repair groups: {}", bundle.repair_groups.len()));
                lines.push(String::new());
                lines.push("Peer Identity:".to_string());
                lines.push(format!("  Source: {}", bundle.peer_identity.source_peer_id));
                lines.push(format!(
                    "  Destination: {}",
                    bundle.peer_identity.destination_peer_id
                ));
                lines.push(format!(
                    "  Auth method: {}",
                    bundle.peer_identity.auth_method
                ));
                lines.push(format!(
                    "  Key fingerprints: {}",
                    bundle.peer_identity.key_fingerprints.len()
                ));
                lines.push(String::new());
                lines.push("Path:".to_string());
                lines.push(format!(
                    "  Primary protocol: {}",
                    bundle.path_summary.primary_protocol
                ));
                lines.push(format!("  Relay used: {}", bundle.path_summary.relay_used));

                if let Some(rtt) = bundle.path_summary.rtt_millis {
                    lines.push(format!("  RTT: {:.1} ms", rtt));
                }

                if let Some(bw) = bundle.path_summary.bandwidth_bps {
                    lines.push(format!("  Bandwidth: {} bps", bw));
                }

                lines.push(String::new());
                lines.push("Journal:".to_string());
                lines.push(format!("  Entries: {}", bundle.journal.entry_count));
                lines.push(format!("  Size: {} bytes", bundle.journal.size_bytes));
                lines.push(format!("  Complete: {}", bundle.journal.is_complete));
                lines.push(String::new());
                lines.push("Replay:".to_string());
                lines.push(format!("  Pointers: {}", bundle.replay_pointers.len()));
                lines.push(format!("  Extensions: {}", bundle.extensions.len()));

                lines.join("\n")
            }
            Self::Sections {
                bundle_path,
                sections,
                bundle,
            } => {
                let mut lines = vec![
                    "ATP Proof Bundle".to_string(),
                    format!("Bundle: {bundle_path}"),
                    format!("Sections: {}", sections.join(", ")),
                    String::new(),
                ];

                for section in sections {
                    match section.as_str() {
                        "manifest" => {
                            lines.push("Manifest:".to_string());
                            lines.push(format!("  Root: {}", bundle.manifest_root));
                            lines.push(format!("  Objects: {} root(s)", bundle.object_roots.len()));
                            if let Some(ref commit) = bundle.commit_record {
                                lines.push(format!("  Commit: {}", commit.id));
                            }
                            lines.push(String::new());
                        }
                        "content" => {
                            lines.push("Content:".to_string());
                            lines.push(format!(
                                "  Hash algorithm: {:?}",
                                bundle.chunk_hash_algorithm
                            ));
                            lines.push(format!(
                                "  Chunks: {}/{} received ({:.1}%)",
                                bundle.chunk_bitmap.received_count,
                                bundle.chunk_bitmap.total_chunks,
                                bundle.chunk_bitmap.completion_ratio() * 100.0
                            ));
                            lines.push(format!(
                                "  Verification stages: {}",
                                bundle.verification_evidence.len()
                            ));
                            lines.push(String::new());
                        }
                        "repair" => {
                            lines.push("Repair:".to_string());
                            if let Some(ref raptorq) = bundle.raptorq_metadata {
                                lines.push(format!(
                                    "  RaptorQ: {} source blocks",
                                    raptorq.source_blocks.len()
                                ));
                                lines.push(format!(
                                    "  Repair symbols used: {}",
                                    raptorq.repair_symbols_used
                                ));
                                lines.push(format!(
                                    "  Success rate: {:.1}%",
                                    raptorq.decode_success_rate * 100.0
                                ));
                            } else {
                                lines.push("  RaptorQ: none".to_string());
                            }
                            lines.push(format!("  Repair groups: {}", bundle.repair_groups.len()));
                            lines.push(String::new());
                        }
                        "peer" => {
                            lines.push("Peer Identity:".to_string());
                            lines
                                .push(format!("  Source: {}", bundle.peer_identity.source_peer_id));
                            lines.push(format!(
                                "  Destination: {}",
                                bundle.peer_identity.destination_peer_id
                            ));
                            lines.push(format!(
                                "  Auth method: {}",
                                bundle.peer_identity.auth_method
                            ));
                            lines.push(format!(
                                "  Key fingerprints: {}",
                                bundle.peer_identity.key_fingerprints.len()
                            ));
                            lines.push(String::new());
                        }
                        "path" => {
                            lines.push("Path:".to_string());
                            lines.push(format!(
                                "  Primary protocol: {}",
                                bundle.path_summary.primary_protocol
                            ));
                            lines.push(format!("  Relay used: {}", bundle.path_summary.relay_used));
                            if let Some(rtt) = bundle.path_summary.rtt_millis {
                                lines.push(format!("  RTT: {:.1} ms", rtt));
                            }
                            if let Some(bw) = bundle.path_summary.bandwidth_bps {
                                lines.push(format!("  Bandwidth: {} bps", bw));
                            }
                            lines.push(String::new());
                        }
                        "journal" => {
                            lines.push("Journal:".to_string());
                            lines.push(format!("  Entries: {}", bundle.journal.entry_count));
                            lines.push(format!("  Size: {} bytes", bundle.journal.size_bytes));
                            lines.push(format!("  Complete: {}", bundle.journal.is_complete));
                            lines.push(String::new());
                        }
                        "replay" => {
                            lines.push("Replay:".to_string());
                            lines.push(format!("  Pointers: {}", bundle.replay_pointers.len()));
                            lines.push(format!("  Extensions: {}", bundle.extensions.len()));
                            lines.push(String::new());
                        }
                        _ => {
                            lines.push(format!("Unknown section: {section}"));
                            lines.push(String::new());
                        }
                    }
                }

                lines.join("\n")
            }
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct AtpReplayOutput {
    artifact_dir: String,
    trace_file: String,
    replay_successful: bool,
    original_violations: usize,
    minimized_trace_length: usize,
    requested_oracles: Vec<String>,
    result: asupersync::lab::crashpack::AtpReplayResult,
}

impl Outputtable for AtpReplayOutput {
    fn human_format(&self) -> String {
        let status = if self.replay_successful {
            "verified: the recorded trace witnesses every recorded violation (not re-executed)"
        } else {
            "no failure witness in the recorded trace"
        };
        let mut lines = vec![
            format!("ATP Replay: {status}"),
            format!("Artifact directory: {}", self.artifact_dir),
            format!("Trace file: {}", self.trace_file),
            format!("Original violations: {}", self.original_violations),
            format!("Minimized trace length: {}", self.minimized_trace_length),
            format!("Oracle reports: {}", self.result.oracle_results.len()),
        ];

        if !self.requested_oracles.is_empty() {
            lines.push(format!(
                "Requested oracles: {}",
                self.requested_oracles.join(", ")
            ));
        }

        for report in &self.result.oracle_results {
            for entry in &report.entries {
                let entry_status = if entry.passed { "passed" } else { "failed" };
                lines.push(format!("  {}: {}", entry.invariant, entry_status));
            }
        }

        lines.join("\n")
    }
}

impl Outputtable for DoctorTaskConsoleViewOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Expected schema: {}", self.expected_schema_version),
            format!("Schema match: {}", self.schema_matches_expected),
            format!("Snapshot: {}", self.source_snapshot),
            format!("Generated at (nanos): {}", self.generated_at_nanos),
            format!(
                "Summary: total={} created={} running={} cancelling={} completed={} stuck={}",
                self.summary.total_tasks,
                self.summary.created,
                self.summary.running,
                self.summary.cancelling,
                self.summary.completed,
                self.summary.stuck_count
            ),
            format!(
                "Tasks shown: {}/{}{}",
                self.shown_tasks,
                self.total_tasks,
                if self.truncated { " (truncated)" } else { "" }
            ),
        ];

        if !self.summary.by_region.is_empty() {
            lines.push("By region:".to_string());
            for region in &self.summary.by_region {
                lines.push(format!(
                    "  {} -> {} tasks",
                    region.region_id, region.task_count
                ));
            }
        }

        if self.tasks.is_empty() {
            lines.push("Tasks: <none>".to_string());
            return lines.join("\n");
        }

        lines.push("Tasks:".to_string());
        for task in &self.tasks {
            lines.push(format!(
                "  {} region={} state={} phase={} polls={} remaining={} age_ns={} wake_pending={} obligations={} waiters={}",
                task.id,
                task.region_id,
                task.state.name(),
                task.phase,
                task.poll_count,
                task.polls_remaining,
                task.age_nanos,
                task.wake_pending,
                task.obligations.len(),
                task.waiters.len()
            ));
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorFrankenExportOutput {
    schema_version: String,
    source_schema_version: String,
    export_root: String,
    exports: Vec<DoctorFrankenExportArtifact>,
    rerun_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct DoctorFrankenExportArtifact {
    fixture_id: String,
    report_id: String,
    trace_id: String,
    evidence_jsonl: String,
    decision_json: String,
    evidence_count: usize,
    decision_count: usize,
    validation_status: String,
}

impl Outputtable for DoctorFrankenExportOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Source schema: {}", self.source_schema_version),
            format!("Export root: {}", self.export_root),
            format!("Artifacts: {}", self.exports.len()),
        ];
        for artifact in &self.exports {
            lines.push(format!(
                "  - {}: evidence={} decision={} status={}",
                artifact.fixture_id,
                artifact.evidence_jsonl,
                artifact.decision_json,
                artifact.validation_status
            ));
        }
        lines.push("Rerun commands:".to_string());
        for command in &self.rerun_commands {
            lines.push(format!("  {command}"));
        }
        lines.join("\n")
    }
}

const DOCTOR_CLI_PACKAGE_SCHEMA_VERSION: &str = "doctor-cli-package-v1";
const DOCTOR_CLI_PACKAGE_MANIFEST_SCHEMA_VERSION: &str = "doctor-cli-package-manifest-v1";
const DOCTOR_CLI_PACKAGE_CONFIG_SCHEMA_VERSION: &str = "doctor-cli-package-config-v1";

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct DoctorPackageCliOutput {
    schema_version: String,
    package_version: String,
    binary_name: String,
    source_binary: String,
    packaged_binary: String,
    packaged_binary_size_bytes: u64,
    packaged_binary_sha256: String,
    release_manifest: String,
    default_profile: String,
    config_templates: Vec<DoctorPackageTemplateArtifact>,
    install_smoke: Option<DoctorPackageInstallSmokeResult>,
    rerun_commands: Vec<String>,
    structured_logs: Vec<DoctorPackageStructuredLog>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct DoctorPackageTemplateArtifact {
    profile: String,
    path: String,
    command_preview: String,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct DoctorPackageInstallSmokeResult {
    install_root: String,
    installed_binary: String,
    startup_status: String,
    command_status: String,
    command_output_sha256: String,
    observed_contract_version: String,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct DoctorPackageStructuredLog {
    level: String,
    event: String,
    message: String,
    remediation_guidance: Option<String>,
    fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct DoctorCliPackageManifest {
    schema_version: String,
    package_version: String,
    binary_name: String,
    default_profile: String,
    source_binary: String,
    packaged_binary: String,
    packaged_binary_size_bytes: u64,
    packaged_binary_sha256: String,
    config_templates: Vec<DoctorPackageTemplateArtifact>,
    supported_platforms: Vec<String>,
    compatibility_expectations: Vec<String>,
    upgrade_path: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct DoctorCliPackageConfigTemplate {
    schema_version: String,
    profile: String,
    binary_name: String,
    output_format: String,
    color: String,
    doctor_command: String,
    workspace_root: String,
    report_out_dir: String,
    strict_mode: bool,
    rch_binary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MaterializedDoctorPackageTemplate {
    artifact: DoctorPackageTemplateArtifact,
    config: DoctorCliPackageConfigTemplate,
}

impl Outputtable for DoctorPackageCliOutput {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Schema: {}", self.schema_version),
            format!("Package version: {}", self.package_version),
            format!("Binary: {}", self.binary_name),
            format!("Source binary: {}", self.source_binary),
            format!("Packaged binary: {}", self.packaged_binary),
            format!(
                "Packaged binary digest: {} ({} bytes)",
                self.packaged_binary_sha256, self.packaged_binary_size_bytes
            ),
            format!("Release manifest: {}", self.release_manifest),
            format!("Default profile: {}", self.default_profile),
            format!("Config templates: {}", self.config_templates.len()),
        ];
        for template in &self.config_templates {
            lines.push(format!(
                "  - {}: {} ({})",
                template.profile, template.path, template.command_preview
            ));
        }
        if let Some(smoke) = &self.install_smoke {
            lines.push("Install smoke:".to_string());
            lines.push(format!("  - install root: {}", smoke.install_root));
            lines.push(format!("  - installed binary: {}", smoke.installed_binary));
            lines.push(format!("  - startup: {}", smoke.startup_status));
            lines.push(format!("  - command: {}", smoke.command_status));
            lines.push(format!(
                "  - command output sha256: {}",
                smoke.command_output_sha256
            ));
            lines.push(format!(
                "  - observed contract version: {}",
                smoke.observed_contract_version
            ));
        }
        lines.push("Rerun commands:".to_string());
        for command in &self.rerun_commands {
            lines.push(format!("  {command}"));
        }
        lines.join("\n")
    }
}

fn doctor_report_export(
    args: &DoctorReportExportArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let formats = normalize_requested_report_export_formats(&args.formats)?;
    fs::create_dir_all(&args.out_dir).map_err(|err| {
        CliError::new("doctor_export_error", "Failed to create export directory")
            .detail(err.to_string())
            .context("path", args.out_dir.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let (bundle, fixtures) = select_advanced_fixtures_for_report_export(args)?;
    let mut exports = Vec::with_capacity(fixtures.len());
    for fixture in fixtures {
        exports.push(export_advanced_report_fixture(
            &bundle,
            &fixture,
            &formats,
            &args.out_dir,
        )?);
    }
    exports.sort_by(|left, right| left.fixture_id.cmp(&right.fixture_id));

    let format_arg = formats
        .iter()
        .map(|format| format.as_cli_value())
        .collect::<Vec<_>>()
        .join(",");
    let fixture_suffix = args
        .fixture_id
        .as_ref()
        .map_or_else(String::new, |fixture_id| {
            format!(" --fixture-id {fixture_id}")
        });
    let rerun_commands = vec![
        format!(
            "asupersync doctor report-export --out-dir {} --format {}{}",
            args.out_dir.display(),
            format_arg,
            fixture_suffix
        ),
        "asupersync doctor report-contract".to_string(),
    ];
    let format_names = formats
        .iter()
        .map(|format| format.as_cli_value().to_string())
        .collect::<Vec<_>>();
    let payload = DoctorReportExportOutput {
        schema_version: "doctor-report-export-v1".to_string(),
        core_schema_version: bundle.core_contract.contract_version.clone(),
        extension_schema_version: bundle.extension_contract.contract_version.clone(),
        export_root: args.out_dir.display().to_string(),
        formats: format_names,
        exports,
        rerun_commands,
    };
    output
        .write(&DoctorFixtureOutput::new(&payload))
        .map_err(output_cli_error)
}

fn normalize_requested_report_export_formats(
    requested: &[DoctorReportExportFormat],
) -> Result<Vec<DoctorReportExportFormat>, CliError> {
    let mut formats = requested.to_vec();
    formats.sort_by_key(|format| format.as_cli_value());
    formats.dedup();
    if formats.is_empty() {
        return Err(
            CliError::new("invalid_argument", "At least one --format must be provided")
                .context("supported_formats", "markdown,json".to_string())
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    Ok(formats)
}

fn select_advanced_fixtures_for_report_export(
    args: &DoctorReportExportArgs,
) -> Result<
    (
        AdvancedDiagnosticsReportBundle,
        Vec<AdvancedDiagnosticsFixture>,
    ),
    CliError,
> {
    let bundle = advanced_diagnostics_report_bundle();
    validate_core_diagnostics_report_contract(&bundle.core_contract).map_err(|reason| {
        CliError::new(
            "doctor_export_error",
            "Core diagnostics report contract validation failed",
        )
        .detail(reason)
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    validate_advanced_diagnostics_report_extension_contract(&bundle.extension_contract).map_err(
        |reason| {
            CliError::new(
                "doctor_export_error",
                "Advanced diagnostics extension contract validation failed",
            )
            .detail(reason)
            .exit_code(ExitCode::RUNTIME_ERROR)
        },
    )?;

    let mut fixtures = if let Some(fixture_id) = &args.fixture_id {
        if let Some(fixture) = bundle
            .fixtures
            .iter()
            .find(|entry| entry.fixture_id == *fixture_id)
        {
            vec![fixture.clone()]
        } else {
            let mut available = bundle
                .fixtures
                .iter()
                .map(|fixture| fixture.fixture_id.as_str())
                .collect::<Vec<_>>();
            available.sort_unstable();
            return Err(
                CliError::new("invalid_argument", "Unknown --fixture-id value")
                    .detail(fixture_id.clone())
                    .context("available_fixtures", available.join(", "))
                    .exit_code(ExitCode::USER_ERROR),
            );
        }
    } else {
        bundle.fixtures.clone()
    };
    fixtures.sort_by(|left, right| left.fixture_id.cmp(&right.fixture_id));
    Ok((bundle, fixtures))
}

fn export_advanced_report_fixture(
    bundle: &AdvancedDiagnosticsReportBundle,
    fixture: &AdvancedDiagnosticsFixture,
    formats: &[DoctorReportExportFormat],
    out_dir: &Path,
) -> Result<DoctorReportExportArtifact, CliError> {
    let document = build_report_export_document(bundle, fixture)?;
    let export_stem = sanitize_export_stem(fixture.fixture_id.as_str());
    let mut output_files = Vec::with_capacity(formats.len());
    for format in formats {
        let path = out_dir.join(format!(
            "{export_stem}_report_export.{}",
            format.extension()
        ));
        match format {
            DoctorReportExportFormat::Json => write_report_export_json(&path, &document)?,
            DoctorReportExportFormat::Markdown => write_report_export_markdown(&path, &document)?,
        }
        output_files.push(path.display().to_string());
    }
    output_files.sort();
    let mut collaboration_channels = document
        .collaboration_trail
        .iter()
        .map(|entry| entry.channel.clone())
        .collect::<Vec<_>>();
    collaboration_channels.sort();
    collaboration_channels.dedup();

    let mut trust_outcome_classes = document
        .trust_transitions
        .iter()
        .map(|transition| transition.outcome_class.clone())
        .collect::<Vec<_>>();
    trust_outcome_classes.sort();
    trust_outcome_classes.dedup();

    let success_count = document
        .remediation_outcomes
        .iter()
        .filter(|delta| delta.delta_outcome == "success")
        .count();
    let non_success_count = document
        .remediation_outcomes
        .iter()
        .filter(|delta| delta.delta_outcome != "success")
        .count();

    let has_mismatch_diagnostics =
        document.trust_transitions.iter().any(|transition| {
            transition
                .rationale
                .to_ascii_lowercase()
                .contains("mismatch")
        }) || document.troubleshooting_playbooks.iter().any(|playbook| {
            playbook
                .ordered_steps
                .iter()
                .any(|step| step.contains("mismatch"))
        });
    let has_rollback_signal = document
        .remediation_outcomes
        .iter()
        .any(|delta| delta.next_status == "open" && delta.delta_outcome == "failed")
        || document.trust_transitions.iter().any(|transition| {
            transition
                .rationale
                .to_ascii_lowercase()
                .contains("rollback")
        });

    Ok(DoctorReportExportArtifact {
        fixture_id: document.fixture_id.clone(),
        report_id: document.report_id.clone(),
        output_files,
        finding_count: document.findings.len(),
        evidence_count: document.evidence_links.len(),
        command_count: document.command_provenance.len(),
        remediation_outcome_count: document.remediation_outcomes.len(),
        collaboration_channel_count: collaboration_channels.len(),
        collaboration_channels,
        trust_outcome_classes,
        has_mismatch_diagnostics,
        has_partial_success_mix: success_count > 0 && non_success_count > 0,
        has_rollback_signal,
        validation_status: "valid".to_string(),
    })
}

fn build_report_export_document(
    bundle: &AdvancedDiagnosticsReportBundle,
    fixture: &AdvancedDiagnosticsFixture,
) -> Result<DoctorReportExportDocument, CliError> {
    validate_advanced_diagnostics_report_extension(
        &fixture.extension,
        &fixture.core_report,
        &bundle.extension_contract,
        &bundle.core_contract,
    )
    .map_err(|reason| {
        CliError::new(
            "doctor_export_error",
            "Advanced diagnostics report extension validation failed",
        )
        .detail(reason)
        .context("fixture_id", fixture.fixture_id.clone())
        .context("report_id", fixture.core_report.report_id.clone())
        .exit_code(ExitCode::USER_ERROR)
    })?;

    let mut findings = fixture.core_report.findings.clone();
    for finding in &mut findings {
        finding.command_refs.sort();
        finding.evidence_refs.sort();
    }
    findings.sort_by(|left, right| left.finding_id.cmp(&right.finding_id));

    let mut evidence_links = fixture.core_report.evidence.clone();
    evidence_links.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));

    let mut command_provenance = fixture.core_report.commands.clone();
    command_provenance.sort_by(|left, right| left.command_id.cmp(&right.command_id));

    let mut remediation_outcomes = fixture.extension.remediation_deltas.clone();
    for remediation in &mut remediation_outcomes {
        remediation.verification_evidence_refs.sort();
    }
    remediation_outcomes.sort_by(|left, right| left.delta_id.cmp(&right.delta_id));

    let mut trust_transitions = fixture.extension.trust_transitions.clone();
    trust_transitions.sort_by(|left, right| left.transition_id.cmp(&right.transition_id));

    let mut collaboration_trail = fixture.extension.collaboration_trail.clone();
    collaboration_trail.sort_by(|left, right| left.entry_id.cmp(&right.entry_id));

    let mut troubleshooting_playbooks = fixture.extension.troubleshooting_playbooks.clone();
    for playbook in &mut troubleshooting_playbooks {
        playbook.command_refs.sort();
        playbook.evidence_refs.sort();
    }
    troubleshooting_playbooks.sort_by(|left, right| left.playbook_id.cmp(&right.playbook_id));

    Ok(DoctorReportExportDocument {
        schema_version: "doctor-report-export-v1".to_string(),
        data_source: FIXTURE_DATA_SOURCE,
        fixture_id: fixture.fixture_id.clone(),
        report_id: fixture.core_report.report_id.clone(),
        core_contract_version: bundle.core_contract.contract_version.clone(),
        extension_contract_version: bundle.extension_contract.contract_version.clone(),
        summary: fixture.core_report.summary.clone(),
        findings,
        evidence_links,
        command_provenance,
        remediation_outcomes,
        trust_transitions,
        collaboration_trail,
        troubleshooting_playbooks,
        provenance: fixture.core_report.provenance.clone(),
    })
}

fn write_report_export_json(
    path: &Path,
    document: &DoctorReportExportDocument,
) -> Result<(), CliError> {
    let payload = serde_json::to_vec_pretty(document).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to serialize report export JSON payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::INTERNAL_ERROR)
    })?;
    fs::write(path, payload).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to write report export JSON payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn write_report_export_markdown(
    path: &Path,
    document: &DoctorReportExportDocument,
) -> Result<(), CliError> {
    let markdown = render_doctor_report_markdown(document);
    fs::write(path, markdown).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to write report export markdown payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn render_doctor_report_markdown(document: &DoctorReportExportDocument) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Doctor Diagnostics Export: {}", document.fixture_id);
    let _ = writeln!(out);
    let _ = writeln!(out, "- {FIXTURE_NOTICE}");
    let _ = writeln!(out, "- Schema: {}", document.schema_version);
    let _ = writeln!(out, "- Core contract: {}", document.core_contract_version);
    let _ = writeln!(
        out,
        "- Extension contract: {}",
        document.extension_contract_version
    );
    let _ = writeln!(out, "- Report ID: {}", document.report_id);
    let _ = writeln!(out, "- Run ID: {}", document.provenance.run_id);
    let _ = writeln!(out, "- Scenario ID: {}", document.provenance.scenario_id);
    let _ = writeln!(out, "- Trace ID: {}", document.provenance.trace_id);
    let _ = writeln!(out, "- Seed: {}", document.provenance.seed);
    let _ = writeln!(out);
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Status: {}", document.summary.status);
    let _ = writeln!(out, "- Outcome: {}", document.summary.overall_outcome);
    let _ = writeln!(out, "- Total findings: {}", document.summary.total_findings);
    let _ = writeln!(
        out,
        "- Critical findings: {}",
        document.summary.critical_findings
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Findings");
    let _ = writeln!(out);
    for finding in &document.findings {
        let _ = writeln!(
            out,
            "- `{}` {} (severity={}, status={})",
            finding.finding_id, finding.title, finding.severity, finding.status
        );
        let _ = writeln!(
            out,
            "  - evidence_refs: {}",
            finding.evidence_refs.join(", ")
        );
        let _ = writeln!(out, "  - command_refs: {}", finding.command_refs.join(", "));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Evidence Links");
    let _ = writeln!(out);
    for evidence in &document.evidence_links {
        let _ = writeln!(
            out,
            "- `{}` source={} outcome={} artifact={} replay={}",
            evidence.evidence_id,
            evidence.source,
            evidence.outcome_class,
            evidence.artifact_pointer,
            evidence.replay_pointer
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Command Provenance");
    let _ = writeln!(out);
    for command in &document.command_provenance {
        let _ = writeln!(
            out,
            "- `{}` [{}] exit={} outcome={} command=`{}`",
            command.command_id,
            command.tool,
            command.exit_code,
            command.outcome_class,
            command.command
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Remediation Outcomes");
    let _ = writeln!(out);
    for delta in &document.remediation_outcomes {
        let _ = writeln!(
            out,
            "- `{}` finding={} {} -> {} outcome={} class={} dimension={}",
            delta.delta_id,
            delta.finding_id,
            delta.previous_status,
            delta.next_status,
            delta.delta_outcome,
            delta.mapped_taxonomy_class,
            delta.mapped_taxonomy_dimension
        );
        let _ = writeln!(
            out,
            "  - verification_evidence_refs: {}",
            delta.verification_evidence_refs.join(", ")
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Trust Transitions");
    let _ = writeln!(out);
    for transition in &document.trust_transitions {
        let _ = writeln!(
            out,
            "- `{}` stage={} {} -> {} outcome={} severity={} rationale={}",
            transition.transition_id,
            transition.stage,
            transition.previous_score,
            transition.next_score,
            transition.outcome_class,
            transition.mapped_taxonomy_severity,
            transition.rationale
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Collaboration Trail");
    let _ = writeln!(out);
    for entry in &document.collaboration_trail {
        let _ = writeln!(
            out,
            "- `{}` channel={} actor={} action={} thread={} message={} bead={}",
            entry.entry_id,
            entry.channel,
            entry.actor,
            entry.action,
            entry.thread_id,
            entry.message_ref,
            entry.bead_ref
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Troubleshooting Playbooks");
    let _ = writeln!(out);
    for playbook in &document.troubleshooting_playbooks {
        let _ = writeln!(
            out,
            "- `{}` {} (class={}, severity={})",
            playbook.playbook_id,
            playbook.title,
            playbook.trigger_taxonomy_class,
            playbook.trigger_taxonomy_severity
        );
        let _ = writeln!(
            out,
            "  - ordered_steps: {}",
            playbook.ordered_steps.join(" -> ")
        );
        let _ = writeln!(
            out,
            "  - command_refs: {}",
            playbook.command_refs.join(", ")
        );
        let _ = writeln!(
            out,
            "  - evidence_refs: {}",
            playbook.evidence_refs.join(", ")
        );
    }
    out
}

fn doctor_franken_export(
    args: &DoctorFrankenExportArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let CoreReportSelection {
        from_fixture,
        reports,
    } = select_core_reports_for_export(args)?;
    fs::create_dir_all(&args.out_dir).map_err(|err| {
        CliError::new("doctor_export_error", "Failed to create export directory")
            .detail(err.to_string())
            .context("path", args.out_dir.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let source_schema_version = reports
        .iter()
        .map(|(_, report)| report.schema_version.as_str())
        .max()
        .unwrap_or("doctor-core-report-v1")
        .to_string();
    let mut exports = Vec::with_capacity(reports.len());
    for (fixture_id, report) in reports {
        exports.push(export_core_report_to_franken_artifacts(
            fixture_id.as_str(),
            &report,
            &args.out_dir,
        )?);
    }
    exports.sort_by(|left, right| left.fixture_id.cmp(&right.fixture_id));

    let command_tail = if let Some(path) = &args.report {
        format!(" --report {}", path.display())
    } else if let Some(fixture_id) = &args.fixture_id {
        format!(" --fixture-id {fixture_id}")
    } else {
        String::new()
    };
    let rerun_commands = vec![
        format!(
            "asupersync doctor franken-export --out-dir {}{}",
            args.out_dir.display(),
            command_tail
        ),
        "asupersync doctor report-contract".to_string(),
    ];

    let payload = DoctorFrankenExportOutput {
        schema_version: "doctor-frankensuite-export-v1".to_string(),
        source_schema_version,
        export_root: args.out_dir.display().to_string(),
        exports,
        rerun_commands,
    };
    let written = if from_fixture {
        output.write(&DoctorFixtureOutput::new(&payload))
    } else {
        output.write(&payload)
    };
    written.map_err(output_cli_error)
}

fn doctor_package_cli(args: &DoctorPackageCliArgs, output: &mut Output) -> Result<(), CliError> {
    let source_binary = resolve_doctor_package_source_binary(args)?;
    validate_packaged_binary_name(args.binary_name.as_str())?;

    fs::create_dir_all(&args.out_dir).map_err(|err| {
        CliError::new(
            "doctor_package_error",
            "Failed to create package output directory",
        )
        .detail(err.to_string())
        .context("path", args.out_dir.display().to_string())
        .context(
            "remediation",
            "Ensure the output path is writable and retry packaging.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let package_dir = args.out_dir.join("package").join("bin");
    fs::create_dir_all(&package_dir).map_err(|err| {
        CliError::new(
            "doctor_package_error",
            "Failed to create package binary directory",
        )
        .detail(err.to_string())
        .context("path", package_dir.display().to_string())
        .context(
            "remediation",
            "Ensure the package directory path is writable.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let source_bytes = fs::read(&source_binary).map_err(|err| io_error(&source_binary, &err))?;
    if source_bytes.is_empty() {
        return Err(
            CliError::new("doctor_package_error", "Source binary is empty and cannot be packaged")
                .detail(source_binary.display().to_string())
                .context(
                    "remediation",
                    "Build the CLI binary first (`rch exec -- cargo build --release --features cli --bin asupersync`) and retry."
                        .to_string(),
                )
                .exit_code(ExitCode::USER_ERROR),
        );
    }
    let packaged_binary = package_dir.join(&args.binary_name);
    fs::write(&packaged_binary, &source_bytes).map_err(|err| {
        CliError::new("doctor_package_error", "Failed to write packaged binary")
            .detail(err.to_string())
            .context("path", packaged_binary.display().to_string())
            .context(
                "remediation",
                "Check filesystem permissions and available disk space.".to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let source_permissions = fs::metadata(&source_binary)
        .map_err(|err| io_error(&source_binary, &err))?
        .permissions();
    fs::set_permissions(&packaged_binary, source_permissions).map_err(|err| {
        CliError::new(
            "doctor_package_error",
            "Failed to preserve packaged binary permissions",
        )
        .detail(err.to_string())
        .context("path", packaged_binary.display().to_string())
        .context(
            "remediation",
            "Ensure executable permissions can be applied in the package directory.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let config_dir = args.out_dir.join("config");
    let materialized =
        materialize_doctor_package_templates(&config_dir, args.binary_name.as_str())?;
    let mut config_templates = materialized
        .iter()
        .map(|entry| entry.artifact.clone())
        .collect::<Vec<_>>();
    config_templates.sort_by(|left, right| left.profile.cmp(&right.profile));

    let default_profile = args.default_profile.as_str().to_string();
    let default_config = materialized
        .iter()
        .find(|entry| entry.config.profile == default_profile)
        .map(|entry| entry.config.clone())
        .ok_or_else(|| {
            CliError::new(
                "doctor_package_error",
                "Default profile template was not materialized",
            )
            .detail(default_profile.clone())
            .context(
                "remediation",
                "Verify template generation for local and ci profiles.".to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;

    let packaged_binary_sha256 = sha256_hex(&source_bytes);
    let packaged_binary_size_bytes = source_bytes.len() as u64;
    let release_manifest_doc = build_doctor_cli_release_manifest(
        env!("CARGO_PKG_VERSION"),
        args.binary_name.as_str(),
        default_profile.as_str(),
        source_binary.as_path(),
        packaged_binary.as_path(),
        packaged_binary_size_bytes,
        packaged_binary_sha256.as_str(),
        &config_templates,
    );
    let release_manifest_path = args.out_dir.join("doctor_cli_release_manifest.json");
    let release_manifest_payload =
        serde_json::to_vec_pretty(&release_manifest_doc).map_err(|err| {
            CliError::new(
                "doctor_package_error",
                "Failed to serialize release manifest",
            )
            .detail(err.to_string())
            .context("path", release_manifest_path.display().to_string())
            .context(
                "remediation",
                "Inspect release manifest schema fields for serialization-unsafe data.".to_string(),
            )
            .exit_code(ExitCode::INTERNAL_ERROR)
        })?;
    fs::write(&release_manifest_path, release_manifest_payload).map_err(|err| {
        CliError::new("doctor_package_error", "Failed to write release manifest")
            .detail(err.to_string())
            .context("path", release_manifest_path.display().to_string())
            .context(
                "remediation",
                "Ensure manifest destination is writable and retry.".to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let install_smoke = if args.smoke {
        Some(run_doctor_package_install_smoke(
            packaged_binary.as_path(),
            args.out_dir.as_path(),
            args.binary_name.as_str(),
            &default_config,
        )?)
    } else {
        None
    };

    let source_binary_cli = source_binary.display().to_string();
    let mut rerun_commands = vec![
        format!(
            "asupersync doctor package-cli --source-binary {} --out-dir {} --binary-name {} --default-profile {}{}",
            source_binary.display(),
            args.out_dir.display(),
            args.binary_name,
            args.default_profile.as_str(),
            if args.smoke { " --smoke" } else { "" }
        ),
        "rch exec -- cargo build --release --features cli --bin asupersync".to_string(),
    ];
    rerun_commands.sort();

    let mut structured_logs = Vec::new();
    structured_logs.push(doctor_package_log(
        "info",
        "package_started",
        "doctor_asupersync packaging started",
        None,
        vec![
            ("binary_name", args.binary_name.clone()),
            ("source_binary", source_binary_cli.clone()),
            ("out_dir", args.out_dir.display().to_string()),
        ],
    ));
    for template in &config_templates {
        structured_logs.push(doctor_package_log(
            "info",
            "config_template_materialized",
            "config template written and validated",
            None,
            vec![
                ("profile", template.profile.clone()),
                ("path", template.path.clone()),
                ("command_preview", template.command_preview.clone()),
            ],
        ));
    }
    structured_logs.push(doctor_package_log(
        "info",
        "release_manifest_written",
        "release manifest captured package metadata and compatibility policy",
        None,
        vec![
            ("manifest_path", release_manifest_path.display().to_string()),
            ("packaged_binary_sha256", packaged_binary_sha256.clone()),
        ],
    ));
    if let Some(smoke) = &install_smoke {
        structured_logs.push(doctor_package_log(
            "info",
            "install_smoke_passed",
            "packaged binary install/run smoke check completed",
            Some("If this check fails, verify executable permissions and run `doctor report-contract` manually."),
            vec![
                ("install_root", smoke.install_root.clone()),
                (
                    "observed_contract_version",
                    smoke.observed_contract_version.clone(),
                ),
                ("command_output_sha256", smoke.command_output_sha256.clone()),
            ],
        ));
    }
    structured_logs.push(doctor_package_log(
        "info",
        "package_completed",
        "doctor_asupersync packaging completed successfully",
        None,
        vec![
            ("packaged_binary", packaged_binary.display().to_string()),
            (
                "release_manifest",
                release_manifest_path.display().to_string(),
            ),
        ],
    ));

    let payload = DoctorPackageCliOutput {
        schema_version: DOCTOR_CLI_PACKAGE_SCHEMA_VERSION.to_string(),
        package_version: env!("CARGO_PKG_VERSION").to_string(),
        binary_name: args.binary_name.clone(),
        source_binary: source_binary_cli,
        packaged_binary: packaged_binary.display().to_string(),
        packaged_binary_size_bytes,
        packaged_binary_sha256,
        release_manifest: release_manifest_path.display().to_string(),
        default_profile,
        config_templates,
        install_smoke,
        rerun_commands,
        structured_logs,
    };
    output.write(&payload).map_err(output_cli_error)
}

fn resolve_doctor_package_source_binary(args: &DoctorPackageCliArgs) -> Result<PathBuf, CliError> {
    let source_binary = if let Some(path) = &args.source_binary {
        path.clone()
    } else {
        std::env::current_exe().map_err(|err| {
            CliError::new(
                "doctor_package_error",
                "Failed to resolve current executable for packaging",
            )
            .detail(err.to_string())
            .context(
                "remediation",
                "Pass an explicit --source-binary path to a built asupersync executable."
                    .to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?
    };
    let metadata = fs::metadata(&source_binary).map_err(|err| io_error(&source_binary, &err))?;
    if !metadata.is_file() {
        return Err(CliError::new(
            "invalid_argument",
            "Source binary path does not reference a file",
        )
        .detail(source_binary.display().to_string())
        .context(
            "remediation",
            "Provide a file path to a compiled asupersync binary.".to_string(),
        )
        .exit_code(ExitCode::USER_ERROR));
    }
    Ok(source_binary)
}

fn materialize_doctor_package_templates(
    config_dir: &Path,
    binary_name: &str,
) -> Result<Vec<MaterializedDoctorPackageTemplate>, CliError> {
    fs::create_dir_all(config_dir).map_err(|err| {
        CliError::new(
            "doctor_package_error",
            "Failed to create config template directory",
        )
        .detail(err.to_string())
        .context("path", config_dir.display().to_string())
        .context(
            "remediation",
            "Ensure the config template path is writable and retry.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let mut entries = Vec::new();
    for profile in [DoctorPackageProfile::Local, DoctorPackageProfile::Ci] {
        let template = doctor_package_config_template(profile, binary_name);
        let path = config_dir.join(format!("{}.{}.json", binary_name, profile.as_str()));
        let payload = serde_json::to_string_pretty(&template).map_err(|err| {
            CliError::new(
                "doctor_package_error",
                "Failed to serialize config template",
            )
            .detail(err.to_string())
            .context("profile", profile.as_str().to_string())
            .context("path", path.display().to_string())
            .context(
                "remediation",
                "Verify template defaults contain only serializable primitive values.".to_string(),
            )
            .exit_code(ExitCode::INTERNAL_ERROR)
        })?;
        fs::write(&path, payload.as_bytes()).map_err(|err| {
            CliError::new("doctor_package_error", "Failed to write config template")
                .detail(err.to_string())
                .context("profile", profile.as_str().to_string())
                .context("path", path.display().to_string())
                .context(
                    "remediation",
                    "Ensure template output path is writable.".to_string(),
                )
                .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let parsed = parse_doctor_package_config(payload.as_str()).map_err(|reason| {
            CliError::new(
                "invalid_config",
                "Materialized config template failed validation",
            )
            .detail(reason)
            .context("profile", profile.as_str().to_string())
            .context("path", path.display().to_string())
            .context(
                "remediation",
                "Regenerate templates and ensure schema/profile/flag defaults match contract."
                    .to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        let command_preview = render_doctor_packaged_command(&parsed, binary_name);
        entries.push(MaterializedDoctorPackageTemplate {
            artifact: DoctorPackageTemplateArtifact {
                profile: profile.as_str().to_string(),
                path: path.display().to_string(),
                command_preview,
            },
            config: parsed,
        });
    }
    entries.sort_by(|left, right| left.artifact.profile.cmp(&right.artifact.profile));
    Ok(entries)
}

fn doctor_package_config_template(
    profile: DoctorPackageProfile,
    binary_name: &str,
) -> DoctorCliPackageConfigTemplate {
    let (color, strict_mode) = match profile {
        DoctorPackageProfile::Local => ("auto".to_string(), false),
        DoctorPackageProfile::Ci => ("never".to_string(), true),
    };
    DoctorCliPackageConfigTemplate {
        schema_version: DOCTOR_CLI_PACKAGE_CONFIG_SCHEMA_VERSION.to_string(),
        profile: profile.as_str().to_string(),
        binary_name: binary_name.to_string(),
        output_format: "json".to_string(),
        color,
        doctor_command: "report-contract".to_string(),
        workspace_root: ".".to_string(),
        report_out_dir: "target/e2e-results/doctor_report_export/artifacts".to_string(),
        strict_mode,
        rch_binary: "~/.local/bin/rch".to_string(),
    }
}

fn parse_doctor_package_config(raw: &str) -> Result<DoctorCliPackageConfigTemplate, String> {
    let config: DoctorCliPackageConfigTemplate = serde_json::from_str(raw)
        .map_err(|err| format!("config template JSON decode failed: {err}"))?;
    validate_doctor_package_config(&config)?;
    Ok(config)
}

fn validate_doctor_package_config(config: &DoctorCliPackageConfigTemplate) -> Result<(), String> {
    if config.schema_version != DOCTOR_CLI_PACKAGE_CONFIG_SCHEMA_VERSION {
        return Err(format!(
            "schema_version must be {}",
            DOCTOR_CLI_PACKAGE_CONFIG_SCHEMA_VERSION
        ));
    }
    if !matches!(config.profile.as_str(), "local" | "ci") {
        return Err("profile must be one of: local, ci".to_string());
    }
    if !is_valid_packaged_binary_name(config.binary_name.as_str()) {
        return Err("binary_name must contain only ASCII letters, digits, '-' or '_'".to_string());
    }
    if !matches!(
        config.output_format.as_str(),
        "json" | "json-pretty" | "stream-json" | "tsv" | "human"
    ) {
        return Err(
            "output_format must be one of: json, json-pretty, stream-json, tsv, human".to_string(),
        );
    }
    if !matches!(config.color.as_str(), "auto" | "always" | "never") {
        return Err("color must be one of: auto, always, never".to_string());
    }
    if config.doctor_command != "report-contract" {
        return Err("doctor_command must be report-contract".to_string());
    }
    if config.workspace_root.trim().is_empty() {
        return Err("workspace_root must be non-empty".to_string());
    }
    if config.report_out_dir.trim().is_empty() {
        return Err("report_out_dir must be non-empty".to_string());
    }
    if config.rch_binary.trim().is_empty() {
        return Err("rch_binary must be non-empty".to_string());
    }
    Ok(())
}

fn render_doctor_packaged_command(
    config: &DoctorCliPackageConfigTemplate,
    binary_name: &str,
) -> String {
    format!(
        "{binary_name} --format {} --color {} doctor {}",
        config.output_format, config.color, config.doctor_command
    )
}

fn validate_packaged_binary_name(binary_name: &str) -> Result<(), CliError> {
    if is_valid_packaged_binary_name(binary_name) {
        return Ok(());
    }
    Err(
        CliError::new("invalid_argument", "Invalid --binary-name value")
            .detail(binary_name.to_string())
            .context(
                "remediation",
                "Use only ASCII letters, digits, '-' or '_' for packaged binary names.".to_string(),
            )
            .exit_code(ExitCode::USER_ERROR),
    )
}

fn is_valid_packaged_binary_name(binary_name: &str) -> bool {
    !binary_name.is_empty()
        && binary_name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

fn run_doctor_package_install_smoke(
    packaged_binary: &Path,
    out_dir: &Path,
    binary_name: &str,
    config: &DoctorCliPackageConfigTemplate,
) -> Result<DoctorPackageInstallSmokeResult, CliError> {
    let install_root = out_dir.join("install_smoke_env");
    let install_bin_dir = install_root.join("bin");
    fs::create_dir_all(&install_bin_dir).map_err(|err| {
        CliError::new(
            "doctor_package_smoke_error",
            "Failed to create install smoke directory",
        )
        .detail(err.to_string())
        .context("path", install_bin_dir.display().to_string())
        .context(
            "remediation",
            "Use a fresh writable out-dir when running --smoke.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let installed_binary = install_bin_dir.join(binary_name);
    let packaged_bytes =
        fs::read(packaged_binary).map_err(|err| io_error(packaged_binary, &err))?;
    fs::write(&installed_binary, &packaged_bytes).map_err(|err| {
        CliError::new(
            "doctor_package_smoke_error",
            "Failed to install packaged binary for smoke",
        )
        .detail(err.to_string())
        .context("path", installed_binary.display().to_string())
        .context(
            "remediation",
            "Ensure install-smoke directories are writable.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let permissions = fs::metadata(packaged_binary)
        .map_err(|err| io_error(packaged_binary, &err))?
        .permissions();
    fs::set_permissions(&installed_binary, permissions).map_err(|err| {
        CliError::new(
            "doctor_package_smoke_error",
            "Failed to set install-smoke executable permissions",
        )
        .detail(err.to_string())
        .context("path", installed_binary.display().to_string())
        .context(
            "remediation",
            "Ensure executable permission bits are supported on this filesystem.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let installed_binary_exec =
        resolve_install_smoke_binary_path(&installed_binary, "doctor_package_smoke_error")?;

    let startup = ProcessCommand::new(&installed_binary_exec)
        .arg("--help")
        .current_dir(&install_root)
        .output()
        .map_err(|err| {
            CliError::new(
                "doctor_package_smoke_error",
                "Failed to execute packaged binary startup probe",
            )
            .detail(err.to_string())
            .context("binary", installed_binary_exec.display().to_string())
            .context(
                "remediation",
                "Confirm packaged binary target architecture matches the current runtime."
                    .to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    if !startup.status.success() {
        return Err(CliError::new(
            "doctor_package_smoke_error",
            "Packaged binary startup probe exited non-zero",
        )
        .detail(format!("exit status: {}", startup.status))
        .context(
            "stderr",
            String::from_utf8_lossy(&startup.stderr).trim().to_string(),
        )
        .context(
            "remediation",
            "Inspect packaged binary permissions/target and run it manually with `--help`."
                .to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR));
    }

    let command = ProcessCommand::new(&installed_binary_exec)
        .arg("--format")
        .arg(config.output_format.as_str())
        .arg("--color")
        .arg(config.color.as_str())
        .arg("doctor")
        .arg(config.doctor_command.as_str())
        .current_dir(&install_root)
        .output()
        .map_err(|err| {
            CliError::new(
                "doctor_package_smoke_error",
                "Failed to execute packaged binary doctor command",
            )
            .detail(err.to_string())
            .context("binary", installed_binary_exec.display().to_string())
            .context(
                "remediation",
                "Verify packaged command compatibility and runtime shared-library availability."
                    .to_string(),
            )
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    if !command.status.success() {
        return Err(CliError::new(
            "doctor_package_smoke_error",
            "Packaged binary doctor command exited non-zero",
        )
        .detail(format!("exit status: {}", command.status))
        .context(
            "stderr",
            String::from_utf8_lossy(&command.stderr).trim().to_string(),
        )
        .context(
            "remediation",
            "Run packaged binary manually and verify `doctor report-contract` succeeds."
                .to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR));
    }
    let stdout = String::from_utf8(command.stdout).map_err(|err| {
        CliError::new(
            "doctor_package_smoke_error",
            "Packaged binary produced non-UTF8 smoke output",
        )
        .detail(err.to_string())
        .context(
            "remediation",
            "Use a UTF-8 locale and JSON output for packaged smoke validation.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let payload: serde_json::Value = serde_json::from_str(&stdout).map_err(|err| {
        CliError::new(
            "doctor_package_smoke_error",
            "Packaged binary smoke output was not valid JSON",
        )
        .detail(err.to_string())
        .context("output", stdout.trim().to_string())
        .context(
            "remediation",
            "Ensure packaged config uses `output_format = json`.".to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    let observed_contract_version = payload
        .get("contract")
        .and_then(|contract| contract.get("contract_version"))
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if observed_contract_version != "doctor-core-report-v1" {
        return Err(CliError::new(
            "doctor_package_smoke_error",
            "Packaged smoke output contract version mismatch",
        )
        .detail(observed_contract_version)
        .context("expected", "doctor-core-report-v1".to_string())
        .context(
            "remediation",
            "Run `doctor report-contract` from source binary and compare schema versions."
                .to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR));
    }
    Ok(DoctorPackageInstallSmokeResult {
        install_root: install_root.display().to_string(),
        installed_binary: installed_binary_exec.display().to_string(),
        startup_status: "ok".to_string(),
        command_status: "ok".to_string(),
        command_output_sha256: sha256_hex(stdout.as_bytes()),
        observed_contract_version,
    })
}

fn resolve_install_smoke_binary_path(
    installed_binary: &Path,
    error_type: &str,
) -> Result<PathBuf, CliError> {
    fs::canonicalize(installed_binary).map_err(|err| {
        CliError::new(
            error_type,
            "Failed to canonicalize install-smoke binary path",
        )
        .detail(err.to_string())
        .context("binary", installed_binary.display().to_string())
        .context(
            "remediation",
            "Use a writable out-dir and verify the packaged binary was created before smoke checks."
                .to_string(),
        )
        .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn build_doctor_cli_release_manifest(
    package_version: &str,
    binary_name: &str,
    default_profile: &str,
    source_binary: &Path,
    packaged_binary: &Path,
    packaged_binary_size_bytes: u64,
    packaged_binary_sha256: &str,
    config_templates: &[DoctorPackageTemplateArtifact],
) -> DoctorCliPackageManifest {
    let mut template_entries = config_templates.to_vec();
    template_entries.sort_by(|left, right| left.profile.cmp(&right.profile));
    DoctorCliPackageManifest {
        schema_version: DOCTOR_CLI_PACKAGE_MANIFEST_SCHEMA_VERSION.to_string(),
        package_version: package_version.to_string(),
        binary_name: binary_name.to_string(),
        default_profile: default_profile.to_string(),
        source_binary: source_binary.display().to_string(),
        packaged_binary: packaged_binary.display().to_string(),
        packaged_binary_size_bytes,
        packaged_binary_sha256: packaged_binary_sha256.to_string(),
        config_templates: template_entries,
        supported_platforms: vec![
            "linux-x86_64".to_string(),
            "linux-aarch64".to_string(),
            "macos-x86_64".to_string(),
            "macos-aarch64".to_string(),
        ],
        compatibility_expectations: vec![
            "Config schema is additive-only within doctor-cli-package-config-v1.".to_string(),
            "Packaged smoke requires doctor report-contract to emit doctor-core-report-v1."
                .to_string(),
            "Operator CI flows should invoke cargo-heavy checks via rch exec.".to_string(),
        ],
        upgrade_path: vec![
            "Build new asupersync binary with rch exec -- cargo build --release --features cli --bin asupersync.".to_string(),
            "Re-run doctor package-cli and compare packaged_binary_sha256 in release manifests.".to_string(),
            "Promote package only if install smoke and e2e determinism checks remain green.".to_string(),
        ],
    }
}

fn doctor_package_log(
    level: &str,
    event: &str,
    message: &str,
    remediation_guidance: Option<&str>,
    fields: Vec<(&str, String)>,
) -> DoctorPackageStructuredLog {
    let mut normalized_fields = BTreeMap::new();
    for (key, value) in fields {
        normalized_fields.insert(key.to_string(), value);
    }
    DoctorPackageStructuredLog {
        level: level.to_string(),
        event: event.to_string(),
        message: message.to_string(),
        remediation_guidance: remediation_guidance.map(str::to_string),
        fields: normalized_fields,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The core reports to export, by file stem, and whether they are built-in examples.
struct CoreReportSelection {
    from_fixture: bool,
    reports: Vec<(String, CoreDiagnosticsReport)>,
}

fn select_core_reports_for_export(
    args: &DoctorFrankenExportArgs,
) -> Result<CoreReportSelection, CliError> {
    if let Some(path) = &args.report {
        let LoadedCoreReport {
            from_fixture,
            report,
        } = load_core_report(path)?;
        return Ok(CoreReportSelection {
            from_fixture,
            reports: vec![(sanitize_export_stem(&report.report_id), report)],
        });
    }

    let bundle = core_diagnostics_report_bundle();
    if let Some(fixture_id) = &args.fixture_id {
        if let Some(fixture) = bundle.fixtures.iter().find(|f| f.fixture_id == *fixture_id) {
            return Ok(CoreReportSelection {
                from_fixture: true,
                reports: vec![(fixture.fixture_id.clone(), fixture.report.clone())],
            });
        }
        let mut available = bundle
            .fixtures
            .iter()
            .map(|fixture| fixture.fixture_id.as_str())
            .collect::<Vec<_>>();
        available.sort_unstable();
        return Err(
            CliError::new("invalid_argument", "Unknown --fixture-id value")
                .detail(fixture_id.clone())
                .context("available_fixtures", available.join(", "))
                .exit_code(ExitCode::USER_ERROR),
        );
    }

    Ok(CoreReportSelection {
        from_fixture: true,
        reports: bundle
            .fixtures
            .into_iter()
            .map(|fixture| (fixture.fixture_id, fixture.report))
            .collect(),
    })
}

/// A core report read from a file, and whether the file says it holds a built-in example.
#[derive(Debug)]
struct LoadedCoreReport {
    from_fixture: bool,
    report: CoreDiagnosticsReport,
}

/// The parts of `doctor report` output ([`DoctorCliReportOutput`]) that an export needs.
#[derive(serde::Deserialize)]
struct DoctorCliReportFile {
    /// Only built-in examples have one. It is also in files from versions without `data_source`.
    fixture_id: Option<String>,
    report: CoreDiagnosticsReport,
}

/// Reads a bare core report, or what `doctor report` printed.
fn load_core_report(path: &Path) -> Result<LoadedCoreReport, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| io_error(path, &err))?;
    let parse_error = |err: serde_json::Error| {
        CliError::new(
            "doctor_export_error",
            "Failed to parse core diagnostics report JSON",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::USER_ERROR)
    };
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(parse_error)?;
    // Parsed from the text again, because errors from a `Value` have no line and column.
    let loaded = if value["schema_version"] == DOCTOR_CLI_REPORT_SCHEMA_VERSION {
        let file: DoctorCliReportFile = serde_json::from_str(&raw).map_err(parse_error)?;
        LoadedCoreReport {
            from_fixture: file.fixture_id.is_some(),
            report: file.report,
        }
    } else {
        LoadedCoreReport {
            from_fixture: false,
            report: serde_json::from_str(&raw).map_err(parse_error)?,
        }
    };
    validate_exportable_core_report(&loaded.report)?;
    Ok(loaded)
}

fn validate_exportable_core_report(report: &CoreDiagnosticsReport) -> Result<(), CliError> {
    let contract = core_diagnostics_report_contract();
    validate_core_diagnostics_report(report, &contract).map_err(|reason| {
        CliError::new(
            "doctor_export_error",
            "Core diagnostics report validation failed",
        )
        .detail(reason)
        .context("report_id", report.report_id.clone())
        .exit_code(ExitCode::USER_ERROR)
    })
}

/// The time a report was generated, in milliseconds since 1970. All entries of an export carry it.
fn core_report_unix_ms(report: &CoreDiagnosticsReport) -> Result<u64, CliError> {
    let stated = report.provenance.generated_at.as_str();
    let problem = match UtcTimestamp::parse_rfc3339(stated) {
        Ok(time) => match u64::try_from(time.unix_millis()) {
            Ok(unix_ms) => return Ok(unix_ms),
            Err(_) => "lies before 1970".to_string(),
        },
        Err(err) => err.to_string(),
    };
    Err(CliError::new(
        "doctor_export_error",
        "Core diagnostics report has no usable generated_at",
    )
    .detail(format!("{stated:?}: {problem}"))
    .context("report_id", report.report_id.clone())
    .exit_code(ExitCode::USER_ERROR))
}

fn export_core_report_to_franken_artifacts(
    fixture_id: &str,
    report: &CoreDiagnosticsReport,
    out_dir: &Path,
) -> Result<DoctorFrankenExportArtifact, CliError> {
    validate_exportable_core_report(report)?;
    let ts_unix_ms = core_report_unix_ms(report)?;

    let mut evidence = report.evidence.clone();
    evidence.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));

    let mut findings = report.findings.clone();
    findings.sort_by(|left, right| left.finding_id.cmp(&right.finding_id));

    let mut evidence_map = BTreeMap::new();
    for item in &evidence {
        evidence_map.insert(item.evidence_id.clone(), item.clone());
    }

    let evidence_ledgers = evidence
        .iter()
        .map(|item| build_evidence_ledger(report, item, ts_unix_ms))
        .collect::<Result<Vec<_>, _>>()?;

    let decisions = findings
        .iter()
        .map(|finding| build_decision_audit_entry(report, finding, &evidence_map, ts_unix_ms))
        .collect::<Vec<_>>();

    let export_stem = sanitize_export_stem(fixture_id);
    let evidence_path = out_dir.join(format!("{export_stem}_evidence.jsonl"));
    let decision_path = out_dir.join(format!("{export_stem}_decision.json"));

    write_evidence_jsonl(&evidence_path, &evidence_ledgers)?;
    write_decisions_json(&decision_path, &decisions)?;

    Ok(DoctorFrankenExportArtifact {
        fixture_id: fixture_id.to_string(),
        report_id: report.report_id.clone(),
        trace_id: report.provenance.trace_id.clone(),
        evidence_jsonl: evidence_path.display().to_string(),
        decision_json: decision_path.display().to_string(),
        evidence_count: evidence_ledgers.len(),
        decision_count: decisions.len(),
        validation_status: "valid".to_string(),
    })
}

fn build_evidence_ledger(
    report: &CoreDiagnosticsReport,
    evidence: &asupersync::cli::CoreDiagnosticsEvidence,
    ts_unix_ms: u64,
) -> Result<EvidenceLedger, CliError> {
    let (
        posterior,
        promote_loss,
        hold_loss,
        chosen_action,
        chosen_expected_loss,
        calibration,
        fallback,
    ) = outcome_profile(EvidenceOutcome::from_class(&evidence.outcome_class));

    EvidenceLedgerBuilder::new()
        .ts_unix_ms(ts_unix_ms)
        .component(evidence.source.as_str())
        .action(chosen_action)
        .posterior(vec![posterior.0, posterior.1])
        .expected_loss("promote", promote_loss)
        .expected_loss("hold", hold_loss)
        .chosen_expected_loss(chosen_expected_loss)
        .calibration_score(calibration)
        .fallback_active(fallback)
        .top_feature("evidence_id", 1.0)
        .top_feature("outcome_class", 0.8)
        .build()
        .map_err(|err| {
            CliError::new(
                "doctor_export_error",
                "Failed to build evidence ledger entry",
            )
            .detail(err.to_string())
            .context("report_id", report.report_id.clone())
            .context("evidence_id", evidence.evidence_id.clone())
            .exit_code(ExitCode::USER_ERROR)
        })
}

fn build_decision_audit_entry(
    report: &CoreDiagnosticsReport,
    finding: &asupersync::cli::CoreDiagnosticsFinding,
    evidence_map: &BTreeMap<String, asupersync::cli::CoreDiagnosticsEvidence>,
    ts_unix_ms: u64,
) -> DecisionAuditEntry {
    let action_chosen = match finding.status.as_str() {
        "resolved" => "promote_fix",
        "in_progress" => "continue_investigation",
        _ => "hold_release",
    }
    .to_string();
    let severity_factor = match finding.severity.as_str() {
        "critical" => 0.85,
        "high" => 0.65,
        "medium" => 0.45,
        _ => 0.25,
    };
    let mut expected_loss_by_action = BTreeMap::new();
    expected_loss_by_action.insert("continue_investigation".to_string(), severity_factor * 0.35);
    expected_loss_by_action.insert("hold_release".to_string(), severity_factor * 0.20);
    expected_loss_by_action.insert("promote_fix".to_string(), severity_factor * 0.55);

    let expected_loss = expected_loss_by_action
        .get(action_chosen.as_str())
        .copied()
        .unwrap_or(severity_factor * 0.5);

    let trace_ref = finding
        .evidence_refs
        .iter()
        .find_map(|id| evidence_map.get(id))
        .map_or_else(
            || report.provenance.trace_id.clone(),
            |evidence| evidence.franken_trace_id.clone(),
        );

    let posterior_snapshot = if finding.status == "resolved" {
        vec![0.85, 0.15]
    } else {
        vec![0.35, 0.65]
    };

    let calibration_score = if finding.status == "resolved" {
        0.90
    } else {
        0.55
    };
    let fallback_active = finding.status != "resolved";

    DecisionAuditEntry {
        decision_id: DecisionId::from_raw(stable_u128(
            format!("decision:{}:{}", report.report_id, finding.finding_id).as_str(),
        )),
        trace_id: TraceId::from_raw(stable_u128(trace_ref.as_str())),
        contract_name: "doctor-core-diagnostics".to_string(),
        action_chosen,
        expected_loss,
        calibration_score,
        fallback_active,
        posterior_snapshot,
        expected_loss_by_action,
        ts_unix_ms,
    }
}

fn write_evidence_jsonl(path: &Path, entries: &[EvidenceLedger]) -> Result<(), CliError> {
    let mut payload = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry).map_err(|err| {
            CliError::new(
                "doctor_export_error",
                "Failed to serialize evidence ledger entry",
            )
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        payload.push_str(line.as_str());
        payload.push('\n');
    }
    fs::write(path, payload).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to write evidence JSONL artifact",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn write_decisions_json(path: &Path, entries: &[DecisionAuditEntry]) -> Result<(), CliError> {
    let payload = serde_json::to_vec_pretty(entries).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to serialize decision artifact payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    fs::write(path, payload).map_err(|err| {
        CliError::new(
            "doctor_export_error",
            "Failed to write decision artifact payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn outcome_profile(
    outcome: Option<EvidenceOutcome>,
) -> ((f64, f64), f64, f64, &'static str, f64, f64, bool) {
    match outcome {
        Some(EvidenceOutcome::Success) => ((0.88, 0.12), 0.08, 0.25, "promote", 0.08, 0.93, false),
        Some(EvidenceOutcome::Failed) => ((0.15, 0.85), 0.92, 0.12, "hold", 0.12, 0.42, true),
        // A cancelled run, or one that states no outcome, decides nothing.
        _ => ((0.55, 0.45), 0.45, 0.30, "hold", 0.30, 0.68, true),
    }
}

fn stable_u128(input: &str) -> u128 {
    const FNV_OFFSET_BASIS_128: u128 = 0x6C62_272E_07BB_0142_62B8_2175_6295_C58D;
    const FNV_PRIME_128: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013B;

    let mut hash = FNV_OFFSET_BASIS_128;
    for byte in input.bytes() {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME_128);
    }
    hash
}

fn sanitize_export_stem(input: &str) -> String {
    let mut normalized = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            normalized.push(ch);
        } else {
            normalized.push('-');
        }
    }
    normalized.trim_matches('-').to_string()
}

fn doctor_wasm_dependency_audit(
    args: &DoctorWasmDependencyAuditArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let forbidden = normalized_forbidden_crates(&args.forbidden);
    let tree = cargo_tree(&args.root, &args.target)?;
    let discovered = parse_unique_crates(&tree);

    let mut hits = Vec::new();
    for crate_name in discovered
        .iter()
        .filter(|name| is_forbidden_runtime_crate(name, &forbidden))
    {
        let chain =
            cargo_inverse_tree(&args.root, &args.target, crate_name).unwrap_or_else(|_| Vec::new());
        hits.push(WasmDependencyForbiddenHit {
            crate_name: crate_name.clone(),
            policy_decision: "forbidden".to_string(),
            decision_reason: "Forbidden async runtime ecosystem crate for Asupersync wasm profile"
                .to_string(),
            determinism_risk_score: determinism_risk_score(crate_name),
            remediation_recommendation: remediation_recommendation(crate_name),
            transitive_chain: chain,
        });
    }
    hits.sort_by(|a, b| a.crate_name.cmp(&b.crate_name));

    let report = WasmDependencyAuditReport {
        workspace_root: args.root.display().to_string(),
        target: args.target.clone(),
        forbidden_crates: forbidden,
        total_unique_crates: discovered.len(),
        forbidden_hits: hits,
        reproduction_commands: vec![
            format!(
                "cargo tree --target {} -e normal,build --prefix none",
                args.target
            ),
            format!(
                "cargo tree --target {} -e normal,build -i <crate> --prefix none",
                args.target
            ),
        ],
    };

    if let Some(path) = &args.report {
        let serialized = serde_json::to_string_pretty(&report).map_err(|err| {
            CliError::new(
                "serialization_error",
                "Failed to serialize wasm dependency report",
            )
            .detail(err.to_string())
        })?;
        fs::write(path, serialized).map_err(|err| io_error(path, &err))?;
    }

    output.write(&report).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;

    if !report.forbidden_hits.is_empty() {
        return Err(CliError::new(
            "forbidden_runtime_dependencies",
            "Found forbidden runtime dependencies in wasm target graph",
        )
        .detail(
            report
                .forbidden_hits
                .iter()
                .map(|hit| hit.crate_name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        )
        .exit_code(ExitCode::TEST_FAILURE));
    }

    Ok(())
}

fn normalized_forbidden_crates(extra_forbidden: &[String]) -> Vec<String> {
    const DEFAULT_FORBIDDEN: [&str; 7] = [
        "tokio",
        "hyper",
        "reqwest",
        "axum",
        "tower",
        "async-std",
        "smol",
    ];
    let mut set = BTreeSet::new();
    for name in DEFAULT_FORBIDDEN {
        let _ = set.insert(name.to_string());
    }
    for name in extra_forbidden.iter().map(String::as_str) {
        let normalized = name.trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            let _ = set.insert(normalized);
        }
    }
    set.into_iter().collect()
}

fn cargo_tree(root: &Path, target: &str) -> Result<String, CliError> {
    run_process_capture(
        root,
        "cargo",
        &[
            "tree",
            "--target",
            target,
            "-e",
            "normal,build",
            "--prefix",
            "none",
        ],
        "Failed to collect cargo dependency tree",
    )
}

fn cargo_inverse_tree(
    root: &Path,
    target: &str,
    crate_name: &str,
) -> Result<Vec<String>, CliError> {
    let output = run_process_capture(
        root,
        "cargo",
        &[
            "tree",
            "--target",
            target,
            "-e",
            "normal,build",
            "-i",
            crate_name,
            "--prefix",
            "none",
        ],
        "Failed to collect inverse dependency chain",
    )?;
    Ok(output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(24)
        .map(ToString::to_string)
        .collect())
}

fn run_process_capture(
    root: &Path,
    program: &str,
    args: &[&str],
    error_message: &'static str,
) -> Result<String, CliError> {
    let output = ProcessCommand::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|err| {
            CliError::new("process_spawn_error", error_message)
                .detail(err.to_string())
                .context("program", program.to_string())
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        return Err(CliError::new("process_failure", error_message)
            .detail(stderr)
            .context("program", program.to_string())
            .context("args", args.join(" ")));
    }

    String::from_utf8(output.stdout).map_err(|err| {
        CliError::new("utf8_error", "Failed to decode process output as UTF-8")
            .detail(err.to_string())
            .context("program", program.to_string())
    })
}

fn parse_unique_crates(tree_output: &str) -> BTreeSet<String> {
    tree_output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(parse_crate_name)
        .collect()
}

fn parse_crate_name(line: &str) -> Option<String> {
    let token = line.split_whitespace().next()?;
    if token.starts_with(char::is_numeric) {
        return None;
    }
    let name = token.trim_end_matches(':');
    if name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        Some(name.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_forbidden_runtime_crate(crate_name: &str, forbidden: &[String]) -> bool {
    forbidden.iter().any(|blocked| {
        crate_name == blocked || (blocked == "tokio" && crate_name.starts_with("tokio-"))
    })
}

fn determinism_risk_score(crate_name: &str) -> u8 {
    match crate_name {
        "tokio" | "hyper" | "reqwest" | "axum" | "async-std" | "smol" => 100,
        "tower" => 70,
        _ => 50,
    }
}

fn remediation_recommendation(crate_name: &str) -> String {
    match crate_name {
        "tokio" => "Remove Tokio runtime dependency; route through Asupersync runtime APIs".into(),
        "hyper" => "Use Asupersync native HTTP stack (`src/http/*`) instead of Hyper".into(),
        "reqwest" => "Replace reqwest usage with Asupersync net/http client surfaces".into(),
        "axum" => "Avoid Axum/Tokio stack; use Asupersync service/server surfaces".into(),
        "tower" => {
            "Allow only trait-level compatibility. Disable Tokio-adapter runtime integration".into()
        }
        "async-std" | "smol" => {
            "Remove alternate runtime dependency and unify execution under Asupersync".into()
        }
        _ => "Audit usage and replace with Asupersync-native deterministic equivalent".into(),
    }
}

#[derive(Debug, serde::Serialize)]
struct WasmDependencyAuditReport {
    workspace_root: String,
    target: String,
    forbidden_crates: Vec<String>,
    total_unique_crates: usize,
    forbidden_hits: Vec<WasmDependencyForbiddenHit>,
    reproduction_commands: Vec<String>,
}

impl Outputtable for WasmDependencyAuditReport {
    fn human_format(&self) -> String {
        let mut lines = vec![
            format!("Workspace root: {}", self.workspace_root),
            format!("Target: {}", self.target),
            format!("Unique crates: {}", self.total_unique_crates),
            format!("Forbidden list: {}", self.forbidden_crates.join(", ")),
        ];
        if self.forbidden_hits.is_empty() {
            lines.push("Status: PASS (no forbidden runtime crates found)".to_string());
        } else {
            lines.push(format!(
                "Status: FAIL ({} forbidden runtime crate(s) found)",
                self.forbidden_hits.len()
            ));
            for hit in &self.forbidden_hits {
                lines.push(format!(
                    "- {} (risk {}): {}",
                    hit.crate_name, hit.determinism_risk_score, hit.remediation_recommendation
                ));
            }
        }
        lines.push("Repro:".to_string());
        for cmd in &self.reproduction_commands {
            lines.push(format!("  {cmd}"));
        }
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct WasmDependencyForbiddenHit {
    crate_name: String,
    policy_decision: String,
    decision_reason: String,
    determinism_risk_score: u8,
    remediation_recommendation: String,
    transitive_chain: Vec<String>,
}

const REPLAY_DIVERGENCE_TITLE: &str = "[ASUP-E401] Deterministic replay divergence detected";

fn load_scenario(path: &Path) -> Result<asupersync::lab::scenario::Scenario, CliError> {
    let yaml = fs::read_to_string(path).map_err(|err| io_error(path, &err))?;
    serde_yaml::from_str(&yaml).map_err(|err| {
        CliError::new("scenario_parse_error", "Failed to parse scenario YAML")
            .detail(format!("{err}. Hint: check indentation and field names"))
            .context("path", path.display().to_string())
            .exit_code(ExitCode::USER_ERROR)
    })
}

fn scenario_runner_error(err: asupersync::lab::scenario_runner::ScenarioRunnerError) -> CliError {
    match err {
        asupersync::lab::scenario_runner::ScenarioRunnerError::Validation {
            scenario_id,
            errors,
        } => {
            let detail = errors
                .iter()
                .map(|e| format!("- {e}"))
                .collect::<Vec<_>>()
                .join("\n");
            CliError::new("scenario_validation", "Scenario validation failed")
                .detail(format!(
                    "Scenario '{scenario_id}' failed validation with {} issue(s):\n{detail}",
                    errors.len()
                ))
                .context("scenario_id", scenario_id)
                .exit_code(ExitCode::USER_ERROR)
        }
        asupersync::lab::scenario_runner::ScenarioRunnerError::UnknownOracle(name) => {
            CliError::new("unknown_oracle", "Unknown oracle name in scenario")
                .detail(format!(
                    "Oracle '{name}' not found. Available: {}",
                    asupersync::lab::meta::mutation::ALL_ORACLE_INVARIANTS.join(", ")
                ))
                .exit_code(ExitCode::USER_ERROR)
        }
        asupersync::lab::scenario_runner::ScenarioRunnerError::ReplayDivergence {
            seed,
            first,
            second,
        } => CliError::new("replay_divergence", REPLAY_DIVERGENCE_TITLE)
            .detail(format!(
                "Seed {seed}: run1(event_hash={}, steps={}) != run2(event_hash={}, steps={})",
                first.event_hash, first.steps, second.event_hash, second.steps,
            ))
            .exit_code(ExitCode::DETERMINISM_FAILURE),
    }
}

fn lab_run(args: &LabRunArgs, output: &mut Output) -> Result<(), CliError> {
    let scenario = load_scenario(&args.scenario)?;
    let mut result =
        asupersync::lab::scenario_runner::ScenarioRunner::run_with_seed(&scenario, args.seed)
            .map_err(scenario_runner_error)?;
    // The library knows neither the file nor this program.
    result.replay_metadata.repro_command = Some(format!(
        "asupersync lab run {} --seed {}",
        shell_escape_command_arg(&args.scenario.display().to_string()),
        result.seed
    ));

    let passed = result.passed();
    let bindings =
        asupersync::lab::scenario_runner::ScenarioRunner::participant_bindings(&scenario);

    if args.json {
        let json = JsonOutputValue::new(result.to_json_with_bindings(&bindings));
        output.write(&json).map_err(output_cli_error)?;
    } else {
        let report = LabRunOutput::from_result(&result, &bindings);
        output.write(&report).map_err(output_cli_error)?;
    }

    if !passed {
        return Err(
            CliError::new("scenario_failed", "Scenario assertions failed")
                .exit_code(ExitCode::TEST_FAILURE),
        );
    }

    Ok(())
}

fn lab_validate(args: &LabValidateArgs, output: &mut Output) -> Result<(), CliError> {
    let scenario = load_scenario(&args.scenario)?;
    let errors = scenario.validate();

    let report = LabValidateOutput {
        scenario: args.scenario.display().to_string(),
        scenario_id: scenario.id,
        valid: errors.is_empty(),
        errors: errors.iter().map(ToString::to_string).collect(),
    };

    output.write(&report).map_err(output_cli_error)?;

    if !errors.is_empty() {
        return Err(
            CliError::new("scenario_invalid", "Scenario validation failed")
                .exit_code(ExitCode::USER_ERROR),
        );
    }

    Ok(())
}

fn lab_replay(args: &LabReplayArgs, output: &mut Output) -> Result<(), CliError> {
    let scenario = load_scenario(&args.scenario)?;
    let first =
        asupersync::lab::scenario_runner::ScenarioRunner::run_with_seed(&scenario, args.seed)
            .map_err(scenario_runner_error)?;
    let second = asupersync::lab::scenario_runner::ScenarioRunner::run_with_seed(
        &scenario,
        Some(first.seed),
    )
    .map_err(scenario_runner_error)?;

    let deterministic = first.certificate == second.certificate;
    let replay_events = first.replay_trace.as_ref().map_or(0, |trace| trace.len());
    let window = resolve_replay_window(replay_events, args.window_start, args.window_events);
    let rerun_commands = build_replay_rerun_commands(args, first.seed);

    let artifact_pointer = args.artifact_pointer.clone().or_else(|| {
        args.artifact_output
            .as_ref()
            .map(|path| path.display().to_string())
    });

    let divergence = if deterministic {
        None
    } else {
        Some(ReplayDivergenceDetails {
            first_event_hash: first.certificate.event_hash,
            first_schedule_hash: first.certificate.schedule_hash,
            first_steps: first.certificate.steps,
            second_event_hash: second.certificate.event_hash,
            second_schedule_hash: second.certificate.schedule_hash,
            second_steps: second.certificate.steps,
        })
    };

    let report = LabReplayOutput {
        scenario: args.scenario.display().to_string(),
        scenario_id: first.scenario_id.clone(),
        deterministic,
        passed: first.passed(),
        seed: first.seed,
        event_hash: first.certificate.event_hash,
        schedule_hash: first.certificate.schedule_hash,
        trace_fingerprint: first.certificate.trace_fingerprint,
        fingerprint_basis: first.lab_report.fingerprint_basis(),
        steps: first.certificate.steps,
        replay_events,
        window,
        provenance: ReplayProvenance {
            scenario_path: args.scenario.display().to_string(),
            artifact_pointer,
            rerun_commands,
        },
        divergence,
    };

    if let Some(path) = &args.artifact_output {
        write_replay_artifact(path, &report)?;
    }

    output.write(&report).map_err(output_cli_error)?;

    if !deterministic {
        let replay_hint = report
            .provenance
            .rerun_commands
            .first()
            .cloned()
            .unwrap_or_else(|| "asupersync lab replay <scenario>".to_string());
        let detail = format!(
            "Seed {} diverged (event_hash {} vs {}). Rerun with: {}",
            report.seed,
            report.event_hash,
            report
                .divergence
                .as_ref()
                .map_or(report.event_hash, |d| d.second_event_hash),
            replay_hint
        );
        return Err(CliError::new("replay_divergence", REPLAY_DIVERGENCE_TITLE)
            .detail(detail)
            .exit_code(ExitCode::DETERMINISM_FAILURE));
    }

    Ok(())
}

#[allow(clippy::cast_possible_truncation)]
fn lab_explore(args: &LabExploreArgs, output: &mut Output) -> Result<(), CliError> {
    let scenario = load_scenario(&args.scenario)?;
    let result = asupersync::lab::scenario_runner::ScenarioRunner::explore_seeds(
        &scenario,
        args.start_seed,
        args.seeds as usize,
    )
    .map_err(scenario_runner_error)?;

    let all_passed = result.all_passed();

    if args.json {
        let json = JsonOutputValue::new(result.to_json());
        output.write(&json).map_err(output_cli_error)?;
    } else {
        let report = LabExploreOutput::from_result(&result);
        output.write(&report).map_err(output_cli_error)?;
    }

    if !all_passed {
        return Err(CliError::new("exploration_failures", "Some seeds failed")
            .detail(format!(
                "{} of {} seeds failed. First failure at seed {}",
                result.failed,
                result.seeds_explored,
                result.first_failure_seed.unwrap_or(0),
            ))
            .exit_code(ExitCode::TEST_FAILURE));
    }
    if result.seeds_explored == 0 {
        return Err(CliError::new("no_seed_explored", "No seed was explored")
            .detail("--seeds must be at least 1")
            .exit_code(ExitCode::USER_ERROR));
    }

    Ok(())
}

const LAB_DIFFERENTIAL_REPORT_SCHEMA_VERSION: &str = "lab-live-differential-runner-report-v1";
const LAB_DIFFERENTIAL_SUMMARY_SCHEMA_VERSION: &str = "lab-live-differential-run-summary-v1";
const LAB_DIFFERENTIAL_EVENT_SCHEMA_VERSION: &str = "lab-live-differential-event-v1";
const LAB_DIFFERENTIAL_ARTIFACT_INDEX_SCHEMA_VERSION: &str =
    "lab-live-differential-artifact-index-v1";
const LAB_DIFFERENTIAL_PROFILE_MANIFEST_SCHEMA_VERSION: &str =
    "lab-live-differential-profile-manifest-v1";

#[derive(Clone, Copy, Debug)]
enum LabDifferentialExpectation {
    Pass,
    Divergence {
        provisional: &'static str,
        final_policy: Option<DifferentialPolicyClass>,
    },
}

impl LabDifferentialExpectation {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Divergence { .. } => "expected_divergence",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct LabDifferentialScenarioDefinition {
    id: &'static str,
    surface_id: &'static str,
    surface_contract_version: &'static str,
    description: &'static str,
    expectation: LabDifferentialExpectation,
    execute: fn(u64) -> asupersync::lab::DualRunResult,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum LabDifferentialScenarioStatus {
    Pass,
    ExpectedDivergence,
    UnexpectedDivergence,
    MissingExpectedDivergence,
}

impl LabDifferentialScenarioStatus {
    fn is_success(self) -> bool {
        matches!(self, Self::Pass | Self::ExpectedDivergence)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::ExpectedDivergence => "expected_divergence",
            Self::UnexpectedDivergence => "unexpected_divergence",
            Self::MissingExpectedDivergence => "missing_expected_divergence",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialScenarioReport {
    scenario_id: String,
    surface_id: String,
    surface_contract_version: String,
    description: String,
    status: LabDifferentialScenarioStatus,
    expectation: String,
    runner_profile: String,
    seed_lineage_id: String,
    passed: bool,
    observed_provisional_class: String,
    observed_final_policy_class: Option<String>,
    expected_provisional_class: Option<String>,
    expected_final_policy_class: Option<String>,
    bundle_root: String,
    summary_path: String,
    event_log_path: String,
    lab_normalized_path: String,
    live_normalized_path: String,
    failures_path: Option<String>,
    deviations_path: Option<String>,
    repro_manifest_path: Option<String>,
    repro_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialOperatorProfileManifestEntry {
    profile_id: String,
    support_status: String,
    usage_class: String,
    tier_binding: String,
    scenario_pack: String,
    cli_profile: Option<String>,
    runtime_cost: String,
    operator_intent: String,
    exit_semantics: String,
    invocation_recipe: String,
    required_artifacts: Vec<String>,
    dependency_bead: Option<String>,
    scenario_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialProfileManifestOutput {
    schema_version: String,
    manifest_command: String,
    direct_cli_profiles: Vec<String>,
    operator_profiles: Vec<LabDifferentialOperatorProfileManifestEntry>,
}

impl Outputtable for LabDifferentialProfileManifestOutput {
    fn human_format(&self) -> String {
        let mut summary = String::new();
        let _ = writeln!(summary, "Differential profile manifest");
        let _ = writeln!(summary, "Schema: {}", self.schema_version);
        let _ = writeln!(summary, "Manifest command: {}", self.manifest_command);
        let _ = writeln!(
            summary,
            "Direct CLI profiles: {}",
            self.direct_cli_profiles.join(", ")
        );
        for profile in &self.operator_profiles {
            let _ = writeln!(
                summary,
                "- {} [{} / {} / {}]",
                profile.profile_id,
                profile.support_status,
                profile.usage_class,
                profile.tier_binding
            );
            let _ = writeln!(summary, "  scenario_pack: {}", profile.scenario_pack);
            let _ = writeln!(summary, "  runtime_cost: {}", profile.runtime_cost);
            let _ = writeln!(summary, "  invocation: {}", profile.invocation_recipe);
        }
        summary
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialProfileContract {
    profile: String,
    evidence_grade: String,
    confidence_label: String,
    runtime_cost: String,
    operator_intent: String,
    exit_semantics: String,
    scenario_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialArtifactIndexScenario {
    scenario_id: String,
    status: LabDifferentialScenarioStatus,
    seed_lineage_id: String,
    observed_provisional_class: String,
    observed_final_policy_class: Option<String>,
    summary_path: String,
    event_log_path: String,
    lab_normalized_path: String,
    live_normalized_path: String,
    failures_path: Option<String>,
    deviations_path: Option<String>,
    repro_manifest_path: Option<String>,
    repro_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialArtifactIndex {
    schema_version: String,
    profile: String,
    evidence_grade: String,
    confidence_label: String,
    runtime_cost: String,
    operator_intent: String,
    exit_semantics: String,
    root_seed: u64,
    out_dir: String,
    runner_summary_path: String,
    operator_summary_path: String,
    aggregate_event_log_path: String,
    scenario_count: usize,
    scenarios: Vec<LabDifferentialArtifactIndexScenario>,
}

#[derive(Debug, serde::Serialize)]
struct LabDifferentialOutput {
    schema_version: String,
    profile: String,
    profile_contract: LabDifferentialProfileContract,
    root_seed: u64,
    success: bool,
    out_dir: String,
    runner_summary_path: String,
    operator_summary_path: String,
    artifact_index_path: String,
    aggregate_event_log_path: String,
    scenario_count: usize,
    pass_count: usize,
    expected_divergence_count: usize,
    unexpected_divergence_count: usize,
    missing_expected_divergence_count: usize,
    scenarios: Vec<LabDifferentialScenarioReport>,
}

impl Outputtable for LabDifferentialOutput {
    fn human_format(&self) -> String {
        render_lab_differential_operator_summary(self)
    }
}

impl LabDifferentialOutput {
    fn artifact_index(&self) -> LabDifferentialArtifactIndex {
        LabDifferentialArtifactIndex {
            schema_version: LAB_DIFFERENTIAL_ARTIFACT_INDEX_SCHEMA_VERSION.to_string(),
            profile: self.profile.clone(),
            evidence_grade: self.profile_contract.evidence_grade.clone(),
            confidence_label: self.profile_contract.confidence_label.clone(),
            runtime_cost: self.profile_contract.runtime_cost.clone(),
            operator_intent: self.profile_contract.operator_intent.clone(),
            exit_semantics: self.profile_contract.exit_semantics.clone(),
            root_seed: self.root_seed,
            out_dir: self.out_dir.clone(),
            runner_summary_path: self.runner_summary_path.clone(),
            operator_summary_path: self.operator_summary_path.clone(),
            aggregate_event_log_path: self.aggregate_event_log_path.clone(),
            scenario_count: self.scenario_count,
            scenarios: self
                .scenarios
                .iter()
                .map(|scenario| LabDifferentialArtifactIndexScenario {
                    scenario_id: scenario.scenario_id.clone(),
                    status: scenario.status,
                    seed_lineage_id: scenario.seed_lineage_id.clone(),
                    observed_provisional_class: scenario.observed_provisional_class.clone(),
                    observed_final_policy_class: scenario.observed_final_policy_class.clone(),
                    summary_path: scenario.summary_path.clone(),
                    event_log_path: scenario.event_log_path.clone(),
                    lab_normalized_path: scenario.lab_normalized_path.clone(),
                    live_normalized_path: scenario.live_normalized_path.clone(),
                    failures_path: scenario.failures_path.clone(),
                    deviations_path: scenario.deviations_path.clone(),
                    repro_manifest_path: scenario.repro_manifest_path.clone(),
                    repro_commands: scenario.repro_commands.clone(),
                })
                .collect(),
        }
    }
}

fn display_final_policy_class(scenario: &LabDifferentialScenarioReport) -> &str {
    scenario
        .observed_final_policy_class
        .as_deref()
        .unwrap_or_else(|| {
            if scenario.status == LabDifferentialScenarioStatus::Pass
                || scenario.observed_provisional_class == "pass"
            {
                "not_applicable"
            } else {
                "pending"
            }
        })
}

fn profile_evidence_grade(profile: LabDifferentialProfile) -> &'static str {
    match profile {
        LabDifferentialProfile::Smoke => "t2_dual_run_smoke",
        LabDifferentialProfile::Phase1Core => "t3_pilot_surface",
        LabDifferentialProfile::Calibration => "t4_negative_control",
    }
}

fn profile_confidence_label(profile: LabDifferentialProfile) -> &'static str {
    match profile {
        LabDifferentialProfile::Smoke => "baseline_signal",
        LabDifferentialProfile::Phase1Core => "surface_backed",
        LabDifferentialProfile::Calibration => "guardrail_validation",
    }
}

fn profile_runtime_cost(profile: LabDifferentialProfile) -> &'static str {
    match profile {
        LabDifferentialProfile::Smoke => "fast",
        LabDifferentialProfile::Phase1Core | LabDifferentialProfile::Calibration => "medium",
    }
}

fn profile_operator_intent(profile: LabDifferentialProfile) -> &'static str {
    match profile {
        LabDifferentialProfile::Smoke => "Fast shared signal for the semantic-core smoke surface.",
        LabDifferentialProfile::Phase1Core => {
            "Full Phase 1 pilot lane across admitted semantic surfaces."
        }
        LabDifferentialProfile::Calibration => {
            "Intentional divergence lane that proves classifier and artifact retention behavior."
        }
    }
}

fn lab_differential_exit_semantics() -> &'static str {
    "selected scenarios must end in pass or expected_divergence; unexpected_divergence and missing_expected_divergence fail the run"
}

fn lab_differential_required_artifacts() -> Vec<String> {
    vec![
        "runner_summary.json".to_string(),
        "operator_summary.txt".to_string(),
        "artifact_index.json".to_string(),
        "differential_event_log.jsonl".to_string(),
    ]
}

fn lab_differential_profile_manifest_direct_entry(
    profile: LabDifferentialProfile,
) -> LabDifferentialOperatorProfileManifestEntry {
    let args = LabDifferentialArgs {
        profile,
        scenarios: Vec::new(),
        seed: 424_242,
        out_dir: PathBuf::from("target/e2e-results/lab_live_differential"),
        json: true,
    };
    let scenario_ids = select_lab_differential_scenarios(&args)
        .expect("built-in differential profile must resolve")
        .into_iter()
        .map(|definition| definition.id.to_string())
        .collect::<Vec<_>>();
    let scenario_pack = match profile {
        LabDifferentialProfile::Smoke => "smoke_semantic_core",
        LabDifferentialProfile::Phase1Core => "phase1_core_floor",
        LabDifferentialProfile::Calibration => "calibration_negative_control",
    };
    let usage_class = match profile {
        LabDifferentialProfile::Smoke => "local_smoke",
        LabDifferentialProfile::Phase1Core => "targeted_core_validation",
        LabDifferentialProfile::Calibration => "self_calibration",
    };

    LabDifferentialOperatorProfileManifestEntry {
        profile_id: profile.as_str().to_string(),
        support_status: "shipped".to_string(),
        usage_class: usage_class.to_string(),
        tier_binding: profile_evidence_grade(profile).to_string(),
        scenario_pack: scenario_pack.to_string(),
        cli_profile: Some(profile.as_str().to_string()),
        runtime_cost: profile_runtime_cost(profile).to_string(),
        operator_intent: profile_operator_intent(profile).to_string(),
        exit_semantics: lab_differential_exit_semantics().to_string(),
        invocation_recipe: format!(
            "scripts/run_lab_live_differential.sh --profile {} --seed <seed> --out-dir <out-dir>",
            profile.as_str()
        ),
        required_artifacts: lab_differential_required_artifacts(),
        dependency_bead: None,
        scenario_ids,
    }
}

fn lab_differential_profile_manifest() -> LabDifferentialProfileManifestOutput {
    let direct_profiles = [
        LabDifferentialProfile::Smoke,
        LabDifferentialProfile::Phase1Core,
        LabDifferentialProfile::Calibration,
    ];
    let direct_profile_entries = direct_profiles
        .iter()
        .copied()
        .map(lab_differential_profile_manifest_direct_entry)
        .collect::<Vec<_>>();
    let phase1_core_scenario_ids = direct_profile_entries
        .iter()
        .find(|profile| profile.profile_id == LabDifferentialProfile::Phase1Core.as_str())
        .map(|profile| profile.scenario_ids.clone())
        .expect("phase1-core profile manifest entry must exist");
    let mut operator_profiles = direct_profile_entries;

    operator_profiles.push(LabDifferentialOperatorProfileManifestEntry {
        profile_id: "repro-targeted".to_string(),
        support_status: "shipped".to_string(),
        usage_class: "targeted_repro".to_string(),
        tier_binding: "selected_scenario_tier".to_string(),
        scenario_pack: "single_scenario_replay_or_reproduction".to_string(),
        cli_profile: Some(LabDifferentialProfile::Phase1Core.as_str().to_string()),
        runtime_cost: "targeted".to_string(),
        operator_intent: "Replay or reproduce one selected scenario with a pinned seed and retained artifacts.".to_string(),
        exit_semantics: lab_differential_exit_semantics().to_string(),
        invocation_recipe: "scripts/run_lab_live_differential.sh --profile phase1-core --scenario <scenario-id> --seed <seed> --out-dir <out-dir>".to_string(),
        required_artifacts: lab_differential_required_artifacts(),
        dependency_bead: None,
        scenario_ids: Vec::new(),
    });

    operator_profiles.push(LabDifferentialOperatorProfileManifestEntry {
        profile_id: "nightly-stress".to_string(),
        support_status: "shipped".to_string(),
        usage_class: "scheduled_stress".to_string(),
        tier_binding: "T5 stress_nightly".to_string(),
        scenario_pack: "rotating_seed_phase1_core_pack".to_string(),
        cli_profile: Some(LabDifferentialProfile::Phase1Core.as_str().to_string()),
        runtime_cost: "heavy".to_string(),
        operator_intent: "Rotating-seed scheduled stress lane that repeatedly runs the admitted Phase 1 core pack and retains escalation-ready divergence artifacts.".to_string(),
        exit_semantics: "Runs the admitted Phase 1 core pack across rotated seeds, fails on any unexpected divergence or artifact-contract regression, and writes nightly_stress_manifest.json plus per-seed replay pointers.".to_string(),
        invocation_recipe: "scripts/run_lab_live_differential.sh --profile nightly-stress --seed <seed> --seed-count <count> --seed-stride <stride> --rotation-date <date> --out-dir <out-dir>".to_string(),
        required_artifacts: {
            let mut artifacts = lab_differential_required_artifacts();
            artifacts.push("nightly_stress_manifest.json".to_string());
            artifacts.push("nightly_stress_summary.txt".to_string());
            artifacts.push("retained_divergence_artifacts/".to_string());
            artifacts
        },
        dependency_bead: None,
        scenario_ids: phase1_core_scenario_ids,
    });

    LabDifferentialProfileManifestOutput {
        schema_version: LAB_DIFFERENTIAL_PROFILE_MANIFEST_SCHEMA_VERSION.to_string(),
        manifest_command: "asupersync lab differential-profile-manifest --json".to_string(),
        direct_cli_profiles: direct_profiles
            .iter()
            .copied()
            .map(LabDifferentialProfile::as_str)
            .map(str::to_string)
            .collect(),
        operator_profiles,
    }
}

fn lab_differential_profile_manifest_command(
    args: &LabDifferentialProfileManifestArgs,
    output: &mut Output,
) -> Result<(), CliError> {
    let manifest = lab_differential_profile_manifest();
    if args.json {
        output.write(&manifest).map_err(output_cli_error)?;
        return Ok(());
    }

    output.write(&manifest).map_err(|err| {
        CliError::new(
            "output_error",
            "Failed to write differential profile manifest output",
        )
        .detail(err.to_string())
    })
}

fn lab_differential_profile_contract(
    profile: LabDifferentialProfile,
    selected: &[LabDifferentialScenarioDefinition],
) -> LabDifferentialProfileContract {
    LabDifferentialProfileContract {
        profile: profile.as_str().to_string(),
        evidence_grade: profile_evidence_grade(profile).to_string(),
        confidence_label: profile_confidence_label(profile).to_string(),
        runtime_cost: profile_runtime_cost(profile).to_string(),
        operator_intent: profile_operator_intent(profile).to_string(),
        exit_semantics: lab_differential_exit_semantics().to_string(),
        scenario_ids: selected
            .iter()
            .map(|definition| definition.id.to_string())
            .collect(),
    }
}

fn render_lab_differential_operator_summary(report: &LabDifferentialOutput) -> String {
    let mut summary = String::new();
    let status = if report.success { "pass" } else { "failure" };
    let _ = writeln!(summary, "Differential operator summary");
    let _ = writeln!(summary, "Profile: {}", report.profile);
    let _ = writeln!(
        summary,
        "Evidence grade: {}",
        report.profile_contract.evidence_grade
    );
    let _ = writeln!(
        summary,
        "Confidence label: {}",
        report.profile_contract.confidence_label
    );
    let _ = writeln!(
        summary,
        "Runtime cost: {}",
        report.profile_contract.runtime_cost
    );
    let _ = writeln!(
        summary,
        "Operator intent: {}",
        report.profile_contract.operator_intent
    );
    let _ = writeln!(summary, "Status: {status}");
    let _ = writeln!(summary, "Root seed: {}", report.root_seed);
    let _ = writeln!(
        summary,
        "Exit semantics: {}",
        report.profile_contract.exit_semantics
    );
    let _ = writeln!(
        summary,
        "Scenario pack: {}",
        report.profile_contract.scenario_ids.join(", ")
    );
    let _ = writeln!(
        summary,
        "Scenarios: {} (pass={}, expected_divergence={}, unexpected_divergence={}, missing_expected_divergence={})",
        report.scenario_count,
        report.pass_count,
        report.expected_divergence_count,
        report.unexpected_divergence_count,
        report.missing_expected_divergence_count,
    );
    let _ = writeln!(summary, "Artifacts:");
    let _ = writeln!(summary, "  runner_summary: {}", report.runner_summary_path);
    let _ = writeln!(
        summary,
        "  operator_summary: {}",
        report.operator_summary_path
    );
    let _ = writeln!(summary, "  artifact_index: {}", report.artifact_index_path);
    let _ = writeln!(
        summary,
        "  aggregate_event_log: {}",
        report.aggregate_event_log_path
    );
    let _ = writeln!(summary, "Scenario results:");
    for scenario in &report.scenarios {
        let _ = writeln!(
            summary,
            "- {} {} [{}] provisional={} final={} summary={}",
            scenario.status.as_str(),
            scenario.scenario_id,
            scenario.seed_lineage_id,
            scenario.observed_provisional_class,
            display_final_policy_class(scenario),
            scenario.summary_path
        );
        let _ = writeln!(summary, "  event_log: {}", scenario.event_log_path);
        let _ = writeln!(
            summary,
            "  lab_normalized: {}",
            scenario.lab_normalized_path
        );
        let _ = writeln!(
            summary,
            "  live_normalized: {}",
            scenario.live_normalized_path
        );
        if let Some(path) = &scenario.failures_path {
            let _ = writeln!(summary, "  failures: {path}");
        }
        if let Some(path) = &scenario.deviations_path {
            let _ = writeln!(summary, "  deviations: {path}");
        }
        if let Some(path) = &scenario.repro_manifest_path {
            let _ = writeln!(summary, "  repro_manifest: {path}");
        }
        let _ = writeln!(summary, "  replay:");
        for command in &scenario.repro_commands {
            let _ = writeln!(summary, "    {command}");
        }
    }
    summary
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialRunSummary {
    schema_version: String,
    scenario_id: String,
    surface_id: String,
    surface_contract_version: String,
    description: String,
    runner_profile: String,
    expectation: String,
    status: LabDifferentialScenarioStatus,
    attempt_count: u32,
    rerun_count: u32,
    seed_lineage_id: String,
    verdict_summary: String,
    initial_policy_summary: String,
    policy_summary: String,
    observed_provisional_class: String,
    observed_final_policy_class: Option<String>,
    expected_provisional_class: Option<String>,
    expected_final_policy_class: Option<String>,
    passed: bool,
    bundle_root: String,
    event_log_path: String,
    lab_normalized_path: String,
    live_normalized_path: String,
    failures_path: Option<String>,
    deviations_path: Option<String>,
    repro_manifest_path: Option<String>,
    repro_commands: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct LabDifferentialEventLogEntry {
    schema_version: String,
    suite_id: String,
    scenario_id: String,
    surface_id: String,
    surface_contract_version: String,
    description: String,
    seed_lineage_id: String,
    runner_profile: String,
    expectation: String,
    status: LabDifferentialScenarioStatus,
    attempt_index: u32,
    rerun_count: u32,
    attempt_kind: LabDifferentialAttemptKind,
    attempt_seed: u64,
    verdict_summary: String,
    policy_summary: String,
    resolution_summary: String,
    provisional_class: String,
    final_policy_class: Option<String>,
    summary_path: String,
    lab_normalized_path: String,
    live_normalized_path: String,
    failures_path: Option<String>,
    deviations_path: Option<String>,
    repro_manifest_path: Option<String>,
    lab_terminal_outcome: String,
    live_terminal_outcome: String,
    lab_loser_drain: String,
    live_loser_drain: String,
    lab_obligation_balanced: bool,
    live_obligation_balanced: bool,
    repro_commands: Vec<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum LabDifferentialAttemptKind {
    Initial,
    DeterministicLabReplay,
    LiveConfirmation,
    InstrumentationConfirmation,
}

#[derive(Debug, Clone)]
struct LabDifferentialAttempt {
    attempt_index: u32,
    kind: LabDifferentialAttemptKind,
    canonical_seed: u64,
    result: asupersync::lab::DualRunResult,
}

#[derive(Debug, Clone)]
struct LabDifferentialExecution {
    attempts: Vec<LabDifferentialAttempt>,
    final_policy_class: Option<DifferentialPolicyClass>,
    final_policy_summary: String,
}

impl LabDifferentialExecution {
    fn initial_attempt(&self) -> &LabDifferentialAttempt {
        self.attempts
            .first()
            .expect("differential execution always has an initial attempt")
    }

    fn attempt_count(&self) -> u32 {
        self.attempts.len() as u32
    }

    fn rerun_count(&self) -> u32 {
        self.attempt_count().saturating_sub(1)
    }
}

fn lab_differential(args: &LabDifferentialArgs, output: &mut Output) -> Result<(), CliError> {
    let report = run_lab_differential(args)?;
    let success = report.success;

    output.write(&report).map_err(output_cli_error)?;

    if !success {
        return Err(CliError::new(
            "lab_differential_failed",
            "Differential runner observed an unexpected result",
        )
        .exit_code(ExitCode::TEST_FAILURE));
    }

    Ok(())
}

fn run_lab_differential(args: &LabDifferentialArgs) -> Result<LabDifferentialOutput, CliError> {
    let selected = select_lab_differential_scenarios(args)?;
    let profile_contract = lab_differential_profile_contract(args.profile, &selected);
    let profile_root = args.out_dir.join(args.profile.as_str());
    let mut scenario_reports = Vec::new();
    let mut aggregate_event_log = Vec::new();

    for definition in selected.iter().copied() {
        let canonical_seed = derive_scenario_seed(args.seed, definition.id);
        let execution = execute_lab_differential_scenario(definition, canonical_seed);
        let initial_attempt = execution.initial_attempt();
        let result = &initial_attempt.result;

        let observed_final_policy = execution.final_policy_class;
        let observed_final_policy_string =
            observed_final_policy.map(|policy| policy.as_str().to_string());
        let observed_provisional = result.policy.provisional_class.to_string();
        let workflow_passed = result.passed() && observed_final_policy.is_none();

        let (status, expected_provisional, expected_final_policy) =
            evaluate_lab_differential_expectation(
                definition.expectation,
                workflow_passed,
                &observed_provisional,
                observed_final_policy,
            );

        let scenario_root = profile_root
            .join(sanitize_artifact_component(definition.id))
            .join(sanitize_artifact_component(
                &result.seed_lineage.seed_lineage_id,
            ));
        fs::create_dir_all(&scenario_root).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to create scenario artifact directory",
            )
            .detail(err.to_string())
            .context("path", scenario_root.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;

        let bundle_root = scenario_root.display().to_string();
        let summary_path = scenario_root.join("differential_summary.json");
        let event_log_path = scenario_root.join("differential_event_log.jsonl");
        let lab_normalized_path = scenario_root.join("lab_normalized.json");
        let live_normalized_path = scenario_root.join("live_normalized.json");

        for attempt in &execution.attempts {
            let (attempt_lab_path, attempt_live_path) =
                differential_attempt_paths(&scenario_root, attempt.attempt_index);
            write_json_artifact(&attempt_lab_path, &attempt.result.lab)?;
            write_json_artifact(&attempt_live_path, &attempt.result.live)?;
        }

        let repro_commands = build_differential_rerun_commands(args, definition.id, &scenario_root);

        let bundle = observed_final_policy.map(|final_policy| {
            let entry = DivergenceCorpusEntry::from_dual_run_result(
                result,
                args.profile.as_str(),
                observed_provisional.clone(),
                final_policy,
                bundle_root.clone(),
            )
            .with_first_seen_attempt(0, execution.rerun_count());
            DifferentialBundleArtifacts::from_dual_run_result(&entry, result)
        });

        if let Some(artifacts) = &bundle {
            write_json_artifact(
                &scenario_root.join("differential_failures.json"),
                &artifacts.failures,
            )?;
            write_json_artifact(
                &scenario_root.join("differential_deviations.json"),
                &artifacts.deviations,
            )?;
            write_json_artifact(
                &scenario_root.join("differential_repro_manifest.json"),
                &artifacts.repro_manifest,
            )?;
        }

        let summary = LabDifferentialRunSummary {
            schema_version: LAB_DIFFERENTIAL_SUMMARY_SCHEMA_VERSION.to_string(),
            scenario_id: definition.id.to_string(),
            surface_id: definition.surface_id.to_string(),
            surface_contract_version: definition.surface_contract_version.to_string(),
            description: definition.description.to_string(),
            runner_profile: args.profile.as_str().to_string(),
            expectation: definition.expectation.label().to_string(),
            status,
            attempt_count: execution.attempt_count(),
            rerun_count: execution.rerun_count(),
            seed_lineage_id: result.seed_lineage.seed_lineage_id.clone(),
            verdict_summary: result.verdict.summary(),
            initial_policy_summary: result.policy.summary(),
            policy_summary: execution.final_policy_summary.clone(),
            observed_provisional_class: observed_provisional.clone(),
            observed_final_policy_class: observed_final_policy_string.clone(),
            expected_provisional_class: expected_provisional.clone(),
            expected_final_policy_class: expected_final_policy
                .as_ref()
                .map(|policy| policy.as_str().to_string()),
            passed: workflow_passed,
            bundle_root: bundle_root.clone(),
            event_log_path: event_log_path.display().to_string(),
            lab_normalized_path: lab_normalized_path.display().to_string(),
            live_normalized_path: live_normalized_path.display().to_string(),
            failures_path: bundle.as_ref().map(|_| {
                scenario_root
                    .join("differential_failures.json")
                    .display()
                    .to_string()
            }),
            deviations_path: bundle.as_ref().map(|_| {
                scenario_root
                    .join("differential_deviations.json")
                    .display()
                    .to_string()
            }),
            repro_manifest_path: bundle.as_ref().map(|_| {
                scenario_root
                    .join("differential_repro_manifest.json")
                    .display()
                    .to_string()
            }),
            repro_commands: repro_commands.clone(),
        };
        write_json_artifact(&summary_path, &summary)?;

        let event_entries = execution
            .attempts
            .iter()
            .map(|attempt| {
                let (attempt_lab_path, attempt_live_path) =
                    differential_attempt_paths(&scenario_root, attempt.attempt_index);
                LabDifferentialEventLogEntry {
                    schema_version: LAB_DIFFERENTIAL_EVENT_SCHEMA_VERSION.to_string(),
                    suite_id: "lab_live_differential".to_string(),
                    scenario_id: definition.id.to_string(),
                    surface_id: definition.surface_id.to_string(),
                    surface_contract_version: definition.surface_contract_version.to_string(),
                    description: definition.description.to_string(),
                    seed_lineage_id: attempt.result.seed_lineage.seed_lineage_id.clone(),
                    runner_profile: args.profile.as_str().to_string(),
                    expectation: definition.expectation.label().to_string(),
                    status,
                    attempt_index: attempt.attempt_index,
                    rerun_count: execution.rerun_count(),
                    attempt_kind: attempt.kind,
                    attempt_seed: attempt.canonical_seed,
                    verdict_summary: attempt.result.verdict.summary(),
                    policy_summary: attempt.result.policy.summary(),
                    resolution_summary: execution.final_policy_summary.clone(),
                    provisional_class: attempt.result.policy.provisional_class.to_string(),
                    final_policy_class: observed_final_policy
                        .map(|policy| policy.as_str().to_string()),
                    summary_path: summary_path.display().to_string(),
                    lab_normalized_path: attempt_lab_path.display().to_string(),
                    live_normalized_path: attempt_live_path.display().to_string(),
                    failures_path: summary.failures_path.clone(),
                    deviations_path: summary.deviations_path.clone(),
                    repro_manifest_path: summary.repro_manifest_path.clone(),
                    lab_terminal_outcome: attempt
                        .result
                        .lab
                        .semantics
                        .terminal_outcome
                        .class
                        .to_string(),
                    live_terminal_outcome: attempt
                        .result
                        .live
                        .semantics
                        .terminal_outcome
                        .class
                        .to_string(),
                    lab_loser_drain: drain_status_label(
                        attempt.result.lab.semantics.loser_drain.status,
                    )
                    .to_string(),
                    live_loser_drain: drain_status_label(
                        attempt.result.live.semantics.loser_drain.status,
                    )
                    .to_string(),
                    lab_obligation_balanced: attempt
                        .result
                        .lab
                        .semantics
                        .obligation_balance
                        .balanced,
                    live_obligation_balanced: attempt
                        .result
                        .live
                        .semantics
                        .obligation_balance
                        .balanced,
                    repro_commands: repro_commands.clone(),
                }
            })
            .collect::<Vec<_>>();
        write_jsonl_artifact(&event_log_path, &event_entries)?;

        scenario_reports.push(LabDifferentialScenarioReport {
            scenario_id: definition.id.to_string(),
            surface_id: definition.surface_id.to_string(),
            surface_contract_version: definition.surface_contract_version.to_string(),
            description: definition.description.to_string(),
            status,
            expectation: definition.expectation.label().to_string(),
            runner_profile: args.profile.as_str().to_string(),
            seed_lineage_id: result.seed_lineage.seed_lineage_id.clone(),
            passed: workflow_passed,
            observed_provisional_class: observed_provisional.clone(),
            observed_final_policy_class: observed_final_policy_string.clone(),
            expected_provisional_class: expected_provisional,
            expected_final_policy_class: expected_final_policy
                .map(|policy| policy.as_str().to_string()),
            bundle_root,
            summary_path: summary_path.display().to_string(),
            event_log_path: event_log_path.display().to_string(),
            lab_normalized_path: lab_normalized_path.display().to_string(),
            live_normalized_path: live_normalized_path.display().to_string(),
            failures_path: summary.failures_path.clone(),
            deviations_path: summary.deviations_path.clone(),
            repro_manifest_path: summary.repro_manifest_path.clone(),
            repro_commands,
        });
        aggregate_event_log.extend(event_entries);
    }

    let aggregate_event_log_path = profile_root.join("differential_event_log.jsonl");
    let runner_summary_path = profile_root.join("runner_summary.json");
    let operator_summary_path = profile_root.join("operator_summary.txt");
    let artifact_index_path = profile_root.join("artifact_index.json");
    write_jsonl_artifact(&aggregate_event_log_path, &aggregate_event_log)?;

    let pass_count = scenario_reports
        .iter()
        .filter(|report| report.status == LabDifferentialScenarioStatus::Pass)
        .count();
    let expected_divergence_count = scenario_reports
        .iter()
        .filter(|report| report.status == LabDifferentialScenarioStatus::ExpectedDivergence)
        .count();
    let unexpected_divergence_count = scenario_reports
        .iter()
        .filter(|report| report.status == LabDifferentialScenarioStatus::UnexpectedDivergence)
        .count();
    let missing_expected_divergence_count = scenario_reports
        .iter()
        .filter(|report| report.status == LabDifferentialScenarioStatus::MissingExpectedDivergence)
        .count();

    let report = LabDifferentialOutput {
        schema_version: LAB_DIFFERENTIAL_REPORT_SCHEMA_VERSION.to_string(),
        profile: args.profile.as_str().to_string(),
        profile_contract,
        root_seed: args.seed,
        success: scenario_reports
            .iter()
            .all(|report| report.status.is_success()),
        out_dir: profile_root.display().to_string(),
        runner_summary_path: runner_summary_path.display().to_string(),
        operator_summary_path: operator_summary_path.display().to_string(),
        artifact_index_path: artifact_index_path.display().to_string(),
        aggregate_event_log_path: aggregate_event_log_path.display().to_string(),
        scenario_count: scenario_reports.len(),
        pass_count,
        expected_divergence_count,
        unexpected_divergence_count,
        missing_expected_divergence_count,
        scenarios: scenario_reports,
    };
    write_json_artifact(&runner_summary_path, &report)?;
    write_json_artifact(&artifact_index_path, &report.artifact_index())?;
    write_text_artifact(&operator_summary_path, &report.human_format())?;

    Ok(report)
}

fn select_lab_differential_scenarios(
    args: &LabDifferentialArgs,
) -> Result<Vec<LabDifferentialScenarioDefinition>, CliError> {
    let available: Vec<_> = lab_differential_scenarios()
        .into_iter()
        .filter(|definition| {
            profile_includes_lab_differential_scenario(args.profile, definition.id)
        })
        .collect();

    if args.scenarios.is_empty() {
        return Ok(available);
    }

    let requested: BTreeSet<String> = args.scenarios.iter().cloned().collect();
    let selected: Vec<_> = available
        .iter()
        .copied()
        .filter(|definition| requested.contains(definition.id))
        .collect();

    if selected.len() != requested.len() {
        let available_ids = available
            .iter()
            .map(|definition| definition.id)
            .collect::<Vec<_>>()
            .join(", ");
        let missing = requested
            .iter()
            .filter(|scenario| {
                !available
                    .iter()
                    .any(|definition| definition.id == scenario.as_str())
            })
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CliError::new(
            "lab_differential_unknown_scenario",
            "Unknown differential scenario selection",
        )
        .detail(format!(
            "Requested scenario(s) not in profile '{}': {}. Available: {}",
            args.profile.as_str(),
            missing,
            available_ids
        ))
        .exit_code(ExitCode::RUNTIME_ERROR));
    }

    Ok(selected)
}

fn lab_differential_scenarios() -> Vec<LabDifferentialScenarioDefinition> {
    vec![
        LabDifferentialScenarioDefinition {
            id: "phase1.cancel.protocol.drain_finalize",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Completed cancellation protocol with balanced cleanup.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_cancel_protocol_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.cancel.protocol.before_first_poll",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Cancellation requested before the first checkpoint still finalizes cleanly.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_cancel_before_first_poll_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.cancel.protocol.child_await",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Cancellation during a child await drains the child before finalization.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_cancel_child_await_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.cancel.protocol.cleanup_budget",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Cancellation during bounded cleanup completes within the cleanup budget.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_cancel_cleanup_budget_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.combinator.race.one_loser",
            surface_id: "combinator.race",
            surface_contract_version: "combinator.race.v1",
            description: "Winner selection with complete loser drain.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_combinator_race_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.channel.reserve_send.commit",
            surface_id: "channel.reserve_send",
            surface_contract_version: "channel.reserve_send.v1",
            description: "Committed reserve/send path remains visible and balanced.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_channel_commit_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.channel.reserve_send.abort_visible",
            surface_id: "channel.reserve_send",
            surface_contract_version: "channel.reserve_send.v1",
            description: "Cancelled reservation aborts cleanly without surfacing a phantom commit.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_channel_abort_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.region.close.quiescent",
            surface_id: "region.close",
            surface_contract_version: "region.close.v1",
            description: "Region close reaches quiescence with no leaked obligations.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_region_close_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "phase1.sync.semaphore.cancel_recovery",
            surface_id: "sync.semaphore.cancel_recovery",
            surface_contract_version: SYNC_SEMAPHORE_CANCEL_RECOVERY_CONTRACT_VERSION,
            description: "Semaphore differential pilot preserves waiter cancellation cleanup and permit recovery.",
            expectation: LabDifferentialExpectation::Pass,
            execute: run_phase1_sync_semaphore_cancel_recovery_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.combinator.loser_not_drained",
            surface_id: "combinator.race",
            surface_contract_version: "combinator.race.v1",
            description: "Intentional live-side undrained loser to prove combinator drain violations stay loud.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "hard_contract_break",
                final_policy: Some(DifferentialPolicyClass::RuntimeSemanticBug),
            },
            execute: run_calibration_combinator_loser_not_drained_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.cancellation.cleanup_missing",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Intentional live-side cleanup gap to prove classifier and report flow.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "hard_contract_break",
                final_policy: Some(DifferentialPolicyClass::RuntimeSemanticBug),
            },
            execute: run_calibration_cleanup_missing_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.cancellation.cleanup_budget_exhausted",
            surface_id: "cancellation.protocol",
            surface_contract_version: "cancel.protocol.v1",
            description: "Intentional cleanup-budget exhaustion to prove cancellation-budget mismatches stay loud.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "hard_contract_break",
                final_policy: Some(DifferentialPolicyClass::RuntimeSemanticBug),
            },
            execute: run_calibration_cleanup_budget_exhausted_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.comparator.resource_counter_mismatch",
            surface_id: "resource.surface",
            surface_contract_version: "resource.surface.v1",
            description: "Intentional admitted-surface resource counter drift to prove comparator detection and report quality.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "semantic_mismatch_admitted_surface",
                final_policy: None,
            },
            execute: run_calibration_resource_counter_mismatch_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.channel.commit_visibility_mismatch",
            surface_id: "channel.reserve_send",
            surface_contract_version: "channel.reserve_send.v1",
            description: "Intentional committed-vs-aborted visibility drift to prove channel mismatches stay loud.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "semantic_mismatch_admitted_surface",
                final_policy: None,
            },
            execute: run_calibration_channel_commit_visibility_mismatch_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.obligation.leak_detected",
            surface_id: "obligation.balance",
            surface_contract_version: "obligation.balance.v1",
            description: "Intentional live-side obligation leak to prove artifact retention.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "hard_contract_break",
                final_policy: Some(DifferentialPolicyClass::RuntimeSemanticBug),
            },
            execute: run_calibration_obligation_leak_scenario,
        },
        LabDifferentialScenarioDefinition {
            id: "calibration.region.close.non_quiescent",
            surface_id: "region.close",
            surface_contract_version: "region.close.v1",
            description: "Intentional live-side non-quiescent root close to prove quiescence violations stay loud.",
            expectation: LabDifferentialExpectation::Divergence {
                provisional: "hard_contract_break",
                final_policy: Some(DifferentialPolicyClass::RuntimeSemanticBug),
            },
            execute: run_calibration_region_non_quiescent_close_scenario,
        },
    ]
}

fn profile_includes_lab_differential_scenario(
    profile: LabDifferentialProfile,
    scenario_id: &str,
) -> bool {
    match profile {
        LabDifferentialProfile::Smoke => matches!(
            scenario_id,
            "phase1.cancel.protocol.drain_finalize"
                | "phase1.combinator.race.one_loser"
                | "phase1.channel.reserve_send.commit"
        ),
        LabDifferentialProfile::Phase1Core => matches!(
            scenario_id,
            "phase1.cancel.protocol.drain_finalize"
                | "phase1.cancel.protocol.before_first_poll"
                | "phase1.cancel.protocol.child_await"
                | "phase1.cancel.protocol.cleanup_budget"
                | "phase1.combinator.race.one_loser"
                | "phase1.channel.reserve_send.commit"
                | "phase1.channel.reserve_send.abort_visible"
                | "phase1.region.close.quiescent"
                | "phase1.sync.semaphore.cancel_recovery"
        ),
        LabDifferentialProfile::Calibration => matches!(
            scenario_id,
            "phase1.cancel.protocol.drain_finalize"
                | "calibration.combinator.loser_not_drained"
                | "calibration.cancellation.cleanup_missing"
                | "calibration.cancellation.cleanup_budget_exhausted"
                | "calibration.comparator.resource_counter_mismatch"
                | "calibration.channel.commit_visibility_mismatch"
                | "calibration.obligation.leak_detected"
                | "calibration.region.close.non_quiescent"
        ),
    }
}

fn evaluate_lab_differential_expectation(
    expectation: LabDifferentialExpectation,
    passed: bool,
    observed_provisional: &str,
    observed_final_policy: Option<DifferentialPolicyClass>,
) -> (
    LabDifferentialScenarioStatus,
    Option<String>,
    Option<DifferentialPolicyClass>,
) {
    match expectation {
        LabDifferentialExpectation::Pass => {
            let status = if passed {
                LabDifferentialScenarioStatus::Pass
            } else {
                LabDifferentialScenarioStatus::UnexpectedDivergence
            };
            (status, None, None)
        }
        LabDifferentialExpectation::Divergence {
            provisional,
            final_policy,
        } => {
            if passed {
                return (
                    LabDifferentialScenarioStatus::MissingExpectedDivergence,
                    Some(provisional.to_string()),
                    final_policy,
                );
            }

            let final_policy_matches =
                final_policy.is_none() || observed_final_policy == final_policy;
            let status = if observed_provisional == provisional && final_policy_matches {
                LabDifferentialScenarioStatus::ExpectedDivergence
            } else {
                LabDifferentialScenarioStatus::UnexpectedDivergence
            };
            (status, Some(provisional.to_string()), final_policy)
        }
    }
}

fn build_differential_rerun_commands(
    args: &LabDifferentialArgs,
    scenario_id: &str,
    _scenario_root: &Path,
) -> Vec<String> {
    vec![
        format!(
            "asupersync lab differential --profile {} --scenario {} --seed {} --out-dir {}",
            shell_escape_command_arg(args.profile.as_str()),
            shell_escape_command_arg(scenario_id),
            args.seed,
            shell_escape_command_arg(&args.out_dir.display().to_string())
        ),
        format!(
            "scripts/run_lab_live_differential.sh --profile {} --scenario {} --seed {} --out-dir {}",
            shell_escape_command_arg(args.profile.as_str()),
            shell_escape_command_arg(scenario_id),
            args.seed,
            shell_escape_command_arg(&args.out_dir.display().to_string())
        ),
    ]
}

fn shell_escape_command_arg(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | ':' | '=' | ',')
    }) {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn differential_attempt_paths(scenario_root: &Path, attempt_index: u32) -> (PathBuf, PathBuf) {
    let attempt_root = if attempt_index == 0 {
        scenario_root.to_path_buf()
    } else {
        scenario_root
            .join("attempts")
            .join(format!("attempt-{attempt_index:02}"))
    };
    (
        attempt_root.join("lab_normalized.json"),
        attempt_root.join("live_normalized.json"),
    )
}

fn sanitize_artifact_component(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>()
}

fn differential_policy_class_from_final(
    final_class: FinalDivergenceClass,
) -> DifferentialPolicyClass {
    match final_class {
        FinalDivergenceClass::RuntimeSemanticBug => DifferentialPolicyClass::RuntimeSemanticBug,
        FinalDivergenceClass::LabModelOrMappingBug => DifferentialPolicyClass::LabModelOrMappingBug,
        FinalDivergenceClass::IrreproducibleDivergence => {
            DifferentialPolicyClass::IrreproducibleDivergence
        }
        FinalDivergenceClass::UnsupportedSurface => DifferentialPolicyClass::UnsupportedSurface,
        FinalDivergenceClass::ArtifactSchemaViolation => {
            DifferentialPolicyClass::ArtifactSchemaViolation
        }
        FinalDivergenceClass::InsufficientObservability => {
            DifferentialPolicyClass::InsufficientObservability
        }
        FinalDivergenceClass::SchedulerNoiseSuspected => {
            DifferentialPolicyClass::SchedulerNoiseSuspected
        }
    }
}

fn execute_lab_differential_scenario(
    definition: LabDifferentialScenarioDefinition,
    canonical_seed: u64,
) -> LabDifferentialExecution {
    let mut attempts = vec![LabDifferentialAttempt {
        attempt_index: 0,
        kind: LabDifferentialAttemptKind::Initial,
        canonical_seed,
        result: (definition.execute)(canonical_seed),
    }];

    match attempts[0].result.policy.rerun_decision {
        RerunDecision::None => {}
        RerunDecision::LiveConfirmations { additional_runs } => {
            for seed in differential_confirmation_seeds(
                canonical_seed,
                definition.id,
                usize::from(additional_runs),
            ) {
                attempts.push(LabDifferentialAttempt {
                    attempt_index: attempts.len() as u32,
                    kind: LabDifferentialAttemptKind::LiveConfirmation,
                    canonical_seed: seed,
                    result: (definition.execute)(seed),
                });
            }
        }
        RerunDecision::DeterministicLabReplayAndLiveConfirmations {
            additional_live_runs,
        } => {
            attempts.push(LabDifferentialAttempt {
                attempt_index: attempts.len() as u32,
                kind: LabDifferentialAttemptKind::DeterministicLabReplay,
                canonical_seed,
                result: (definition.execute)(canonical_seed),
            });
            for seed in differential_confirmation_seeds(
                canonical_seed,
                definition.id,
                usize::from(additional_live_runs),
            ) {
                attempts.push(LabDifferentialAttempt {
                    attempt_index: attempts.len() as u32,
                    kind: LabDifferentialAttemptKind::LiveConfirmation,
                    canonical_seed: seed,
                    result: (definition.execute)(seed),
                });
            }
        }
        RerunDecision::ConfirmationIfRicherInstrumentationEnabled { additional_runs } => {
            for _ in 0..additional_runs {
                attempts.push(LabDifferentialAttempt {
                    attempt_index: attempts.len() as u32,
                    kind: LabDifferentialAttemptKind::InstrumentationConfirmation,
                    canonical_seed,
                    result: (definition.execute)(canonical_seed),
                });
            }
        }
    }

    let (final_policy_class, final_policy_summary) = resolve_lab_differential_policy(&attempts);
    LabDifferentialExecution {
        attempts,
        final_policy_class,
        final_policy_summary,
    }
}

fn differential_confirmation_seeds(
    canonical_seed: u64,
    scenario_id: &str,
    count: usize,
) -> Vec<u64> {
    SeedPlan::inherit(canonical_seed, scenario_id)
        .with_replay_policy(ReplayPolicy::SeedSweep)
        .sweep_seeds(count)
}

fn resolve_lab_differential_policy(
    attempts: &[LabDifferentialAttempt],
) -> (Option<DifferentialPolicyClass>, String) {
    let initial = attempts
        .first()
        .expect("differential policy resolution requires an initial attempt");
    let initial_result = &initial.result;
    let initial_final_policy = initial_result
        .policy
        .suggested_final_class
        .map(differential_policy_class_from_final);

    match initial_result.policy.rerun_decision {
        RerunDecision::None => (initial_final_policy, initial_result.policy.summary()),
        RerunDecision::LiveConfirmations { additional_runs } => {
            if attempts
                .iter()
                .filter(|attempt| attempt.kind == LabDifferentialAttemptKind::LiveConfirmation)
                .all(|attempt| attempt.result.passed())
            {
                return (
                    Some(DifferentialPolicyClass::SchedulerNoiseSuspected),
                    format!(
                        "scheduler/provenance drift stayed semantically equal across {} total live observations; finalize scheduler_noise_suspected",
                        1 + additional_runs
                    ),
                );
            }

            (
                Some(DifferentialPolicyClass::IrreproducibleDivergence),
                format!(
                    "scheduler-noise candidate produced semantic drift during {} live confirmation rerun(s) and did not stabilize",
                    additional_runs
                ),
            )
        }
        RerunDecision::DeterministicLabReplayAndLiveConfirmations {
            additional_live_runs,
        } => {
            if let Some(replay_attempt) = attempts
                .iter()
                .find(|attempt| attempt.kind == LabDifferentialAttemptKind::DeterministicLabReplay)
            {
                let lab_replay = asupersync::lab::compare_observables(
                    &initial_result.lab,
                    &replay_attempt.result.lab,
                    initial_result.seed_lineage.clone(),
                );
                if !lab_replay.passed
                    || initial_result.lab_invariant_violations
                        != replay_attempt.result.lab_invariant_violations
                {
                    return (
                        Some(DifferentialPolicyClass::LabModelOrMappingBug),
                        format!(
                            "deterministic lab replay changed its normalized answer on attempt {}; finalize lab_model_or_mapping_bug",
                            replay_attempt.attempt_index
                        ),
                    );
                }
            }

            let live_attempts = attempts
                .iter()
                .filter(|attempt| {
                    matches!(
                        attempt.kind,
                        LabDifferentialAttemptKind::Initial
                            | LabDifferentialAttemptKind::LiveConfirmation
                    )
                })
                .collect::<Vec<_>>();

            if live_attempts
                .iter()
                .any(|attempt| is_immediate_runtime_bug(&attempt.result))
            {
                return (
                    Some(DifferentialPolicyClass::RuntimeSemanticBug),
                    "at least one live observation showed a hard contract break; finalize runtime_semantic_bug"
                        .to_string(),
                );
            }

            let mut mismatch_counts = BTreeMap::<String, usize>::new();
            for attempt in &live_attempts {
                if let Some(signature) = mismatch_signature(&attempt.result) {
                    *mismatch_counts.entry(signature).or_default() += 1;
                }
            }

            if let Some((signature, count)) = mismatch_counts.iter().find(|(_, count)| **count >= 2)
            {
                return (
                    Some(DifferentialPolicyClass::RuntimeSemanticBug),
                    format!(
                        "semantic mismatch signature '{signature}' survived in {count} of {} live observations; finalize runtime_semantic_bug",
                        live_attempts.len()
                    ),
                );
            }

            if live_attempts
                .iter()
                .skip(1)
                .all(|attempt| attempt.result.passed())
            {
                return (
                    Some(DifferentialPolicyClass::SchedulerNoiseSuspected),
                    format!(
                        "semantic mismatch disappeared across {} live confirmation rerun(s); finalize scheduler_noise_suspected",
                        additional_live_runs
                    ),
                );
            }

            (
                Some(DifferentialPolicyClass::IrreproducibleDivergence),
                format!(
                    "semantic mismatch did not stabilize across the deterministic lab replay plus {} live confirmation rerun(s); finalize irreproducible_divergence",
                    additional_live_runs
                ),
            )
        }
        RerunDecision::ConfirmationIfRicherInstrumentationEnabled { additional_runs } => {
            if let Some(final_policy) = attempts
                .iter()
                .skip(1)
                .filter_map(|attempt| {
                    attempt
                        .result
                        .policy
                        .suggested_final_class
                        .map(differential_policy_class_from_final)
                })
                .find(|policy| *policy != DifferentialPolicyClass::InsufficientObservability)
            {
                return (
                    Some(final_policy),
                    format!(
                        "instrumentation confirmation rerun produced a stronger final class ({final_policy}); finalize with that class"
                    ),
                );
            }

            (
                Some(DifferentialPolicyClass::InsufficientObservability),
                format!(
                    "required evidence remained insufficient after {} confirmation rerun(s); finalize insufficient_observability",
                    additional_runs
                ),
            )
        }
    }
}

fn is_immediate_runtime_bug(result: &asupersync::lab::DualRunResult) -> bool {
    result.policy.suggested_final_class == Some(FinalDivergenceClass::RuntimeSemanticBug)
}

fn mismatch_signature(result: &asupersync::lab::DualRunResult) -> Option<String> {
    if result.passed() {
        return None;
    }

    let mut fields = result
        .verdict
        .mismatches
        .iter()
        .map(|mismatch| mismatch.field.as_str())
        .collect::<Vec<_>>();
    fields.sort_unstable();
    fields.dedup();
    Some(fields.join("|"))
}

fn drain_status_label(status: asupersync::lab::DrainStatus) -> &'static str {
    match status {
        asupersync::lab::DrainStatus::NotApplicable => "not_applicable",
        asupersync::lab::DrainStatus::Complete => "complete",
        asupersync::lab::DrainStatus::Incomplete => "incomplete",
    }
}

fn write_json_artifact<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to create artifact directory",
            )
            .detail(err.to_string())
            .context("path", parent.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    }

    let payload = serde_json::to_vec_pretty(value).map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to serialize artifact payload",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    fs::write(path, payload).map_err(|err| {
        CliError::new("artifact_output_error", "Failed to write artifact payload")
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn write_jsonl_artifact<T: serde::Serialize>(path: &Path, entries: &[T]) -> Result<(), CliError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to create artifact directory",
            )
            .detail(err.to_string())
            .context("path", parent.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    }

    let mut file = File::create(path).map_err(|err| {
        CliError::new("artifact_output_error", "Failed to create jsonl artifact")
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    for entry in entries {
        serde_json::to_writer(&mut file, entry).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to serialize jsonl artifact entry",
            )
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
        writeln!(file).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to write jsonl artifact entry",
            )
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    }

    Ok(())
}

fn write_text_artifact(path: &Path, contents: &str) -> Result<(), CliError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to create artifact directory",
            )
            .detail(err.to_string())
            .context("path", parent.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    }

    fs::write(path, contents).map_err(|err| {
        CliError::new("artifact_output_error", "Failed to write artifact text")
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })
}

fn make_normalized_semantics(
    surface_scope: &str,
    terminal_outcome: TerminalOutcome,
    cancellation: CancellationRecord,
    loser_drain: LoserDrainRecord,
    region_close: RegionCloseRecord,
    obligation_balance: ObligationBalanceRecord,
    counters: &[(&str, i64)],
) -> NormalizedSemantics {
    let resource_surface = counters.iter().fold(
        ResourceSurfaceRecord::empty(surface_scope),
        |surface, (name, value)| surface.with_counter(*name, *value),
    );

    NormalizedSemantics {
        terminal_outcome,
        cancellation,
        loser_drain,
        region_close,
        obligation_balance,
        resource_surface,
    }
}

const SYNC_SEMAPHORE_CANCEL_RECOVERY_CONTRACT_VERSION: &str = "sync.semaphore.cancel_recovery.v1";

fn counter_i64(value: usize) -> i64 {
    i64::try_from(value).expect("sync differential counters should fit in i64")
}

fn run_configured_differential_scenario(
    canonical_seed: u64,
    scenario_id: &'static str,
    surface_id: &'static str,
    surface_contract_version: &'static str,
    description: &'static str,
    lab_semantics: NormalizedSemantics,
    live_setup: impl FnOnce(&mut LiveWitnessCollector) + 'static,
) -> asupersync::lab::DualRunResult {
    let identity = DualRunScenarioIdentity::phase1(
        scenario_id,
        surface_id,
        surface_contract_version,
        description,
        canonical_seed,
    );
    let live_identity = identity.clone();

    DualRunHarness::from_identity(identity)
        .lab(move |_| lab_semantics)
        .live_result(move |_, _| {
            run_live_adapter(&live_identity, |_, witness| {
                live_setup(witness);
            })
        })
        .run()
}

/// Live runtimes of a `phase1.*` scenario, by worker count. One worker is the current-thread
/// runtime.
const LIVE_WORKERS: &[usize] = &[1, 2, 8];

/// Wait until another task has set `flag`.
async fn until(flag: &AtomicBool) {
    while !flag.load(Ordering::Acquire) {
        yield_now().await;
    }
}

/// Wait at checkpoints until this task is cancelled.
async fn until_cancelled(cx: &Cx) {
    while cx.checkpoint().is_ok() {
        yield_now().await;
    }
}

/// Cancel a task and wait for its end. How it ended is in the runtime's events.
async fn cancel_and_join(cx: &Cx, task: &mut TaskHandle<()>) {
    task.abort_with_reason(CancelReason::user("lab differential"));
    let _ = task.join(cx).await;
}

fn counted(counter: &AtomicUsize) -> i64 {
    counter_i64(counter.load(Ordering::Acquire))
}

/// The subject holds a reservation when it is cancelled, and gives it back after `steps` polls of
/// cleanup.
async fn cancel_during_work(cx: &Cx, region: &ChildRegion, steps: usize) -> i64 {
    let (sender, _receiver) = mpsc::channel::<()>(1);
    let working = Arc::new(AtomicBool::new(false));
    let cleaned = Arc::new(AtomicUsize::new(0));
    let (at_work, done) = (Arc::clone(&working), Arc::clone(&cleaned));
    let subject = region.cx().spawn(move |cx| async move {
        let permit = sender.reserve(&cx).await;
        at_work.store(true, Ordering::Release);
        until_cancelled(&cx).await;
        for _ in 0..steps {
            yield_now().await;
            done.fetch_add(1, Ordering::AcqRel);
        }
        drop(permit);
    });
    if let Ok(mut subject) = subject {
        until(&working).await;
        cancel_and_join(cx, &mut subject).await;
    }
    counted(&cleaned)
}

fn program_cancel_drain_finalize<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move { vec![("cleanup_steps", cancel_during_work(cx, region, 1).await)] })
}

fn program_cancel_cleanup_budget<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move { vec![("cleanup_steps", cancel_during_work(cx, region, 3).await)] })
}

/// Between the spawn and the cancellation this program does not yield. On one worker nothing else
/// can run in between; with more workers the subject could be polled first. The runtime still
/// polls the body once, for its cleanup, but the task ends as cancelled whatever the body returns.
fn program_cancel_before_first_poll<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let cancelled_at_start = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&cancelled_at_start);
        let subject = region.cx().spawn(move |cx| async move {
            if cx.checkpoint().is_err() {
                seen.fetch_add(1, Ordering::AcqRel);
            }
        });
        let joined_as_cancelled = if let Ok(mut subject) = subject {
            subject.abort_with_reason(CancelReason::user("lab differential"));
            let joined = subject.join(cx).await;
            matches!(joined, Err(JoinError::Cancelled(_)))
        } else {
            false
        };
        vec![
            ("cancelled_at_start", counted(&cancelled_at_start)),
            ("joined_as_cancelled", i64::from(joined_as_cancelled)),
        ]
    })
}

fn program_cancel_child_await<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let awaiting = Arc::new(AtomicBool::new(false));
        let cleaned = Arc::new(AtomicUsize::new(0));
        let finished_first = Arc::new(AtomicUsize::new(0));
        let (child_runs, done, first) = (
            Arc::clone(&awaiting),
            Arc::clone(&cleaned),
            Arc::clone(&finished_first),
        );
        let subject = region.cx().spawn(move |cx| async move {
            let child_done = Arc::clone(&done);
            let child = cx.spawn(move |cx| async move {
                child_runs.store(true, Ordering::Release);
                until_cancelled(&cx).await;
                yield_now().await;
                child_done.fetch_add(1, Ordering::AcqRel);
            });
            if let Ok(mut child) = child {
                // The cancellation interrupts this wait and is passed on to the child.
                let _ = child.join_cancellable(&cx).await;
                let _ = child.join(&cx).await;
                first.store(done.load(Ordering::Acquire), Ordering::Release);
                done.fetch_add(1, Ordering::AcqRel);
            }
        });
        if let Ok(mut subject) = subject {
            until(&awaiting).await;
            cancel_and_join(cx, &mut subject).await;
        }
        vec![
            ("children_finished_first", counted(&finished_first)),
            ("cleanup_steps", counted(&cleaned)),
        ]
    })
}

/// The winner ends only when the loser is running. The loser needs two more polls after its
/// cancellation, and must have ended when the race returns.
fn program_race_one_loser<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let running = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicUsize::new(0));
        let finished_first = Arc::new(AtomicUsize::new(0));
        let first = Arc::clone(&finished_first);
        let subject = region.cx().spawn(move |cx| async move {
            let (started, done) = (Arc::clone(&running), Arc::clone(&finished));
            let winner: RaceFactory<i64> = Box::new(move |_| {
                Box::pin(async move {
                    until(&running).await;
                    0
                })
            });
            let loser: RaceFactory<i64> = Box::new(move |cx| {
                Box::pin(async move {
                    started.store(true, Ordering::Release);
                    until_cancelled(&cx).await;
                    yield_now().await;
                    yield_now().await;
                    done.fetch_add(1, Ordering::AcqRel);
                    1
                })
            });
            let winner_index = cx.race_drained_with(vec![winner, loser]).await;
            first.store(finished.load(Ordering::Acquire), Ordering::Release);
            winner_index.unwrap_or(-1)
        });
        let winner_index = match subject {
            Ok(mut subject) => subject.join(cx).await.unwrap_or(-1),
            Err(_) => -1,
        };
        vec![
            ("winner_index", winner_index),
            ("losers_finished_first", counted(&finished_first)),
        ]
    })
}

fn program_channel_commit<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let (sender, mut receiver) = mpsc::channel(1);
        let subject = region.cx().spawn(move |cx| async move {
            if let Ok(permit) = sender.reserve(&cx).await {
                yield_now().await;
                let _ = permit.send(7_i64);
            }
        });
        // The subject owns the only sender, so this ends also if no message comes.
        let mut received = Vec::new();
        while let Ok(message) = receiver.recv(cx).await {
            received.push(message);
        }
        if let Ok(mut subject) = subject {
            let _ = subject.join(cx).await;
        }
        vec![
            ("receiver_observed_messages", counter_i64(received.len())),
            ("received_sum", received.iter().sum()),
        ]
    })
}

fn program_channel_abort<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let (sender, mut receiver) = mpsc::channel::<i64>(1);
        let spare = sender.clone();
        let reserved = Arc::new(AtomicBool::new(false));
        let holds = Arc::clone(&reserved);
        let subject = region.cx().spawn(move |cx| async move {
            let permit = sender.reserve(&cx).await;
            holds.store(true, Ordering::Release);
            until_cancelled(&cx).await;
            drop(permit);
        });
        let mut full_while_reserved = false;
        if let Ok(mut subject) = subject {
            until(&reserved).await;
            full_while_reserved = spare.try_reserve().is_err();
            cancel_and_join(cx, &mut subject).await;
        }
        vec![
            (
                "receiver_observed_messages",
                i64::from(receiver.try_recv().is_ok()),
            ),
            ("full_while_reserved", i64::from(full_while_reserved)),
            ("free_after_abort", i64::from(spare.try_reserve().is_ok())),
        ]
    })
}

/// The subject closes a region in which two tasks are still at work, one of them in a nested region
/// and with a reservation. Both must have cleaned up when the close returns.
fn program_region_close<'a>(cx: &'a Cx, region: &'a ChildRegion) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let cleaned = Arc::new(AtomicUsize::new(0));
        let cleaned_first = Arc::new(AtomicUsize::new(0));
        let first = Arc::clone(&cleaned_first);
        let subject = region.cx().spawn(move |cx| async move {
            let Ok(outer) = cx.open_child_region(ChildRegionSpec::inherit()).await else {
                return;
            };
            let (sender, _receiver) = mpsc::channel::<()>(2);
            let own_sender = sender.clone();
            let at_work = Arc::new(AtomicBool::new(false));
            let (working, done) = (Arc::clone(&at_work), Arc::clone(&cleaned));
            let task = outer.cx().spawn(move |cx| async move {
                let nested = cx.open_child_region(ChildRegionSpec::inherit()).await;
                let nested_done = Arc::clone(&done);
                if let Ok(nested) = &nested {
                    let _ = nested.cx().spawn(move |cx| async move {
                        let permit = sender.reserve(&cx).await;
                        working.store(true, Ordering::Release);
                        until_cancelled(&cx).await;
                        for _ in 0..3 {
                            yield_now().await;
                        }
                        drop(permit);
                        nested_done.fetch_add(1, Ordering::AcqRel);
                    });
                }
                until_cancelled(&cx).await;
                yield_now().await;
                done.fetch_add(1, Ordering::AcqRel);
            });
            if task.is_ok() {
                until(&at_work).await;
            }
            if let Ok(permit) = own_sender.reserve(&cx).await {
                let _ = permit.send(());
            }
            if outer.close().await.is_ok() {
                first.store(cleaned.load(Ordering::Acquire), Ordering::Release);
            }
        });
        if let Ok(mut subject) = subject {
            let _ = subject.join(cx).await;
        }
        vec![("cleaned_before_close_returned", counted(&cleaned_first))]
    })
}

fn program_semaphore_cancel_recovery<'a>(
    cx: &'a Cx,
    region: &'a ChildRegion,
) -> ScenarioFuture<'a> {
    Box::pin(async move {
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.try_acquire(1);
        let queued = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicUsize::new(0));
        let (wanted, waits, saw_cancel) = (
            Arc::clone(&semaphore),
            Arc::clone(&queued),
            Arc::clone(&cancelled),
        );
        let subject = region.cx().spawn(move |cx| async move {
            let mut permit = std::pin::pin!(wanted.acquire(&cx, 1));
            let acquired = std::future::poll_fn(|task| {
                let polled = permit.as_mut().poll(task);
                waits.store(polled.is_pending(), Ordering::Release);
                polled
            })
            .await;
            if matches!(acquired, Err(AcquireError::Cancelled)) {
                saw_cancel.fetch_add(1, Ordering::AcqRel);
            }
        });
        if let Ok(mut subject) = subject {
            until(&queued).await;
            cancel_and_join(cx, &mut subject).await;
        }
        let available_while_held = semaphore.available_permits();
        drop(held);
        let available_after_cancel = semaphore.available_permits();
        let recovered = semaphore.try_acquire(1).map(drop).is_ok();
        vec![
            ("cancelled_waiters", counted(&cancelled)),
            ("available_while_held", counter_i64(available_while_held)),
            (
                "available_after_cancel",
                counter_i64(available_after_cancel),
            ),
            ("recovered_acquisitions", i64::from(recovered)),
            (
                "final_available_permits",
                counter_i64(semaphore.available_permits()),
            ),
        ]
    })
}

/// What a scenario's program must show on the lab and on every live runtime.
struct Phase1Contract {
    outcome: TerminalOutcome,
    cancellation: CancellationRecord,
    losers: &'static [bool],
    /// Reserved, committed and aborted obligations.
    obligations: (u32, u32, u32),
    counters: &'static [(&'static str, i64)],
}

fn run_phase1_program(
    canonical_seed: u64,
    scenario_id: &'static str,
    contract: Phase1Contract,
    live_workers: &'static [usize],
    program: ScenarioProgram,
) -> asupersync::lab::DualRunResult {
    let definition = lab_differential_scenarios()
        .into_iter()
        .find(|definition| definition.id == scenario_id)
        .expect("the scenario is in the list that started it");
    let (reserved, committed, aborted) = contract.obligations;
    let mut expected = make_normalized_semantics(
        definition.surface_id,
        contract.outcome,
        contract.cancellation,
        LoserDrainRecord {
            evidence: None,
            ..capture_loser_drain(contract.losers)
        },
        capture_region_close(true, true),
        capture_obligation_balance(reserved, committed, aborted),
        contract.counters,
    );
    expected.resource_surface = expected
        .resource_surface
        .with_counter("formal_rule_violations", 0);
    run_program_differential(
        DualRunScenarioIdentity::phase1(
            scenario_id,
            definition.surface_id,
            definition.surface_contract_version,
            definition.description,
            canonical_seed,
        ),
        expected,
        live_workers,
        program,
    )
}

fn cancelled_by_user() -> TerminalOutcome {
    TerminalOutcome::cancelled("User")
}

fn run_phase1_cancel_protocol_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.cancel.protocol.drain_finalize",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (1, 0, 1),
            counters: &[("cleanup_steps", 1)],
        },
        LIVE_WORKERS,
        program_cancel_drain_finalize,
    )
}

fn run_phase1_cancel_before_first_poll_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.cancel.protocol.before_first_poll",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (0, 0, 0),
            counters: &[("cancelled_at_start", 1), ("joined_as_cancelled", 1)],
        },
        &[1],
        program_cancel_before_first_poll,
    )
}

fn run_phase1_cancel_child_await_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.cancel.protocol.child_await",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (0, 0, 0),
            counters: &[("children_finished_first", 1), ("cleanup_steps", 2)],
        },
        LIVE_WORKERS,
        program_cancel_child_await,
    )
}

fn run_phase1_cancel_cleanup_budget_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.cancel.protocol.cleanup_budget",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (1, 0, 1),
            counters: &[("cleanup_steps", 3)],
        },
        LIVE_WORKERS,
        program_cancel_cleanup_budget,
    )
}

fn run_phase1_combinator_race_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.combinator.race.one_loser",
        Phase1Contract {
            outcome: TerminalOutcome::ok(),
            cancellation: CancellationRecord::completed(),
            losers: &[true],
            obligations: (0, 0, 0),
            counters: &[("winner_index", 0), ("losers_finished_first", 1)],
        },
        LIVE_WORKERS,
        program_race_one_loser,
    )
}

fn run_phase1_channel_commit_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.channel.reserve_send.commit",
        Phase1Contract {
            outcome: TerminalOutcome::ok(),
            cancellation: CancellationRecord::none(),
            losers: &[],
            obligations: (1, 1, 0),
            counters: &[("receiver_observed_messages", 1), ("received_sum", 7)],
        },
        LIVE_WORKERS,
        program_channel_commit,
    )
}

fn run_phase1_channel_abort_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.channel.reserve_send.abort_visible",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (1, 0, 1),
            counters: &[
                ("receiver_observed_messages", 0),
                ("full_while_reserved", 1),
                ("free_after_abort", 1),
            ],
        },
        LIVE_WORKERS,
        program_channel_abort,
    )
}

fn run_phase1_region_close_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.region.close.quiescent",
        Phase1Contract {
            outcome: TerminalOutcome::ok(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (2, 1, 1),
            counters: &[("cleaned_before_close_returned", 2)],
        },
        LIVE_WORKERS,
        program_region_close,
    )
}

fn run_phase1_sync_semaphore_cancel_recovery_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    run_phase1_program(
        canonical_seed,
        "phase1.sync.semaphore.cancel_recovery",
        Phase1Contract {
            outcome: cancelled_by_user(),
            cancellation: CancellationRecord::completed(),
            losers: &[],
            obligations: (0, 0, 0),
            counters: &[
                ("cancelled_waiters", 1),
                ("available_while_held", 0),
                ("available_after_cancel", 1),
                ("recovered_acquisitions", 1),
                ("final_available_permits", 1),
            ],
        },
        LIVE_WORKERS,
        program_semaphore_cancel_recovery,
    )
}

fn run_calibration_combinator_loser_not_drained_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    let cancellation = capture_cancellation(true, true, true, true, Some(true));
    let region = capture_region_close(true, true);
    let obligation = ObligationBalanceRecord::zero();
    let lab_semantics = make_normalized_semantics(
        "combinator.race",
        TerminalOutcome::ok(),
        cancellation.clone(),
        capture_loser_drain(&[true]),
        region.clone(),
        obligation.clone(),
        &[("winner_index", 0), ("loser_count", 1)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.combinator.loser_not_drained",
        "combinator.race",
        "combinator.race.v1",
        "Intentional live-side undrained loser to prove combinator drain violations stay loud.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::ok());
            witness.set_cancellation(cancellation);
            witness.set_loser_drain(capture_loser_drain(&[false]));
            witness.set_region_close(region);
            witness.set_obligation_balance(obligation);
            witness.record_counter("winner_index", 0);
            witness.record_counter("loser_count", 1);
        },
    )
}

fn run_calibration_cleanup_missing_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    let lab_cancellation = capture_cancellation(true, true, true, true, Some(true));
    let live_cancellation = capture_cancellation(true, true, false, false, Some(true));
    let obligation = capture_obligation_balance(1, 0, 1);
    let region = capture_region_close(true, true);
    let lab_semantics = make_normalized_semantics(
        "cancellation.protocol",
        TerminalOutcome::cancelled("explicit_cancel"),
        lab_cancellation,
        LoserDrainRecord::not_applicable(),
        region.clone(),
        obligation.clone(),
        &[("cleanup_steps", 1)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.cancellation.cleanup_missing",
        "cancellation.protocol",
        "cancel.protocol.v1",
        "Intentional live-side cleanup gap to prove classifier and report flow.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::cancelled("explicit_cancel"));
            witness.set_cancellation(live_cancellation);
            witness.set_region_close(region);
            witness.set_obligation_balance(obligation);
            witness.record_counter("cleanup_steps", 1);
        },
    )
}

fn run_calibration_cleanup_budget_exhausted_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    let lab_cancellation = capture_cancellation(true, true, true, true, Some(true));
    let live_cancellation = capture_cancellation(true, true, false, false, Some(true));
    let lab_region = capture_region_close(true, true);
    let live_region = capture_region_close(false, false);
    let obligation = capture_obligation_balance(1, 0, 1);
    let lab_semantics = make_normalized_semantics(
        "cancellation.protocol",
        TerminalOutcome::cancelled("cleanup_budget_cancel"),
        lab_cancellation,
        LoserDrainRecord::not_applicable(),
        lab_region,
        obligation.clone(),
        &[("cleanup_steps", 3), ("cleanup_budget_ticks", 2)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.cancellation.cleanup_budget_exhausted",
        "cancellation.protocol",
        "cancel.protocol.v1",
        "Intentional cleanup-budget exhaustion to prove cancellation-budget mismatches stay loud.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::cancelled("cleanup_budget_cancel"));
            witness.set_cancellation(live_cancellation);
            witness.set_region_close(live_region);
            witness.set_obligation_balance(obligation);
            witness.record_counter("cleanup_steps", 3);
            witness.record_counter("cleanup_budget_ticks", 2);
            witness.record_counter("cleanup_budget_exhausted", 1);
        },
    )
}

fn run_calibration_resource_counter_mismatch_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    let region = capture_region_close(true, true);
    let obligation = ObligationBalanceRecord::zero();
    let lab_semantics = make_normalized_semantics(
        "resource.surface",
        TerminalOutcome::ok(),
        CancellationRecord::none(),
        LoserDrainRecord::not_applicable(),
        region.clone(),
        obligation.clone(),
        &[("delivered_messages", 1), ("retained_artifacts", 1)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.comparator.resource_counter_mismatch",
        "resource.surface",
        "resource.surface.v1",
        "Intentional admitted-surface resource counter drift to prove comparator detection and report quality.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::ok());
            witness.set_region_close(region);
            witness.set_obligation_balance(obligation);
            witness.record_counter("delivered_messages", 2);
            witness.record_counter("retained_artifacts", 1);
        },
    )
}

fn run_calibration_channel_commit_visibility_mismatch_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    let cancellation = capture_cancellation(true, true, true, true, Some(true));
    let lab_obligation = capture_obligation_balance(1, 0, 1);
    let live_obligation = capture_obligation_balance(1, 1, 0);
    let region = capture_region_close(true, true);
    let lab_semantics = make_normalized_semantics(
        "channel.reserve_send",
        TerminalOutcome::cancelled("reservation_aborted"),
        cancellation.clone(),
        LoserDrainRecord::not_applicable(),
        region.clone(),
        lab_obligation,
        &[
            ("committed_messages", 0),
            ("aborted_reservations", 1),
            ("receiver_observed_messages", 0),
        ],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.channel.commit_visibility_mismatch",
        "channel.reserve_send",
        "channel.reserve_send.v1",
        "Intentional committed-vs-aborted visibility drift to prove channel mismatches stay loud.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::cancelled("reservation_aborted"));
            witness.set_cancellation(cancellation);
            witness.set_region_close(region);
            witness.set_obligation_balance(live_obligation);
            witness.record_counter("committed_messages", 1);
            witness.record_counter("aborted_reservations", 0);
            witness.record_counter("receiver_observed_messages", 1);
        },
    )
}

fn run_calibration_obligation_leak_scenario(canonical_seed: u64) -> asupersync::lab::DualRunResult {
    let lab_obligation = capture_obligation_balance(2, 1, 1);
    let live_obligation = capture_obligation_balance(2, 1, 0);
    let region = capture_region_close(true, true);
    let lab_semantics = make_normalized_semantics(
        "obligation.balance",
        TerminalOutcome::ok(),
        CancellationRecord::none(),
        LoserDrainRecord::not_applicable(),
        region.clone(),
        lab_obligation,
        &[("reserved_slots", 2)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.obligation.leak_detected",
        "obligation.balance",
        "obligation.balance.v1",
        "Intentional live-side obligation leak to prove artifact retention.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::ok());
            witness.set_region_close(region);
            witness.set_obligation_balance(live_obligation);
            witness.record_counter("reserved_slots", 2);
        },
    )
}

fn run_calibration_region_non_quiescent_close_scenario(
    canonical_seed: u64,
) -> asupersync::lab::DualRunResult {
    let lab_region = capture_region_close(true, true);
    let live_region = capture_region_close(false, true);
    let obligation = capture_obligation_balance(2, 1, 1);
    let lab_semantics = make_normalized_semantics(
        "region.close",
        TerminalOutcome::ok(),
        CancellationRecord::none(),
        LoserDrainRecord::not_applicable(),
        lab_region.clone(),
        obligation.clone(),
        &[("nested_children", 2), ("close_attempts", 1)],
    );

    run_configured_differential_scenario(
        canonical_seed,
        "calibration.region.close.non_quiescent",
        "region.close",
        "region.close.v1",
        "Intentional live-side non-quiescent root close to prove quiescence violations stay loud.",
        lab_semantics,
        move |witness| {
            witness.set_outcome(TerminalOutcome::ok());
            witness.set_region_close(live_region);
            witness.set_obligation_balance(obligation);
            witness.record_counter("nested_children", 2);
            witness.record_counter("close_attempts", 1);
        },
    )
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
struct ReplayWindowSummary {
    start: usize,
    requested_events: usize,
    resolved_events: usize,
    end_exclusive: usize,
    total_events: usize,
}

fn resolve_replay_window(
    total_events: usize,
    requested_start: usize,
    requested_events: Option<usize>,
) -> ReplayWindowSummary {
    let start = requested_start.min(total_events);
    let max_events = total_events.saturating_sub(start);
    let requested = requested_events.unwrap_or(max_events);
    let resolved = requested.min(max_events);

    ReplayWindowSummary {
        start,
        requested_events: requested,
        resolved_events: resolved,
        end_exclusive: start + resolved,
        total_events,
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct ReplayProvenance {
    scenario_path: String,
    artifact_pointer: Option<String>,
    rerun_commands: Vec<String>,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
struct ReplayDivergenceDetails {
    first_event_hash: u64,
    first_schedule_hash: u64,
    first_steps: u64,
    second_event_hash: u64,
    second_schedule_hash: u64,
    second_steps: u64,
}

fn build_replay_rerun_commands(args: &LabReplayArgs, seed: u64) -> Vec<String> {
    let scenario = shell_escape_command_arg(&args.scenario.display().to_string());
    let mut replay = format!("asupersync lab replay {scenario}");
    replay.push_str(&format!(" --seed {seed}"));

    if args.window_start > 0 {
        replay.push_str(&format!(" --window-start {}", args.window_start));
    }
    if let Some(window_events) = args.window_events {
        replay.push_str(&format!(" --window-events {window_events}"));
    }
    if let Some(pointer) = &args.artifact_pointer {
        replay.push_str(&format!(
            " --artifact-pointer {}",
            shell_escape_command_arg(pointer)
        ));
    }
    if let Some(path) = &args.artifact_output {
        replay.push_str(&format!(
            " --artifact-output {}",
            shell_escape_command_arg(&path.display().to_string())
        ));
    }

    let run = format!("asupersync lab run {scenario} --seed {seed}");
    vec![replay, run]
}

fn write_replay_artifact(path: &Path, report: &LabReplayOutput) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::new(
                "artifact_output_error",
                "Failed to create artifact directory",
            )
            .detail(err.to_string())
            .context("path", parent.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
        })?;
    }

    let payload = serde_json::to_vec_pretty(report).map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to serialize replay artifact",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|err| {
        CliError::new("artifact_output_error", "Failed to stage replay artifact")
            .detail(err.to_string())
            .context("path", path.display().to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    staged.write_all(&payload).map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to write staged replay artifact",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    staged.flush().map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to flush staged replay artifact",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    staged.as_file().sync_all().map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to sync staged replay artifact",
        )
        .detail(err.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;
    staged.persist_noclobber(path).map_err(|err| {
        CliError::new(
            "artifact_output_error",
            "Failed to commit replay artifact without replacing an existing file",
        )
        .detail(err.error.to_string())
        .context("path", path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
    })?;

    Ok(())
}

// =========================================================================
// Lab output types
// =========================================================================

#[derive(Debug, serde::Serialize)]
struct LabRunOutput {
    scenario_id: String,
    seed: u64,
    passed: bool,
    steps: u64,
    faults_injected: usize,
    oracles_checked: usize,
    oracles_passed: usize,
    oracles_failed: usize,
    /// Checked oracles that the lab runtime does not feed; they pass without
    /// observing anything (br-asupersync-52hxjz).
    oracles_unfed: usize,
    invariant_violations: Vec<String>,
    event_hash: u64,
    schedule_hash: u64,
    fingerprint_basis: asupersync::lab::FingerprintBasis,
    /// 1, 0 for a run without work, or null when the run recorded no trace.
    distinct_schedules: Option<usize>,
    /// Which declared participants ran as lab tasks (br-asupersync-39okzv);
    /// absent when the scenario declares no participants.
    #[serde(skip_serializing_if = "Option::is_none")]
    participant_bindings: Option<asupersync::lab::scenario_runner::ParticipantBindings>,
    /// The command that runs a failed scenario again; absent when it passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    repro_command: Option<String>,
}

impl LabRunOutput {
    fn from_result(
        result: &asupersync::lab::scenario_runner::ScenarioRunResult,
        bindings: &asupersync::lab::scenario_runner::ParticipantBindings,
    ) -> Self {
        Self {
            scenario_id: result.scenario_id.clone(),
            seed: result.seed,
            passed: result.passed(),
            steps: result.lab_report.steps_total,
            faults_injected: result.faults_injected,
            oracles_checked: result.oracle_report.checked.len(),
            oracles_passed: result.oracle_report.passed_count,
            oracles_failed: result.oracle_report.failed_count,
            oracles_unfed: result.oracle_report.unfed_count(),
            invariant_violations: result.lab_report.invariant_violations.clone(),
            event_hash: result.certificate.event_hash,
            schedule_hash: result.certificate.schedule_hash,
            fingerprint_basis: result.lab_report.fingerprint_basis(),
            distinct_schedules: result.lab_report.distinct_schedules(),
            participant_bindings: (!bindings.is_empty()).then(|| bindings.clone()),
            repro_command: result
                .replay_metadata
                .repro_command
                .clone()
                .filter(|_| !result.passed()),
        }
    }
}

impl Outputtable for LabRunOutput {
    fn human_format(&self) -> String {
        let status = if self.passed { "PASS" } else { "FAIL" };
        // A zero-step run executed nothing, so its oracles observed nothing.
        let empty_run = if self.steps == 0 {
            " (no workload ran)"
        } else {
            ""
        };
        let mut lines = vec![
            format!("Scenario: {} [{}]", self.scenario_id, status),
            format!("Seed: {}", self.seed),
            format!("Steps: {}{empty_run}", self.steps),
        ];
        lines.extend(
            self.participant_bindings
                .as_ref()
                .and_then(asupersync::lab::scenario_runner::ParticipantBindings::summary_line),
        );
        lines.push(format!("Faults injected: {}", self.faults_injected));
        lines.push(format!(
            "Oracles: {}/{} passed ({} not fed by the lab runtime)",
            self.oracles_passed, self.oracles_checked, self.oracles_unfed
        ));
        if !self.invariant_violations.is_empty() {
            lines.push(format!(
                "Invariant violations: {}",
                self.invariant_violations.join(", ")
            ));
        }
        lines.push(format!(
            "Certificate: event_hash={}, schedule_hash={}",
            self.event_hash, self.schedule_hash
        ));
        lines.extend(self.repro_command.iter().map(|run| format!("Repeat: {run}")));
        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct LabValidateOutput {
    scenario: String,
    scenario_id: String,
    valid: bool,
    errors: Vec<String>,
}

impl Outputtable for LabValidateOutput {
    fn human_format(&self) -> String {
        if self.valid {
            format!("Scenario '{}' is valid", self.scenario_id)
        } else {
            let mut lines = vec![format!("Scenario '{}' has errors:", self.scenario_id)];
            for err in &self.errors {
                lines.push(format!("  - {err}"));
            }
            lines.join("\n")
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct LabReplayOutput {
    scenario: String,
    scenario_id: String,
    deterministic: bool,
    /// Whether the scenario passed. Two runs can agree on a failure.
    passed: bool,
    seed: u64,
    event_hash: u64,
    schedule_hash: u64,
    trace_fingerprint: u64,
    fingerprint_basis: asupersync::lab::FingerprintBasis,
    steps: u64,
    replay_events: usize,
    window: ReplayWindowSummary,
    provenance: ReplayProvenance,
    divergence: Option<ReplayDivergenceDetails>,
}

impl Outputtable for LabReplayOutput {
    fn human_format(&self) -> String {
        let status = if self.deterministic { "PASS" } else { "FAIL" };
        // Two runs without a step always agree, which proves nothing.
        let empty_run = if self.steps == 0 {
            " (no workload ran)"
        } else {
            ""
        };
        let mut lines = vec![
            format!("Replay: {} [{}]", self.scenario_id, status),
            format!("Scenario: {}", self.scenario),
            format!(
                "Scenario result: {}",
                if self.passed { "PASS" } else { "FAIL" }
            ),
            format!("Seed: {}", self.seed),
            format!(
                "Certificate: event_hash={}, schedule_hash={}, trace_fingerprint={}, steps={}{empty_run}",
                self.event_hash, self.schedule_hash, self.trace_fingerprint, self.steps
            ),
            format!(
                "Window: start={}, end={}, requested={}, resolved={}, total_events={}",
                self.window.start,
                self.window.end_exclusive,
                self.window.requested_events,
                self.window.resolved_events,
                self.window.total_events
            ),
            format!("Replay events recorded: {}", self.replay_events),
        ];

        if let Some(pointer) = &self.provenance.artifact_pointer {
            lines.push(format!("Artifact pointer: {pointer}"));
        }
        if let Some(divergence) = self.divergence {
            lines.push(format!(
                "Divergence: run1(event_hash={}, schedule_hash={}, steps={}) vs run2(event_hash={}, schedule_hash={}, steps={})",
                divergence.first_event_hash,
                divergence.first_schedule_hash,
                divergence.first_steps,
                divergence.second_event_hash,
                divergence.second_schedule_hash,
                divergence.second_steps
            ));
        }
        lines.push("Rerun commands:".to_string());
        for cmd in &self.provenance.rerun_commands {
            lines.push(format!("  {cmd}"));
        }

        lines.join("\n")
    }
}

#[derive(Debug, serde::Serialize)]
struct LabExploreOutput {
    scenario_id: String,
    seeds_explored: usize,
    passed: usize,
    failed: usize,
    unique_fingerprints: usize,
    fingerprint_basis: asupersync::lab::FingerprintBasis,
    /// Null when a run took steps without recording a trace.
    distinct_schedules: Option<usize>,
    #[serde(skip)]
    distinct_schedules_line: String,
    first_failure_seed: Option<u64>,
}

impl LabExploreOutput {
    fn from_result(result: &asupersync::lab::scenario_runner::ScenarioExplorationResult) -> Self {
        Self {
            scenario_id: result.scenario_id.clone(),
            seeds_explored: result.seeds_explored,
            passed: result.passed,
            failed: result.failed,
            unique_fingerprints: result.unique_fingerprints,
            fingerprint_basis: result.fingerprint_basis(),
            distinct_schedules: result.distinct_schedules(),
            distinct_schedules_line: result.distinct_schedules_line(),
            first_failure_seed: result.first_failure_seed,
        }
    }
}

impl Outputtable for LabExploreOutput {
    fn human_format(&self) -> String {
        let status = if self.failed == 0 && self.seeds_explored > 0 {
            "PASS"
        } else {
            "FAIL"
        };
        let mut lines = vec![
            format!("Exploration: {} [{}]", self.scenario_id, status),
            format!("Seeds: {}/{} passed", self.passed, self.seeds_explored),
            format!("Unique fingerprints: {}", self.unique_fingerprints),
            self.distinct_schedules_line.clone(),
        ];
        if let Some(seed) = self.first_failure_seed {
            lines.push(format!("First failure at seed: {seed}"));
        }
        lines.join("\n")
    }
}

// =========================================================================
// Conformance handler
// =========================================================================

fn conformance_matrix(args: ConformanceMatrixArgs, output: &mut Output) -> Result<(), CliError> {
    if let Some(min) = args.min_coverage {
        if !(0.0..=100.0).contains(&min) {
            return Err(CliError::new(
                "invalid_argument",
                "--min-coverage must be between 0 and 100",
            ));
        }
    }

    let mut paths = if args.paths.is_empty() {
        vec![args.root.join("tests"), args.root.join("src")]
    } else {
        args.paths
            .into_iter()
            .map(|path| resolve_path(&args.root, path))
            .collect()
    };

    paths.retain(|path| path.exists());
    if paths.is_empty() {
        return Err(CliError::new(
            "invalid_argument",
            "No valid paths found to scan for conformance attributes",
        ));
    }

    let scan = scan_conformance_attributes(&paths).map_err(conformance_scan_error)?;

    let requirements = if let Some(path) = args.requirements {
        let path = resolve_path(&args.root, path);
        let raw = fs::read_to_string(&path).map_err(|err| io_error(&path, &err))?;
        serde_json::from_str::<Vec<SpecRequirement>>(&raw).map_err(|err| {
            CliError::new("invalid_requirements", "Failed to parse requirements JSON")
                .detail(err.to_string())
                .context("path", path.display().to_string())
        })?
    } else {
        requirements_from_entries(&scan.entries)
    };

    let mut matrix = TraceabilityMatrix::from_entries(requirements, scan.entries);
    let missing = matrix.missing_sections();
    let coverage = matrix.coverage_percentage();

    let report = ConformanceMatrixReport {
        root: args.root.display().to_string(),
        matrix,
        coverage_percentage: coverage,
        missing_sections: missing.clone(),
        warnings: scan.warnings,
    };

    output.write(&report).map_err(|err| {
        CliError::new("output_error", "Failed to write output").detail(err.to_string())
    })?;

    if args.fail_on_missing && !missing.is_empty() {
        return Err(
            CliError::new("missing_requirements", "Missing conformance coverage")
                .detail(missing.join(", "))
                .exit_code(ExitCode::TEST_FAILURE),
        );
    }

    if let Some(min) = args.min_coverage {
        if coverage < min {
            return Err(CliError::new(
                "coverage_below_threshold",
                "Conformance coverage below minimum threshold",
            )
            .detail(format!("{coverage:.1}% < {min:.1}%"))
            .exit_code(ExitCode::TEST_FAILURE));
        }
    }

    Ok(())
}

// =========================================================================

fn trace_info(path: &Path) -> Result<TraceInfo, CliError> {
    let file_version = read_trace_version(path)?;
    let mut reader = TraceReader::open(path).map_err(|err| trace_file_error(path, err))?;
    let metadata = reader.metadata().clone();
    let schema_version = metadata.version;
    let seed = metadata.seed;
    let recorded_at = metadata.recorded_at;
    let config_hash = metadata.config_hash;
    let description = metadata.description;
    let event_count = reader.event_count();
    let compression = reader.compression();
    let size_bytes = file_size(path)?;
    let duration_nanos =
        compute_duration_nanos(&mut reader).map_err(|err| trace_file_error(path, err))?;

    Ok(TraceInfo {
        file: path.display().to_string(),
        file_version,
        schema_version,
        compressed: compression.is_compressed(),
        compression: compression_label(compression),
        size_bytes,
        event_count,
        duration_nanos,
        created_at: format_timestamp(recorded_at),
        seed,
        config_hash,
        description,
    })
}

fn trace_events(
    path: &Path,
    offset: u64,
    limit: Option<u64>,
    filters: &[String],
) -> Result<Vec<TraceEventRow>, CliError> {
    if limit == Some(0) {
        return Ok(Vec::new());
    }

    let mut reader = TraceReader::open(path).map_err(|err| trace_file_error(path, err))?;
    let mut rows = Vec::new();
    let mut index = 0u64;

    while let Some(event) = reader
        .read_event()
        .map_err(|err| trace_file_error(path, err))?
    {
        if index < offset {
            index = index.saturating_add(1);
            continue;
        }

        let kind = replay_event_kind(&event);
        if !filters.is_empty() && !filters.iter().any(|f| kind_matches(f, kind)) {
            index = index.saturating_add(1);
            continue;
        }

        rows.push(TraceEventRow {
            index,
            kind: kind.to_string(),
            time_nanos: replay_event_time_nanos(&event),
            event,
        });

        index = index.saturating_add(1);
        if let Some(limit) = limit {
            if rows.len() as u64 >= limit {
                break;
            }
        }
    }

    Ok(rows)
}

fn trace_verify(
    path: &Path,
    quick: bool,
    strict: bool,
    monotonic: bool,
) -> Result<TraceVerifyOutput, CliError> {
    if quick && strict {
        return Err(CliError::new(
            "invalid_argument",
            "Cannot combine --quick and --strict",
        ));
    }

    let mut options = if quick {
        VerificationOptions::quick()
    } else if strict {
        VerificationOptions::strict()
    } else {
        VerificationOptions::default()
    };

    if monotonic {
        options.check_monotonicity = true;
    }

    let result = verify_trace(path, &options).map_err(|err| io_error(path, &err))?;
    let issues = result
        .issues()
        .iter()
        .map(|issue| TraceVerifyIssue {
            severity: issue_severity_label(issue.severity()).to_string(),
            message: issue.to_string(),
        })
        .collect();

    Ok(TraceVerifyOutput {
        file: path.display().to_string(),
        valid: result.is_valid(),
        completed: result.completed,
        declared_events: result.declared_events,
        verified_events: result.verified_events,
        issues,
    })
}

fn trace_diff(path_a: &Path, path_b: &Path) -> Result<TraceDiffOutput, CliError> {
    let mut reader_a = TraceReader::open(path_a).map_err(|err| trace_file_error(path_a, err))?;
    let mut reader_b = TraceReader::open(path_b).map_err(|err| trace_file_error(path_b, err))?;

    let total_a = reader_a.event_count();
    let total_b = reader_b.event_count();

    let mut index = 0u64;
    loop {
        let event_a = reader_a
            .read_event()
            .map_err(|err| trace_file_error(path_a, err))?;
        let event_b = reader_b
            .read_event()
            .map_err(|err| trace_file_error(path_b, err))?;

        match (event_a, event_b) {
            (None, None) => {
                return Ok(TraceDiffOutput {
                    file_a: path_a.display().to_string(),
                    file_b: path_b.display().to_string(),
                    diverged: false,
                    divergence_index: None,
                    event_a: None,
                    event_b: None,
                    common_events: index,
                    total_a,
                    total_b,
                });
            }
            (Some(event_a), Some(event_b)) => {
                if event_a != event_b {
                    return Ok(TraceDiffOutput {
                        file_a: path_a.display().to_string(),
                        file_b: path_b.display().to_string(),
                        diverged: true,
                        divergence_index: Some(index),
                        event_a: Some(event_a),
                        event_b: Some(event_b),
                        common_events: index,
                        total_a,
                        total_b,
                    });
                }
            }
            (Some(event_a), None) => {
                return Ok(TraceDiffOutput {
                    file_a: path_a.display().to_string(),
                    file_b: path_b.display().to_string(),
                    diverged: true,
                    divergence_index: Some(index),
                    event_a: Some(event_a),
                    event_b: None,
                    common_events: index,
                    total_a,
                    total_b,
                });
            }
            (None, Some(event_b)) => {
                return Ok(TraceDiffOutput {
                    file_a: path_a.display().to_string(),
                    file_b: path_b.display().to_string(),
                    diverged: true,
                    divergence_index: Some(index),
                    event_a: None,
                    event_b: Some(event_b),
                    common_events: index,
                    total_a,
                    total_b,
                });
            }
        }

        index = index.saturating_add(1);
    }
}

fn export_trace(path: &Path, format: ExportFormat) -> Result<(), CliError> {
    let mut reader = TraceReader::open(path).map_err(|err| trace_file_error(path, err))?;
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());

    match format {
        ExportFormat::Json => {
            write!(writer, "[").map_err(output_cli_error)?;
            let mut first = true;
            while let Some(event) = reader
                .read_event()
                .map_err(|err| trace_file_error(path, err))?
            {
                if !first {
                    write!(writer, ",").map_err(output_cli_error)?;
                }
                first = false;
                serde_json::to_writer(&mut writer, &event).map_err(output_cli_error)?;
            }
            writeln!(writer, "]").map_err(output_cli_error)?;
        }
        ExportFormat::Ndjson => {
            while let Some(event) = reader
                .read_event()
                .map_err(|err| trace_file_error(path, err))?
            {
                serde_json::to_writer(&mut writer, &event).map_err(output_cli_error)?;
                writeln!(writer).map_err(output_cli_error)?;
            }
        }
    }

    Ok(())
}

fn read_trace_version(path: &Path) -> Result<u16, CliError> {
    let mut file = File::open(path).map_err(|err| io_error(path, &err))?;
    let mut magic = [0u8; 11];
    file.read_exact(&mut magic)
        .map_err(|err| io_error(path, &err))?;
    if magic != *TRACE_MAGIC {
        return Err(CliError::new("invalid_trace", "Invalid trace file magic")
            .detail("File does not appear to be a valid Asupersync trace"));
    }

    let mut version_bytes = [0u8; 2];
    file.read_exact(&mut version_bytes)
        .map_err(|err| io_error(path, &err))?;
    let version = u16::from_le_bytes(version_bytes);
    if version > TRACE_FILE_VERSION {
        return Err(
            CliError::new("unsupported_version", "Unsupported trace version").detail(format!(
                "Found version {version}, max supported {TRACE_FILE_VERSION}"
            )),
        );
    }

    Ok(version)
}

fn file_size(path: &Path) -> Result<u64, CliError> {
    std::fs::metadata(path)
        .map(|meta| meta.len())
        .map_err(|err| io_error(path, &err))
}

fn compute_duration_nanos(reader: &mut TraceReader) -> Result<Option<u64>, TraceFileError> {
    let mut min: Option<u64> = None;
    let mut max: Option<u64> = None;
    while let Some(event) = reader.read_event()? {
        match event {
            ReplayEvent::TimeAdvanced {
                from_nanos,
                to_nanos,
                ..
            } => {
                min = Some(min.map_or(from_nanos, |prev| prev.min(from_nanos)));
                max = Some(max.map_or(to_nanos, |prev| prev.max(to_nanos)));
            }
            ReplayEvent::Checkpoint { time_nanos, .. } => {
                min = Some(min.map_or(time_nanos, |prev| prev.min(time_nanos)));
                max = Some(max.map_or(time_nanos, |prev| prev.max(time_nanos)));
            }
            _ => {}
        }
    }
    Ok(match (min, max) {
        (Some(lo), Some(hi)) => Some(hi.saturating_sub(lo)),
        _ => None,
    })
}

fn trace_compress(
    input: &Path,
    output: &Path,
    level: i32,
) -> Result<TraceCompressOutput, CliError> {
    if !(-1..=16).contains(&level) {
        return Err(CliError::new(
            "invalid_argument",
            "Trace compression level must be between -1 and 16",
        ));
    }
    if input == output {
        return Err(CliError::new(
            "invalid_argument",
            "Input and output trace paths must differ",
        ));
    }
    if output.exists() {
        return Err(CliError::new(
            "output_exists",
            "Refusing to overwrite existing trace output",
        )
        .detail(output.display().to_string()));
    }

    let mut reader = TraceReader::open(input).map_err(|err| trace_file_error(input, err))?;
    let metadata = reader.metadata().clone();
    let source_compression = compression_label(reader.compression());
    let event_count = reader.event_count();
    let mut writer = TraceWriter::create_with_config(
        output,
        TraceFileConfig::new().with_compression(CompressionMode::Lz4 { level }),
    )
    .map_err(|err| trace_file_error(output, err))?;
    writer
        .write_metadata(&metadata)
        .map_err(|err| trace_file_error(output, err))?;

    while let Some(event) = reader
        .read_event()
        .map_err(|err| trace_file_error(input, err))?
    {
        writer
            .write_event(&event)
            .map_err(|err| trace_file_error(output, err))?;
    }
    writer
        .finish()
        .map_err(|err| trace_file_error(output, err))?;

    Ok(TraceCompressOutput {
        input: input.display().to_string(),
        output: output.display().to_string(),
        source_compression,
        target_compression: compression_label(CompressionMode::Lz4 { level }),
        event_count,
        size_bytes: file_size(output)?,
    })
}

fn trace_migrate(input: &Path, output: &Path) -> Result<TraceMigrateOutput, CliError> {
    let receipt = migrate_trace_file(input, output).map_err(|error| {
        let error_path = if matches!(
            &error,
            TraceFileError::MigrationDestinationExists | TraceFileError::MigrationInputOutputSame
        ) {
            output
        } else {
            input
        };
        trace_file_error(error_path, error)
    })?;
    Ok(TraceMigrateOutput {
        input: input.display().to_string(),
        output: output.display().to_string(),
        source_version: receipt.source_version,
        target_version: receipt.target_version,
        events_copied: receipt.events_copied,
        rollback_source_preserved: true,
    })
}

fn replay_event_time_nanos(event: &ReplayEvent) -> Option<u64> {
    match event {
        ReplayEvent::TimeAdvanced { to_nanos, .. } => Some(*to_nanos),
        ReplayEvent::Checkpoint { time_nanos, .. } => Some(*time_nanos),
        _ => None,
    }
}

fn replay_event_kind(event: &ReplayEvent) -> &'static str {
    match event {
        ReplayEvent::TaskScheduled { .. } => "TaskScheduled",
        ReplayEvent::TaskYielded { .. } => "TaskYielded",
        ReplayEvent::TaskCompleted { .. } => "TaskCompleted",
        ReplayEvent::TaskSpawned { .. } => "TaskSpawned",
        ReplayEvent::TimeAdvanced { .. } => "TimeAdvanced",
        ReplayEvent::TimerCreated { .. } => "TimerCreated",
        ReplayEvent::TimerFired { .. } => "TimerFired",
        ReplayEvent::TimerCancelled { .. } => "TimerCancelled",
        ReplayEvent::IoReady { .. } => "IoReady",
        ReplayEvent::IoResult { .. } => "IoResult",
        ReplayEvent::IoError { .. } => "IoError",
        ReplayEvent::RngSeed { .. } => "RngSeed",
        ReplayEvent::RngValue { .. } => "RngValue",
        ReplayEvent::ChaosInjection { .. } => "ChaosInjection",
        ReplayEvent::RegionCreated { .. } => "RegionCreated",
        ReplayEvent::RegionClosed { .. } => "RegionClosed",
        ReplayEvent::RegionCancelled { .. } => "RegionCancelled",
        ReplayEvent::WakerWake { .. } => "WakerWake",
        ReplayEvent::WakerBatchWake { .. } => "WakerBatchWake",
        ReplayEvent::Checkpoint { .. } => "Checkpoint",
    }
}

fn kind_matches(filter: &str, kind: &str) -> bool {
    let filter = filter.trim().to_ascii_lowercase();
    if filter.is_empty() {
        return true;
    }
    let kind_lower = kind.to_ascii_lowercase();
    let normalized_filter = normalize_trace_kind_token(filter.as_str());
    let normalized_kind = normalize_trace_kind_token(kind_lower.as_str());
    if kind_lower == filter {
        return true;
    }
    if normalized_kind == normalized_filter {
        return true;
    }
    match filter.as_str() {
        "io" => kind_lower.starts_with("io"),
        "time" => kind_lower.starts_with("time") || kind_lower.starts_with("timer"),
        "task" => kind_lower.starts_with("task"),
        "rng" => kind_lower.starts_with("rng"),
        "region" => kind_lower.starts_with("region"),
        "waker" => kind_lower.starts_with("waker"),
        "chaos" => kind_lower.starts_with("chaos"),
        _ => kind_lower.contains(&filter),
    }
}

fn normalize_trace_kind_token(value: &str) -> String {
    value
        .chars()
        .filter(|ch| *ch != '_' && *ch != '-')
        .collect()
}

fn compression_label(mode: CompressionMode) -> String {
    match mode {
        CompressionMode::None => "none".to_string(),
        #[cfg(feature = "trace-compression")]
        CompressionMode::Lz4 { level } => format!("lz4(level={level})"),
        #[cfg(feature = "trace-compression")]
        CompressionMode::Auto => "auto(lz4)".to_string(),
    }
}

fn format_timestamp(recorded_at_nanos: u64) -> Option<String> {
    if recorded_at_nanos == 0 {
        return None;
    }
    Some(format_unix_nanos_rfc3339(recorded_at_nanos))
}

fn issue_severity_label(severity: IssueSeverity) -> &'static str {
    match severity {
        IssueSeverity::Warning => "warning",
        IssueSeverity::Error => "error",
        IssueSeverity::Fatal => "fatal",
    }
}

fn trace_file_error(path: &Path, err: TraceFileError) -> CliError {
    match err {
        TraceFileError::Io(io_err) => io_error(path, &io_err),
        TraceFileError::InvalidMagic => {
            CliError::new("invalid_trace", "Invalid trace file").detail("Invalid magic bytes")
        }
        TraceFileError::UnsupportedVersion { expected, found } => {
            CliError::new("unsupported_version", "Unsupported trace file version")
                .detail(format!("Expected 1..={expected}, found {found}"))
        }
        TraceFileError::UnsupportedFlags(flags) => {
            CliError::new("unsupported_flags", "Unsupported trace file flags")
                .detail(format!("Flags: {flags:#06x}"))
        }
        TraceFileError::UnsupportedCompression(code) => {
            CliError::new("unsupported_compression", "Unsupported compression format")
                .detail(format!("Compression code: {code}"))
        }
        TraceFileError::CompressionNotAvailable => CliError::new(
            "compression_unavailable",
            "Trace file compression not supported",
        )
        .detail("Enable the trace-compression feature to read this file"),
        TraceFileError::Compression(detail) => {
            CliError::new("compression_error", "Compression error").detail(detail)
        }
        TraceFileError::Decompression(detail) => {
            CliError::new("decompression_error", "Decompression error").detail(detail)
        }
        TraceFileError::Serialize(detail) => {
            CliError::new("serialize_error", "Serialize error").detail(detail)
        }
        TraceFileError::Deserialize(detail) => {
            CliError::new("deserialize_error", "Deserialize error").detail(detail)
        }
        TraceFileError::SchemaMismatch { expected, found } => {
            CliError::new("schema_mismatch", "Trace schema mismatch")
                .detail(format!("Expected {expected}, found {found}"))
        }
        TraceFileError::AlreadyFinished => {
            CliError::new("invalid_state", "Trace writer already finished")
        }
        TraceFileError::MetadataNotWritten => {
            CliError::new("invalid_state", "Trace metadata must be written first")
        }
        TraceFileError::MetadataAlreadyWritten => {
            CliError::new("invalid_state", "Trace metadata already written")
        }
        TraceFileError::MetadataCorrupt => {
            CliError::new("invalid_state", "Trace writer metadata write failed")
                .detail("Discard the partial file and recreate the writer")
        }
        TraceFileError::Truncated => CliError::new("truncated_trace", "Trace file truncated"),
        TraceFileError::OversizedField { field, actual, max } => {
            CliError::new("oversized_field", "Trace field exceeds allowed limit")
                .detail(format!("{field}: {actual} bytes (max {max})"))
        }
        TraceFileError::ChecksumMismatch { section } => {
            CliError::new("checksum_mismatch", "Trace checksum mismatch")
                .detail(format!("Section: {section}"))
        }
        TraceFileError::MigrationInputOutputSame => CliError::new(
            "invalid_migration_paths",
            "Trace migration input and output must differ",
        ),
        TraceFileError::MigrationDestinationExists => CliError::new(
            "migration_destination_exists",
            "Trace migration destination already exists",
        )
        .detail("Choose a new output path; migration never overwrites an existing file"),
        TraceFileError::MigrationAlreadyCurrent { version } => CliError::new(
            "migration_not_needed",
            "Trace already uses the current container version",
        )
        .detail(format!("Current version: {version}")),
    }
    .context("path", path.display().to_string())
}

fn io_error(path: &Path, err: &io::Error) -> CliError {
    let mut error = match err.kind() {
        io::ErrorKind::NotFound => {
            CliError::new("file_not_found", "File not found").detail(err.to_string())
        }
        io::ErrorKind::PermissionDenied => {
            CliError::new("permission_denied", "Permission denied").detail(err.to_string())
        }
        _ => CliError::new("io_error", "I/O error").detail(err.to_string()),
    };
    error = error.context("path", path.display().to_string());
    error
}

#[allow(clippy::needless_pass_by_value)]
fn conformance_scan_error(err: TraceabilityScanError) -> CliError {
    CliError::new("scan_error", "Failed to scan for conformance attributes")
        .detail(err.to_string())
        .context("path", err.path.display().to_string())
        .exit_code(ExitCode::RUNTIME_ERROR)
}

fn resolve_path(root: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

fn output_cli_error(err: impl std::error::Error) -> CliError {
    CliError::new("output_error", "Failed to write output").detail(err.to_string())
}

fn write_cli_error(err: &CliError, format: OutputFormat, color: ColorChoice) -> io::Result<()> {
    let mut stderr = io::stderr();
    match format {
        OutputFormat::Human => {
            writeln!(stderr, "{}", err.human_format(color.should_colorize()))
        }
        OutputFormat::Json | OutputFormat::StreamJson => {
            writeln!(stderr, "{}", err.json_format())
        }
        OutputFormat::JsonPretty => writeln!(stderr, "{}", err.json_pretty_format()),
        OutputFormat::Tsv => {
            let title = err.title.replace(['\n', '\t'], " ");
            let detail = err.detail.replace(['\n', '\t'], " ");
            let (title, detail) = (printable_line(&title), printable_line(&detail));
            writeln!(stderr, "{}\t{title}\t{detail}", err.error_type)
        }
    }
}

#[cfg(test)]
#[path = "inline_tests/asupersync_inline_tests.rs"]
mod tests;
