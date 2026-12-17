//! QUIC Stream RFC 9000 Conformance Report Generator.
//!
//! Executes the maintained native QUIC stream conformance suite against
//! [`asupersync::net::quic_native::streams::StreamTable`] (or verifies a saved
//! per-case evidence bundle via `--input=<path>`) and renders consistent
//! console, CI, JSON, and Markdown reports from the verified result model.
//!
//! Scope boundary:
//! - `native-stream` cases prove RFC 9000 stream ID, directional isolation,
//!   graceful completion, out-of-order reassembly, retransmission/ACK offset,
//!   `RESET_STREAM`, `STOP_SENDING`, final-size, per-stream flow-control,
//!   connection flow-control, and `MAX_STREAMS` invariants on the native
//!   `StreamTable` / `QuicStream` implementation.
//! - `model-only` records (such as `tests/conformance_quic_stream_rfc9000.rs`)
//!   are strictly segregated and never satisfy native release requirements.
//! - Live UDP transport and external HTTP/3 interoperability are out of scope
//!   here and remain tracked separately.
//!
//! Usage:
//! ```bash
//! cargo run --locked --bin quic_conformance_report --features full-runtime
//! cargo run --locked --bin quic_conformance_report --features full-runtime -- --format=json
//! cargo run --locked --bin quic_conformance_report --features full-runtime -- --format=md
//! cargo run --locked --bin quic_conformance_report --features full-runtime -- --ci
//! cargo run --locked --bin quic_conformance_report --features full-runtime -- --input=evidence.json --format=json
//! ```

use asupersync::bytes::Bytes;
use asupersync::net::quic_native::streams::{
    FlowControlError, QuicStreamError, StreamDirection, StreamId, StreamRole, StreamTable,
    StreamTableError, StreamWindows,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

const EXIT_CONFORMANT: i32 = 0;
const EXIT_NON_CONFORMANT: i32 = 1;
const EXIT_INCOMPLETE_OR_UNAVAILABLE: i32 = 2;
const EXIT_USAGE_ERROR: i32 = 3;

const DEFAULT_RUNNER: &str = "quic_conformance_report";
const NATIVE_IMPLEMENTATION_TARGET: &str = "asupersync::net::quic_native::streams::StreamTable";
const LIVE_REPLAY_COMMAND: &str =
    "cargo run --locked --bin quic_conformance_report --features full-runtime";
const SCOPE_BOUNDARY_NOTE: &str = "native-stream executes asupersync::net::quic_native::streams::StreamTable directly; model-only state-machine simulations are kept strictly separate and excluded from native release verdicts; live UDP transport and external HTTP/3 interoperability remain tracked separately";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ImplementationKind {
    NativeStream,
    ModelOnly,
    #[serde(other)]
    Other,
}

impl ImplementationKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NativeStream => "native-stream",
            Self::ModelOnly => "model-only",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum RequirementLevel {
    Must,
    Should,
    May,
}

impl RequirementLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Must => "MUST",
            Self::Should => "SHOULD",
            Self::May => "MAY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum StreamScope {
    Bidirectional,
    Unidirectional,
}

impl StreamScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bidirectional => "bidirectional",
            Self::Unidirectional => "unidirectional",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ExecutedVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CaseReportStatus {
    Pass,
    Fail,
    Unrun,
}

impl CaseReportStatus {
    const fn as_upper(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unrun => "UNRUN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReportStatus {
    Conformant,
    NonConformant,
    Incomplete,
    Unavailable,
}

impl ReportStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Conformant => "conformant",
            Self::NonConformant => "non_conformant",
            Self::Incomplete => "incomplete",
            Self::Unavailable => "unavailable",
        }
    }

    const fn as_upper(self) -> &'static str {
        match self {
            Self::Conformant => "CONFORMANT",
            Self::NonConformant => "NON_CONFORMANT",
            Self::Incomplete => "INCOMPLETE",
            Self::Unavailable => "UNAVAILABLE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CaseProvenance {
    revision: Option<String>,
    target: String,
    features: Vec<String>,
    runner: String,
    implementation: ImplementationKind,
    implementation_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CaseExecutionRecord {
    case_id: String,
    rfc_section: String,
    level: RequirementLevel,
    stream_scope: StreamScope,
    verdict: ExecutedVerdict,
    observed_transitions: Vec<String>,
    failure_detail: Option<String>,
    provenance: CaseProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EvidenceBundle {
    records: Vec<CaseExecutionRecord>,
}

#[derive(Debug, Clone, Deserialize)]
struct WrappedEvidencePayload {
    evidence: EvidenceBundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum IntegrityIssue {
    EmptyNativeRun,
    OnlyModelOnlyRecordsProvided {
        model_only_cases: usize,
    },
    UnreadableEvidenceInput {
        detail: String,
    },
    UnverifiableRevision {
        case_ids: Vec<String>,
    },
    MixedRevisions {
        revisions: Vec<String>,
    },
    UnverifiableTarget {
        case_ids: Vec<String>,
    },
    MixedTargets {
        targets: Vec<String>,
    },
    MixedFeatures {
        feature_sets: Vec<String>,
    },
    UnverifiableRunner {
        case_ids: Vec<String>,
    },
    MixedRunners {
        runners: Vec<String>,
    },
    UnexpectedImplementationTarget {
        case_ids: Vec<String>,
        observed_targets: Vec<String>,
    },
    UnsupportedImplementation {
        case_ids: Vec<String>,
    },
    MissingRequiredCases {
        case_ids: Vec<String>,
    },
    DuplicateCaseIds {
        case_ids: Vec<String>,
    },
    UnknownCaseIds {
        case_ids: Vec<String>,
    },
    CaseMetadataMismatch {
        case_id: String,
        detail: String,
    },
    MissingExecutionWitness {
        case_id: String,
    },
    InconsistentVerdictDetail {
        case_id: String,
        detail: String,
    },
    ModelOnlyAttemptedNativeCaseIds {
        case_ids: Vec<String>,
    },
}

impl IntegrityIssue {
    fn code(&self) -> &'static str {
        match self {
            Self::EmptyNativeRun => "empty_native_run",
            Self::OnlyModelOnlyRecordsProvided { .. } => "only_model_only_records_provided",
            Self::UnreadableEvidenceInput { .. } => "unreadable_evidence_input",
            Self::UnverifiableRevision { .. } => "unverifiable_revision",
            Self::MixedRevisions { .. } => "mixed_revisions",
            Self::UnverifiableTarget { .. } => "unverifiable_target",
            Self::MixedTargets { .. } => "mixed_targets",
            Self::MixedFeatures { .. } => "mixed_features",
            Self::UnverifiableRunner { .. } => "unverifiable_runner",
            Self::MixedRunners { .. } => "mixed_runners",
            Self::UnexpectedImplementationTarget { .. } => "unexpected_implementation_target",
            Self::UnsupportedImplementation { .. } => "unsupported_implementation",
            Self::MissingRequiredCases { .. } => "missing_required_cases",
            Self::DuplicateCaseIds { .. } => "duplicate_case_ids",
            Self::UnknownCaseIds { .. } => "unknown_case_ids",
            Self::CaseMetadataMismatch { .. } => "case_metadata_mismatch",
            Self::MissingExecutionWitness { .. } => "missing_execution_witness",
            Self::InconsistentVerdictDetail { .. } => "inconsistent_verdict_detail",
            Self::ModelOnlyAttemptedNativeCaseIds { .. } => "model_only_attempted_native_case_ids",
        }
    }

    const fn makes_unavailable(&self) -> bool {
        matches!(
            self,
            Self::EmptyNativeRun
                | Self::OnlyModelOnlyRecordsProvided { .. }
                | Self::UnreadableEvidenceInput { .. }
                | Self::UnverifiableRevision { .. }
                | Self::UnverifiableTarget { .. }
                | Self::UnverifiableRunner { .. }
        )
    }

    fn describe(&self) -> String {
        match self {
            Self::EmptyNativeRun => "no native-stream execution records were provided".to_owned(),
            Self::OnlyModelOnlyRecordsProvided { model_only_cases } => format!(
                "only {model_only_cases} model-only record(s) were provided; native-stream execution is required for release verdicts"
            ),
            Self::UnreadableEvidenceInput { detail } => {
                format!("evidence input could not be read or parsed: {detail}")
            }
            Self::UnverifiableRevision { case_ids } => format!(
                "missing or malformed revision provenance on case(s): {}",
                case_ids.join(", ")
            ),
            Self::MixedRevisions { revisions } => {
                format!(
                    "mixed revisions across native records: {}",
                    revisions.join(", ")
                )
            }
            Self::UnverifiableTarget { case_ids } => format!(
                "missing target provenance on case(s): {}",
                case_ids.join(", ")
            ),
            Self::MixedTargets { targets } => {
                format!(
                    "mixed targets across native records: {}",
                    targets.join(", ")
                )
            }
            Self::MixedFeatures { feature_sets } => format!(
                "mixed feature sets across native records: {}",
                feature_sets.join(" | ")
            ),
            Self::UnverifiableRunner { case_ids } => format!(
                "missing runner provenance on case(s): {}",
                case_ids.join(", ")
            ),
            Self::MixedRunners { runners } => {
                format!(
                    "mixed runners across native records: {}",
                    runners.join(", ")
                )
            }
            Self::UnexpectedImplementationTarget {
                case_ids,
                observed_targets,
            } => format!(
                "unexpected implementation target(s) [{}] on case(s): {}",
                observed_targets.join(", "),
                case_ids.join(", ")
            ),
            Self::UnsupportedImplementation { case_ids } => format!(
                "unsupported implementation kind on case(s): {}",
                case_ids.join(", ")
            ),
            Self::MissingRequiredCases { case_ids } => format!(
                "missing required native case(s) ({}): {}",
                case_ids.len(),
                case_ids.join(", ")
            ),
            Self::DuplicateCaseIds { case_ids } => format!(
                "duplicate native case ID(s) detected: {}",
                case_ids.join(", ")
            ),
            Self::UnknownCaseIds { case_ids } => format!(
                "unknown native case ID(s) not in expected catalog: {}",
                case_ids.join(", ")
            ),
            Self::CaseMetadataMismatch { case_id, detail } => {
                format!("case {case_id} metadata mismatch: {detail}")
            }
            Self::MissingExecutionWitness { case_id } => {
                format!("case {case_id} has no observed transition witness")
            }
            Self::InconsistentVerdictDetail { case_id, detail } => {
                format!("case {case_id} has inconsistent verdict detail: {detail}")
            }
            Self::ModelOnlyAttemptedNativeCaseIds { case_ids } => format!(
                "model-only records reused native catalog ID(s) and were excluded from native verdict: {}",
                case_ids.join(", ")
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LevelBreakdown {
    expected: usize,
    executed: usize,
    passed: usize,
    failed: usize,
    unrun: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ReportSummary {
    expected_cases: usize,
    executed_cases: usize,
    passed: usize,
    failed: usize,
    unrun: usize,
    score_percent: Option<f64>,
    must: LevelBreakdown,
    should: LevelBreakdown,
    may: LevelBreakdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReportProvenance {
    revision: Option<String>,
    target: Option<String>,
    features: Vec<String>,
    runner: Option<String>,
    implementation: ImplementationKind,
    implementation_target: String,
    replay_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CaseReportRow {
    case_id: String,
    rfc_section: String,
    level: RequirementLevel,
    stream_scope: StreamScope,
    description: String,
    status: CaseReportStatus,
    implementation: ImplementationKind,
    implementation_target: String,
    revision: Option<String>,
    target: Option<String>,
    features: Vec<String>,
    runner: Option<String>,
    observed_transitions: Vec<String>,
    failure_detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ModelOnlyEvidenceSummary {
    excluded_from_native_verdict: bool,
    note: String,
    total_cases: usize,
    passed: usize,
    failed: usize,
    case_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct VerifiedConformanceReport {
    rfc: String,
    specification: String,
    test_suite: String,
    status: ReportStatus,
    metrics_available: bool,
    conformant: Option<bool>,
    exit_code: i32,
    provenance: ReportProvenance,
    summary: ReportSummary,
    failed_case_ids: Vec<String>,
    unrun_case_ids: Vec<String>,
    duplicate_case_ids: Vec<String>,
    unknown_case_ids: Vec<String>,
    integrity_issues: Vec<IntegrityIssue>,
    cases: Vec<CaseReportRow>,
    model_only_evidence: ModelOnlyEvidenceSummary,
    scope_boundary: String,
    evidence: EvidenceBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RenderedReport {
    body: String,
    exit_code: i32,
}

#[derive(Debug, Clone, Copy)]
struct NativeStreamCaseSpec {
    id: &'static str,
    rfc_section: &'static str,
    level: RequirementLevel,
    stream_scope: StreamScope,
    description: &'static str,
    execute: fn() -> Result<Vec<String>, String>,
}

const NATIVE_STREAM_CATALOG: &[NativeStreamCaseSpec] = &[
    NativeStreamCaseSpec {
        id: "RFC9000-2.1-BIDI-STREAM-IDS",
        rfc_section: "2.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Client and server bidirectional stream IDs encode initiator and direction bits and reject local IDs as remote",
        execute: case_bidi_stream_ids,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-2.1-UNI-STREAM-IDS-AND-DIRECTIONS",
        rfc_section: "2.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Unidirectional streams enforce single-sender write/read directionality for both client and server initiators",
        execute: case_uni_stream_ids_and_directions,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.1-BIDI-GRACEFUL-EXCHANGE",
        rfc_section: "3.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Bidirectional session completes request/response exchange with FIN, ACK offset advancement, EOF, and post-FIN write refusal",
        execute: case_bidi_graceful_exchange,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.2-UNI-GRACEFUL-OUT-OF-ORDER-REASSEMBLY",
        rfc_section: "3.2",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Unidirectional streams reassemble out-of-order FIN and head segments without premature EOF for both client and server streams",
        execute: case_uni_graceful_out_of_order_reassembly,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.1-SEND-RETRANSMIT-AND-ACK-COMPLETION",
        rfc_section: "3.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Lost STREAM frame requeues as retransmission and advances acknowledged send offset only when released",
        execute: case_send_retransmit_and_ack_completion,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.1-LOCAL-RESET-SEND-DROPS-PENDING-AND-BLOCKS-WRITES",
        rfc_section: "3.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Local RESET_STREAM enforces exact final size, drops queued send frames, clears acked offset, and rejects later writes",
        execute: case_local_reset_send,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.2-PEER-RESET-RECEIVE-DISCARDS-DATA-AND-SURFACES-ERROR",
        rfc_section: "3.2",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Peer RESET_STREAM discards buffered data, surfaces ReceiveReset, rejects inconsistent resets, and bounds reordered frames",
        execute: case_peer_reset_receive,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.5-PEER-STOP-SENDING-HALTS-TRANSMISSION",
        rfc_section: "3.5",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Peer STOP_SENDING blocks further writes and FIN while allowing matching local RESET_STREAM",
        execute: case_peer_stop_sending,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-3.5-LOCAL-STOP-RECEIVING-DISCARDS-AND-VALIDATES-FINAL-SIZE",
        rfc_section: "3.5",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Local stop_receiving surfaces ReceiveStopped while discarding late payload and continuing final-size validation",
        execute: case_local_stop_receiving,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.5-REJECT-DATA-BEYOND-FINAL-SIZE",
        rfc_section: "4.5",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Stream rejects segments extending beyond an established FIN final size while preserving valid bytes",
        execute: case_reject_data_beyond_final_size,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.5-REJECT-FIN-BELOW-HIGHEST-RECEIVED-OFFSET",
        rfc_section: "4.5",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Stream rejects a FIN whose final size is smaller than the highest already-received byte offset",
        execute: case_reject_fin_below_highest_received,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.5-REJECT-CONFLICTING-FINAL-SIZE-AND-OFFSET-OVERFLOW",
        rfc_section: "4.5",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Stream accepts duplicate consistent FIN, rejects conflicting final sizes, and rejects offset overflow",
        execute: case_reject_conflicting_final_size_and_overflow,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.1-PER-STREAM-SEND-AND-RECV-FLOW-CONTROL",
        rfc_section: "4.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Per-stream send and receive windows block over-budget writes/receives, accept monotonic MAX_STREAM_DATA, and ignore regressions",
        execute: case_per_stream_flow_control,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.1-CONNECTION-FLOW-CONTROL-SHARED-ACROSS-STREAMS",
        rfc_section: "4.1",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "Connection-level send and receive credits are shared across streams without leaking stream credit on refusal",
        execute: case_connection_flow_control,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-4.6-STREAM-CONCURRENCY-LIMITS-LOCAL-AND-REMOTE",
        rfc_section: "4.6",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Bidirectional,
        description: "MAX_STREAMS enforces independent bidirectional and unidirectional stream concurrency caps for local opens and remote accepts",
        execute: case_stream_concurrency_limits,
    },
    NativeStreamCaseSpec {
        id: "RFC9000-18.2-PER-TYPE-INITIAL-STREAM-WINDOWS",
        rfc_section: "18.2",
        level: RequirementLevel::Must,
        stream_scope: StreamScope::Unidirectional,
        description: "Per-type initial stream transport windows isolate local-bidi, remote-bidi, and unidirectional budgets",
        execute: case_per_type_initial_stream_windows,
    },
];

fn main() {
    let args: Vec<String> = env::args().collect();
    match run_cli(&args[1..]) {
        Ok(report) => {
            println!("{}", report.body);
            std::process::exit(report.exit_code);
        }
        Err(message) => {
            eprintln!("{message}");
            eprintln!("Supported formats: console, json, md");
            eprintln!("Optional flags: --ci, --input=<path>");
            std::process::exit(EXIT_USAGE_ERROR);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    format: String,
    ci_mode: bool,
    input_path: Option<String>,
}

fn parse_cli_args(args: &[String]) -> Result<CliOptions, String> {
    let mut format = String::from("console");
    let mut ci_mode = false;
    let mut input_path = None;

    for arg in args {
        if let Some(value) = arg.strip_prefix("--format=") {
            format = value.to_owned();
        } else if arg == "--ci" {
            ci_mode = true;
        } else if let Some(path) = arg.strip_prefix("--input=") {
            if path.trim().is_empty() {
                return Err("--input=<path> requires a non-empty file path".to_owned());
            }
            input_path = Some(path.to_owned());
        } else {
            return Err(format!("Unknown argument: {arg}"));
        }
    }

    if !matches!(format.as_str(), "console" | "json" | "md" | "markdown") {
        return Err(format!("Unknown format: {format}"));
    }

    Ok(CliOptions {
        format,
        ci_mode,
        input_path,
    })
}

fn run_cli(args: &[String]) -> Result<RenderedReport, String> {
    let options = parse_cli_args(args)?;
    let report = match options.input_path.as_deref() {
        Some(path) => {
            let replay = format!("{LIVE_REPLAY_COMMAND} -- --input={path}");
            match load_evidence_file(Path::new(path)) {
                Ok(bundle) => verify_and_aggregate(&bundle, replay),
                Err(detail) => build_unreadable_input_report(detail, replay),
            }
        }
        None => {
            let provenance = compiled_build_provenance();
            let bundle = execute_native_stream_suite(&provenance);
            verify_and_aggregate(&bundle, LIVE_REPLAY_COMMAND.to_owned())
        }
    };

    render_verified_report(&report, &options.format, options.ci_mode)
}

fn compiled_build_provenance() -> CaseProvenance {
    let revision = option_env!("ASUPERSYNC_BUILD_GIT_COMMIT")
        .map(str::trim)
        .filter(|value| is_valid_revision(value))
        .map(str::to_ascii_lowercase);
    let target = option_env!("ASUPERSYNC_BUILD_TARGET")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || format!("{}-unknown-{}", env::consts::ARCH, env::consts::OS),
            str::to_owned,
        );
    let mut features: Vec<String> = option_env!("ASUPERSYNC_BUILD_FEATURES")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    features.sort();
    features.dedup();

    CaseProvenance {
        revision,
        target,
        features,
        runner: DEFAULT_RUNNER.to_owned(),
        implementation: ImplementationKind::NativeStream,
        implementation_target: NATIVE_IMPLEMENTATION_TARGET.to_owned(),
    }
}

fn is_valid_revision(value: &str) -> bool {
    let trimmed = value.trim();
    matches!(trimmed.len(), 40 | 64) && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn load_evidence_file(path: &Path) -> Result<EvidenceBundle, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    parse_evidence_json(&raw)
}

fn parse_evidence_json(raw: &str) -> Result<EvidenceBundle, String> {
    if let Ok(bundle) = serde_json::from_str::<EvidenceBundle>(raw) {
        return Ok(bundle);
    }
    if let Ok(wrapped) = serde_json::from_str::<WrappedEvidencePayload>(raw) {
        return Ok(wrapped.evidence);
    }
    Err("JSON must be an evidence bundle (`{\"records\": [...]}`) or a JSON conformance report containing `evidence.records`".to_owned())
}

fn execute_native_stream_suite(provenance: &CaseProvenance) -> EvidenceBundle {
    let mut normalized_provenance = provenance.clone();
    normalized_provenance.features.sort();
    normalized_provenance.features.dedup();

    let records = NATIVE_STREAM_CATALOG
        .iter()
        .map(|spec| execute_catalog_case(*spec, &normalized_provenance, None))
        .collect();

    EvidenceBundle { records }
}

fn execute_catalog_case(
    spec: NativeStreamCaseSpec,
    provenance: &CaseProvenance,
    override_fn: Option<fn() -> Result<Vec<String>, String>>,
) -> CaseExecutionRecord {
    let runner = override_fn.unwrap_or(spec.execute);
    match runner() {
        Ok(observed_transitions) => CaseExecutionRecord {
            case_id: spec.id.to_owned(),
            rfc_section: spec.rfc_section.to_owned(),
            level: spec.level,
            stream_scope: spec.stream_scope,
            verdict: ExecutedVerdict::Pass,
            observed_transitions,
            failure_detail: None,
            provenance: provenance.clone(),
        },
        Err(detail) => CaseExecutionRecord {
            case_id: spec.id.to_owned(),
            rfc_section: spec.rfc_section.to_owned(),
            level: spec.level,
            stream_scope: spec.stream_scope,
            verdict: ExecutedVerdict::Fail,
            observed_transitions: vec![format!("failed_assertion: {detail}")],
            failure_detail: Some(detail),
            provenance: provenance.clone(),
        },
    }
}

fn build_unreadable_input_report(
    detail: String,
    replay_command: String,
) -> VerifiedConformanceReport {
    let mut report = verify_and_aggregate(&EvidenceBundle { records: vec![] }, replay_command);
    report.integrity_issues = vec![IntegrityIssue::UnreadableEvidenceInput { detail }];
    report.status = ReportStatus::Unavailable;
    report.metrics_available = false;
    report.conformant = None;
    report.exit_code = EXIT_INCOMPLETE_OR_UNAVAILABLE;
    report
}

fn verify_and_aggregate(
    bundle: &EvidenceBundle,
    replay_command: String,
) -> VerifiedConformanceReport {
    let catalog_map: BTreeMap<&'static str, NativeStreamCaseSpec> = NATIVE_STREAM_CATALOG
        .iter()
        .copied()
        .map(|spec| (spec.id, spec))
        .collect();

    let mut native_records = Vec::new();
    let mut model_only_records = Vec::new();
    let mut other_impl_case_ids = BTreeSet::new();

    for record in &bundle.records {
        match record.provenance.implementation {
            ImplementationKind::NativeStream => native_records.push(record),
            ImplementationKind::ModelOnly => model_only_records.push(record),
            ImplementationKind::Other => {
                other_impl_case_ids.insert(record.case_id.clone());
            }
        }
    }

    let mut integrity_issues = Vec::new();

    if !other_impl_case_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnsupportedImplementation {
            case_ids: other_impl_case_ids.into_iter().collect(),
        });
    }

    let mut model_only_reused_native_ids = BTreeSet::new();
    let mut model_only_passed = 0usize;
    let mut model_only_failed = 0usize;
    let mut model_only_ids = Vec::new();
    for record in &model_only_records {
        model_only_ids.push(record.case_id.clone());
        match record.verdict {
            ExecutedVerdict::Pass => model_only_passed += 1,
            ExecutedVerdict::Fail => model_only_failed += 1,
        }
        if catalog_map.contains_key(record.case_id.as_str()) {
            model_only_reused_native_ids.insert(record.case_id.clone());
        }
    }
    model_only_ids.sort();
    model_only_ids.dedup();
    if !model_only_reused_native_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::ModelOnlyAttemptedNativeCaseIds {
            case_ids: model_only_reused_native_ids.into_iter().collect(),
        });
    }

    let model_only_evidence = ModelOnlyEvidenceSummary {
        excluded_from_native_verdict: true,
        note: "model-only state-machine records are tracked separately and never satisfy native-stream conformance".to_owned(),
        total_cases: model_only_records.len(),
        passed: model_only_passed,
        failed: model_only_failed,
        case_ids: model_only_ids,
    };

    if native_records.is_empty() {
        if model_only_records.is_empty() {
            integrity_issues.push(IntegrityIssue::EmptyNativeRun);
        } else {
            integrity_issues.push(IntegrityIssue::OnlyModelOnlyRecordsProvided {
                model_only_cases: model_only_records.len(),
            });
        }
    }

    let mut unverifiable_revision_ids = BTreeSet::new();
    let mut valid_revisions = BTreeSet::new();
    let mut unverifiable_target_ids = BTreeSet::new();
    let mut valid_targets = BTreeSet::new();
    let mut feature_sets = BTreeSet::new();
    let mut feature_vecs: Vec<Vec<String>> = Vec::new();
    let mut unverifiable_runner_ids = BTreeSet::new();
    let mut valid_runners = BTreeSet::new();
    let mut unexpected_impl_target_ids = BTreeSet::new();
    let mut unexpected_impl_targets = BTreeSet::new();

    let mut seen_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut unknown_case_ids_set = BTreeSet::new();
    let mut matched_by_id: BTreeMap<String, Vec<&CaseExecutionRecord>> = BTreeMap::new();

    for record in &native_records {
        match record.provenance.revision.as_deref().map(str::trim) {
            Some(rev) if is_valid_revision(rev) => {
                valid_revisions.insert(rev.to_ascii_lowercase());
            }
            _ => {
                unverifiable_revision_ids.insert(record.case_id.clone());
            }
        }

        let target = record.provenance.target.trim();
        if target.is_empty() {
            unverifiable_target_ids.insert(record.case_id.clone());
        } else {
            valid_targets.insert(target.to_owned());
        }

        let mut normalized_features: Vec<String> = record
            .provenance
            .features
            .iter()
            .map(|feat| feat.trim().to_owned())
            .filter(|feat| !feat.is_empty())
            .collect();
        normalized_features.sort();
        normalized_features.dedup();
        feature_sets.insert(normalized_features.join(","));
        feature_vecs.push(normalized_features);

        let runner = record.provenance.runner.trim();
        if runner.is_empty() {
            unverifiable_runner_ids.insert(record.case_id.clone());
        } else {
            valid_runners.insert(runner.to_owned());
        }

        let impl_target = record.provenance.implementation_target.trim();
        if impl_target != NATIVE_IMPLEMENTATION_TARGET {
            unexpected_impl_target_ids.insert(record.case_id.clone());
            unexpected_impl_targets.insert(if impl_target.is_empty() {
                "<empty>".to_owned()
            } else {
                impl_target.to_owned()
            });
        }

        *seen_counts.entry(record.case_id.clone()).or_insert(0) += 1;

        if let Some(spec) = catalog_map.get(record.case_id.as_str()) {
            if record.rfc_section != spec.rfc_section
                || record.level != spec.level
                || record.stream_scope != spec.stream_scope
            {
                integrity_issues.push(IntegrityIssue::CaseMetadataMismatch {
                    case_id: record.case_id.clone(),
                    detail: format!(
                        "expected section={} level={} scope={}, got section={} level={} scope={}",
                        spec.rfc_section,
                        spec.level.as_str(),
                        spec.stream_scope.as_str(),
                        record.rfc_section,
                        record.level.as_str(),
                        record.stream_scope.as_str(),
                    ),
                });
            }
            if record
                .observed_transitions
                .iter()
                .all(|entry| entry.trim().is_empty())
            {
                integrity_issues.push(IntegrityIssue::MissingExecutionWitness {
                    case_id: record.case_id.clone(),
                });
            }
            match (record.verdict, record.failure_detail.as_deref()) {
                (ExecutedVerdict::Fail, None) => {
                    integrity_issues.push(IntegrityIssue::InconsistentVerdictDetail {
                        case_id: record.case_id.clone(),
                        detail: "failed case must include a non-empty failure_detail".to_owned(),
                    });
                }
                (ExecutedVerdict::Fail, Some(detail)) if detail.trim().is_empty() => {
                    integrity_issues.push(IntegrityIssue::InconsistentVerdictDetail {
                        case_id: record.case_id.clone(),
                        detail: "failed case must include a non-empty failure_detail".to_owned(),
                    });
                }
                (ExecutedVerdict::Pass, Some(_)) => {
                    integrity_issues.push(IntegrityIssue::InconsistentVerdictDetail {
                        case_id: record.case_id.clone(),
                        detail: "passing case must not carry a failure_detail".to_owned(),
                    });
                }
                _ => {}
            }
            matched_by_id
                .entry(record.case_id.clone())
                .or_default()
                .push(record);
        } else {
            unknown_case_ids_set.insert(record.case_id.clone());
        }
    }

    if !unverifiable_revision_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnverifiableRevision {
            case_ids: unverifiable_revision_ids.into_iter().collect(),
        });
    }
    if valid_revisions.len() > 1 {
        integrity_issues.push(IntegrityIssue::MixedRevisions {
            revisions: valid_revisions.iter().cloned().collect(),
        });
    }
    if !unverifiable_target_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnverifiableTarget {
            case_ids: unverifiable_target_ids.into_iter().collect(),
        });
    }
    if valid_targets.len() > 1 {
        integrity_issues.push(IntegrityIssue::MixedTargets {
            targets: valid_targets.iter().cloned().collect(),
        });
    }
    if feature_sets.len() > 1 {
        integrity_issues.push(IntegrityIssue::MixedFeatures {
            feature_sets: feature_sets.iter().cloned().collect(),
        });
    }
    if !unverifiable_runner_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnverifiableRunner {
            case_ids: unverifiable_runner_ids.into_iter().collect(),
        });
    }
    if valid_runners.len() > 1 {
        integrity_issues.push(IntegrityIssue::MixedRunners {
            runners: valid_runners.iter().cloned().collect(),
        });
    }
    if !unexpected_impl_target_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnexpectedImplementationTarget {
            case_ids: unexpected_impl_target_ids.into_iter().collect(),
            observed_targets: unexpected_impl_targets.into_iter().collect(),
        });
    }

    let duplicate_case_ids: Vec<String> = seen_counts
        .into_iter()
        .filter_map(|(id, count)| (count > 1).then_some(id))
        .collect();
    if !duplicate_case_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::DuplicateCaseIds {
            case_ids: duplicate_case_ids.clone(),
        });
    }

    let unknown_case_ids: Vec<String> = unknown_case_ids_set.into_iter().collect();
    if !unknown_case_ids.is_empty() {
        integrity_issues.push(IntegrityIssue::UnknownCaseIds {
            case_ids: unknown_case_ids.clone(),
        });
    }

    let mut cases = Vec::with_capacity(NATIVE_STREAM_CATALOG.len());
    let mut failed_case_ids = Vec::new();
    let mut unrun_case_ids = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut unrun = 0usize;
    let mut must = LevelBreakdown {
        expected: 0,
        executed: 0,
        passed: 0,
        failed: 0,
        unrun: 0,
    };
    let mut should = LevelBreakdown {
        expected: 0,
        executed: 0,
        passed: 0,
        failed: 0,
        unrun: 0,
    };
    let mut may = LevelBreakdown {
        expected: 0,
        executed: 0,
        passed: 0,
        failed: 0,
        unrun: 0,
    };

    for spec in NATIVE_STREAM_CATALOG {
        let bucket = match spec.level {
            RequirementLevel::Must => &mut must,
            RequirementLevel::Should => &mut should,
            RequirementLevel::May => &mut may,
        };
        bucket.expected += 1;

        if let Some(records) = matched_by_id.get(spec.id) {
            let failing = records
                .iter()
                .copied()
                .find(|rec| rec.verdict == ExecutedVerdict::Fail);
            let chosen = failing.unwrap_or(records[0]);
            let status = if failing.is_some() {
                failed += 1;
                bucket.executed += 1;
                bucket.failed += 1;
                failed_case_ids.push(spec.id.to_owned());
                CaseReportStatus::Fail
            } else {
                passed += 1;
                bucket.executed += 1;
                bucket.passed += 1;
                CaseReportStatus::Pass
            };
            let mut features = chosen.provenance.features.clone();
            features.sort();
            features.dedup();
            cases.push(CaseReportRow {
                case_id: spec.id.to_owned(),
                rfc_section: spec.rfc_section.to_owned(),
                level: spec.level,
                stream_scope: spec.stream_scope,
                description: spec.description.to_owned(),
                status,
                implementation: chosen.provenance.implementation,
                implementation_target: chosen.provenance.implementation_target.clone(),
                revision: chosen
                    .provenance
                    .revision
                    .as_deref()
                    .map(str::trim)
                    .filter(|rev| is_valid_revision(rev))
                    .map(str::to_ascii_lowercase),
                target: (!chosen.provenance.target.trim().is_empty())
                    .then(|| chosen.provenance.target.trim().to_owned()),
                features,
                runner: (!chosen.provenance.runner.trim().is_empty())
                    .then(|| chosen.provenance.runner.trim().to_owned()),
                observed_transitions: chosen.observed_transitions.clone(),
                failure_detail: chosen.failure_detail.clone(),
            });
        } else {
            unrun += 1;
            bucket.unrun += 1;
            unrun_case_ids.push(spec.id.to_owned());
            cases.push(CaseReportRow {
                case_id: spec.id.to_owned(),
                rfc_section: spec.rfc_section.to_owned(),
                level: spec.level,
                stream_scope: spec.stream_scope,
                description: spec.description.to_owned(),
                status: CaseReportStatus::Unrun,
                implementation: ImplementationKind::NativeStream,
                implementation_target: NATIVE_IMPLEMENTATION_TARGET.to_owned(),
                revision: None,
                target: None,
                features: Vec::new(),
                runner: None,
                observed_transitions: Vec::new(),
                failure_detail: None,
            });
        }
    }

    if !unrun_case_ids.is_empty() && !native_records.is_empty() {
        integrity_issues.push(IntegrityIssue::MissingRequiredCases {
            case_ids: unrun_case_ids.clone(),
        });
    }

    let expected_cases = NATIVE_STREAM_CATALOG.len();
    let executed_cases = passed + failed;

    let uniform_revision = (valid_revisions.len() == 1
        && !integrity_issues
            .iter()
            .any(|issue| matches!(issue, IntegrityIssue::UnverifiableRevision { .. })))
    .then(|| valid_revisions.iter().next().cloned())
    .flatten();
    let uniform_target = (valid_targets.len() == 1
        && !integrity_issues
            .iter()
            .any(|issue| matches!(issue, IntegrityIssue::UnverifiableTarget { .. })))
    .then(|| valid_targets.iter().next().cloned())
    .flatten();
    let uniform_features = if feature_sets.len() == 1 {
        feature_vecs.into_iter().next().unwrap_or_default()
    } else {
        Vec::new()
    };
    let uniform_runner = (valid_runners.len() == 1
        && !integrity_issues
            .iter()
            .any(|issue| matches!(issue, IntegrityIssue::UnverifiableRunner { .. })))
    .then(|| valid_runners.iter().next().cloned())
    .flatten();

    let (status, metrics_available, conformant, exit_code, score_percent) =
        if !integrity_issues.is_empty() {
            let status = if integrity_issues
                .iter()
                .any(IntegrityIssue::makes_unavailable)
            {
                ReportStatus::Unavailable
            } else {
                ReportStatus::Incomplete
            };
            (status, false, None, EXIT_INCOMPLETE_OR_UNAVAILABLE, None)
        } else {
            #[allow(clippy::cast_precision_loss)]
            let pct = ((passed as f64 / expected_cases as f64) * 10000.0).round() / 100.0;
            if failed == 0 {
                (
                    ReportStatus::Conformant,
                    true,
                    Some(true),
                    EXIT_CONFORMANT,
                    Some(pct),
                )
            } else {
                (
                    ReportStatus::NonConformant,
                    true,
                    Some(false),
                    EXIT_NON_CONFORMANT,
                    Some(pct),
                )
            }
        };

    VerifiedConformanceReport {
        rfc: "RFC 9000".to_owned(),
        specification: "QUIC: A UDP-Based Multiplexed and Secure Transport".to_owned(),
        test_suite: "Native QUIC Stream Conformance".to_owned(),
        status,
        metrics_available,
        conformant,
        exit_code,
        provenance: ReportProvenance {
            revision: uniform_revision,
            target: uniform_target,
            features: uniform_features,
            runner: uniform_runner,
            implementation: ImplementationKind::NativeStream,
            implementation_target: NATIVE_IMPLEMENTATION_TARGET.to_owned(),
            replay_command,
        },
        summary: ReportSummary {
            expected_cases,
            executed_cases,
            passed,
            failed,
            unrun,
            score_percent,
            must,
            should,
            may,
        },
        failed_case_ids,
        unrun_case_ids,
        duplicate_case_ids,
        unknown_case_ids,
        integrity_issues,
        cases,
        model_only_evidence,
        scope_boundary: SCOPE_BOUNDARY_NOTE.to_owned(),
        evidence: bundle.clone(),
    }
}

fn render_verified_report(
    report: &VerifiedConformanceReport,
    format: &str,
    ci_mode: bool,
) -> Result<RenderedReport, String> {
    let body = match format {
        "json" => render_json(report),
        "md" | "markdown" => render_markdown(report),
        "console" => render_console(report, ci_mode),
        _ => return Err(format!("Unknown format: {format}")),
    };
    Ok(RenderedReport {
        body,
        exit_code: report.exit_code,
    })
}

fn render_json(report: &VerifiedConformanceReport) -> String {
    serde_json::to_string_pretty(report).expect("verified report should serialize to JSON")
}

fn display_opt(value: Option<&str>) -> &str {
    value.unwrap_or("unverifiable")
}

fn display_features(features: &[String]) -> String {
    if features.is_empty() {
        "unverifiable".to_owned()
    } else {
        features.join(",")
    }
}

fn display_id_list(ids: &[String]) -> String {
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.join(",")
    }
}

fn render_console(report: &VerifiedConformanceReport, ci_mode: bool) -> String {
    let conformant_text = match report.conformant {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    let features_text = display_features(&report.provenance.features);

    if ci_mode {
        let issue_codes: Vec<&str> = report
            .integrity_issues
            .iter()
            .map(IntegrityIssue::code)
            .collect();
        let issue_text = if issue_codes.is_empty() {
            "none".to_owned()
        } else {
            issue_codes.join(",")
        };
        let mut out = String::new();
        let _ = writeln!(out, "QUIC_CONFORMANCE_STATUS={}", report.status.as_upper());
        let _ = writeln!(out, "QUIC_METRICS_AVAILABLE={}", report.metrics_available);
        let _ = writeln!(out, "QUIC_CONFORMANT={conformant_text}");
        let _ = writeln!(out, "QUIC_EXIT_CODE={}", report.exit_code);
        let _ = writeln!(
            out,
            "QUIC_IMPLEMENTATION={}",
            report.provenance.implementation.as_str()
        );
        let _ = writeln!(
            out,
            "QUIC_IMPLEMENTATION_TARGET={}",
            report.provenance.implementation_target
        );
        let _ = writeln!(
            out,
            "QUIC_REVISION={}",
            display_opt(report.provenance.revision.as_deref())
        );
        let _ = writeln!(
            out,
            "QUIC_TARGET={}",
            display_opt(report.provenance.target.as_deref())
        );
        let _ = writeln!(out, "QUIC_FEATURES={features_text}");
        let _ = writeln!(
            out,
            "QUIC_RUNNER={}",
            display_opt(report.provenance.runner.as_deref())
        );
        let _ = writeln!(out, "QUIC_EXPECTED_CASES={}", report.summary.expected_cases);
        let _ = writeln!(out, "QUIC_EXECUTED_CASES={}", report.summary.executed_cases);
        let _ = writeln!(out, "QUIC_PASSED_CASES={}", report.summary.passed);
        let _ = writeln!(out, "QUIC_FAILED_CASES={}", report.summary.failed);
        let _ = writeln!(out, "QUIC_UNRUN_CASES={}", report.summary.unrun);
        if let Some(score) = report.summary.score_percent {
            let _ = writeln!(out, "QUIC_SCORE_PERCENT={score:.2}");
        }
        let _ = writeln!(
            out,
            "QUIC_FAILED_CASE_IDS={}",
            display_id_list(&report.failed_case_ids)
        );
        let _ = writeln!(
            out,
            "QUIC_UNRUN_CASE_IDS={}",
            display_id_list(&report.unrun_case_ids)
        );
        let _ = writeln!(
            out,
            "QUIC_DUPLICATE_CASE_IDS={}",
            display_id_list(&report.duplicate_case_ids)
        );
        let _ = writeln!(
            out,
            "QUIC_UNKNOWN_CASE_IDS={}",
            display_id_list(&report.unknown_case_ids)
        );
        let _ = writeln!(out, "QUIC_INTEGRITY_ISSUES={issue_text}");
        let _ = writeln!(
            out,
            "QUIC_MODEL_ONLY_CASES={}",
            report.model_only_evidence.total_cases
        );
        let _ = write!(
            out,
            "QUIC_REPLAY_COMMAND={}",
            report.provenance.replay_command
        );
        return out;
    }

    let mut out = String::new();
    out.push_str("RFC 9000 QUIC Stream Conformance Report\n");
    out.push_str("==================================================\n\n");
    let _ = writeln!(out, "Status: {}", report.status.as_str());
    let _ = writeln!(out, "Metrics Available: {}", report.metrics_available);
    let _ = writeln!(out, "Conformant: {conformant_text}");
    let _ = writeln!(out, "Exit Code: {}", report.exit_code);
    let _ = writeln!(
        out,
        "Implementation: {} ({})",
        report.provenance.implementation.as_str(),
        report.provenance.implementation_target
    );
    let _ = writeln!(
        out,
        "Revision: {}",
        display_opt(report.provenance.revision.as_deref())
    );
    let _ = writeln!(
        out,
        "Target: {}",
        display_opt(report.provenance.target.as_deref())
    );
    let _ = writeln!(out, "Features: {features_text}");
    let _ = writeln!(
        out,
        "Runner: {}",
        display_opt(report.provenance.runner.as_deref())
    );
    let _ = writeln!(out, "Replay Command: {}", report.provenance.replay_command);
    out.push('\n');

    out.push_str("Summary:\n");
    let _ = writeln!(out, "  Expected Cases: {}", report.summary.expected_cases);
    let _ = writeln!(out, "  Executed Cases: {}", report.summary.executed_cases);
    let _ = writeln!(out, "  Passed: {}", report.summary.passed);
    let _ = writeln!(out, "  Failed: {}", report.summary.failed);
    let _ = writeln!(out, "  Unrun: {}", report.summary.unrun);
    if let Some(score) = report.summary.score_percent {
        let _ = writeln!(out, "  Score: {score:.2}%");
    } else {
        out.push_str("  Score: unavailable (incomplete or unverifiable release evidence)\n");
    }
    let _ = writeln!(
        out,
        "  Failed Case IDs: {}",
        display_id_list(&report.failed_case_ids)
    );
    let _ = writeln!(
        out,
        "  Unrun Case IDs: {}",
        display_id_list(&report.unrun_case_ids)
    );
    out.push('\n');

    out.push_str("Cases:\n");
    for case in &report.cases {
        let _ = writeln!(
            out,
            "  [{}] {} (RFC 9000 §{}, {}, {})",
            case.status.as_upper(),
            case.case_id,
            case.rfc_section,
            case.level.as_str(),
            case.stream_scope.as_str(),
        );
        if let Some(detail) = case.failure_detail.as_deref() {
            let _ = writeln!(out, "    failure: {detail}");
        }
    }

    if !report.integrity_issues.is_empty() {
        out.push_str("\nIntegrity Issues:\n");
        for issue in &report.integrity_issues {
            let _ = writeln!(out, "  - [{}] {}", issue.code(), issue.describe());
        }
    }

    out.push_str("\nModel-Only Evidence (Excluded from Native Verdict):\n");
    let _ = writeln!(
        out,
        "  Total: {}, Passed: {}, Failed: {}, IDs: {}",
        report.model_only_evidence.total_cases,
        report.model_only_evidence.passed,
        report.model_only_evidence.failed,
        display_id_list(&report.model_only_evidence.case_ids),
    );
    let _ = writeln!(out, "\nScope Boundary: {}", report.scope_boundary);
    out.trim_end().to_owned()
}

fn render_markdown(report: &VerifiedConformanceReport) -> String {
    let conformant_text = match report.conformant {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    let features_text = display_features(&report.provenance.features);

    let mut md = String::from("# RFC 9000 QUIC Stream Conformance Report\n\n");
    let _ = writeln!(md, "Status: {}", report.status.as_str());
    md.push('\n');

    md.push_str("## Provenance\n\n");
    md.push_str("| Field | Value |\n");
    md.push_str("|-------|-------|\n");
    let _ = writeln!(
        md,
        "| Revision | `{}` |",
        display_opt(report.provenance.revision.as_deref())
    );
    let _ = writeln!(
        md,
        "| Target | `{}` |",
        display_opt(report.provenance.target.as_deref())
    );
    let _ = writeln!(md, "| Features | `{features_text}` |");
    let _ = writeln!(
        md,
        "| Runner | `{}` |",
        display_opt(report.provenance.runner.as_deref())
    );
    let _ = writeln!(
        md,
        "| Implementation | `{}` (`{}`) |",
        report.provenance.implementation.as_str(),
        report.provenance.implementation_target
    );
    let _ = writeln!(
        md,
        "| Replay Command | `{}` |",
        report.provenance.replay_command
    );
    let _ = writeln!(md, "| Exit Code | `{}` |", report.exit_code);
    md.push('\n');

    md.push_str("## Summary\n\n");
    md.push_str(
        "| Expected | Executed | Passed | Failed | Unrun | Metrics Available | Conformant | Score |\n",
    );
    md.push_str(
        "|----------|----------|--------|--------|-------|-------------------|------------|-------|\n",
    );
    let score_cell = report
        .summary
        .score_percent
        .map_or_else(|| "unavailable".to_owned(), |score| format!("{score:.2}%"));
    let _ = writeln!(
        md,
        "| {} | {} | {} | {} | {} | {} | {} | {} |",
        report.summary.expected_cases,
        report.summary.executed_cases,
        report.summary.passed,
        report.summary.failed,
        report.summary.unrun,
        report.metrics_available,
        conformant_text,
        score_cell,
    );
    md.push('\n');

    md.push_str("## Executed Native Stream Cases\n\n");
    md.push_str("| Case ID | Section | Level | Scope | Status | Detail |\n");
    md.push_str("|---------|---------|-------|-------|--------|--------|\n");
    for case in &report.cases {
        let detail = match case.status {
            CaseReportStatus::Pass => format!("{} transition(s)", case.observed_transitions.len()),
            CaseReportStatus::Fail => case
                .failure_detail
                .clone()
                .unwrap_or_else(|| "missing failure detail".to_owned())
                .replace('|', "\\|"),
            CaseReportStatus::Unrun => "not executed".to_owned(),
        };
        let _ = writeln!(
            md,
            "| `{}` | §{} | {} | {} | {} | {} |",
            case.case_id,
            case.rfc_section,
            case.level.as_str(),
            case.stream_scope.as_str(),
            case.status.as_upper(),
            detail,
        );
    }
    md.push('\n');

    md.push_str("## Failures and Unrun Cases\n\n");
    let _ = writeln!(
        md,
        "- Failed ({}): `{}`",
        report.summary.failed,
        display_id_list(&report.failed_case_ids)
    );
    let _ = writeln!(
        md,
        "- Unrun ({}): `{}`",
        report.summary.unrun,
        display_id_list(&report.unrun_case_ids)
    );
    let _ = writeln!(
        md,
        "- Duplicate IDs ({}): `{}`",
        report.duplicate_case_ids.len(),
        display_id_list(&report.duplicate_case_ids)
    );
    let _ = writeln!(
        md,
        "- Unknown IDs ({}): `{}`",
        report.unknown_case_ids.len(),
        display_id_list(&report.unknown_case_ids)
    );
    md.push('\n');

    if !report.integrity_issues.is_empty() {
        md.push_str("## Integrity Issues\n\n");
        for issue in &report.integrity_issues {
            let _ = writeln!(md, "- `{}`: {}", issue.code(), issue.describe());
        }
        md.push('\n');
    }

    md.push_str("## Model-Only Evidence (Excluded from Native Verdict)\n\n");
    let _ = writeln!(
        md,
        "- Total: {}, Passed: {}, Failed: {}, IDs: `{}`",
        report.model_only_evidence.total_cases,
        report.model_only_evidence.passed,
        report.model_only_evidence.failed,
        display_id_list(&report.model_only_evidence.case_ids),
    );
    let _ = writeln!(md, "- Note: {}", report.model_only_evidence.note);
    md.push('\n');

    md.push_str("## Scope Boundary\n\n");
    let _ = writeln!(md, "{}\n", report.scope_boundary);
    md
}

// ============================================================================
// Native QUIC Stream Conformance Case Executors (RFC 9000)
// ============================================================================

fn expect_eq<T: PartialEq + std::fmt::Debug>(
    label: &str,
    actual: &T,
    expected: &T,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn expect_true(label: &str, cond: bool) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(format!("{label}: expected true, got false"))
    }
}

fn drain_frames_to_peer(
    sender: &mut StreamTable,
    receiver: &mut StreamTable,
    max_frame_bytes: usize,
) -> Result<Vec<(StreamId, u64, usize, bool)>, String> {
    let mut delivered = Vec::new();
    while let Some(frame) = sender.pop_next_stream_frame(max_frame_bytes) {
        let len = frame.data.len();
        receiver
            .receive_stream_bytes(frame.stream_id, frame.offset, frame.data, frame.fin)
            .map_err(|err| {
                format!(
                    "peer failed to receive frame on {:?}: {err}",
                    frame.stream_id
                )
            })?;
        sender
            .release_sent_stream_frame(frame.stream_id, frame.offset)
            .map_err(|err| format!("sender failed to release acked frame: {err}"))?;
        delivered.push((frame.stream_id, frame.offset, len, frame.fin));
    }
    Ok(delivered)
}

fn case_bidi_stream_ids() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);

    let c0 = client
        .open_local_bidi()
        .map_err(|err| format!("client open bidi 0: {err}"))?;
    let c1 = client
        .open_local_bidi()
        .map_err(|err| format!("client open bidi 1: {err}"))?;
    expect_eq("client bidi 0 id", &c0, &StreamId(0))?;
    expect_eq("client bidi 1 id", &c1, &StreamId(4))?;
    expect_eq(
        "c0 direction",
        &c0.direction(),
        &StreamDirection::Bidirectional,
    )?;
    expect_true("c0 local for client", c0.is_local_for(StreamRole::Client))?;
    expect_true("c0 remote for server", !c0.is_local_for(StreamRole::Server))?;

    let s0 = server
        .open_local_bidi()
        .map_err(|err| format!("server open bidi 0: {err}"))?;
    let s1 = server
        .open_local_bidi()
        .map_err(|err| format!("server open bidi 1: {err}"))?;
    expect_eq("server bidi 0 id", &s0, &StreamId(1))?;
    expect_eq("server bidi 1 id", &s1, &StreamId(5))?;
    expect_true("s0 local for server", s0.is_local_for(StreamRole::Server))?;

    server
        .accept_remote_stream(c0)
        .map_err(|err| format!("server accept client bidi: {err}"))?;
    client
        .accept_remote_stream(s0)
        .map_err(|err| format!("client accept server bidi: {err}"))?;
    expect_eq(
        "server rejects own local bidi as remote",
        &server.accept_remote_stream(s0),
        &Err(StreamTableError::InvalidRemoteStream(s0)),
    )?;
    expect_eq(
        "client rejects own local bidi as remote",
        &client.accept_remote_stream(c0),
        &Err(StreamTableError::InvalidRemoteStream(c0)),
    )?;

    Ok(vec![
        format!("client_opened_bidi={:?},{:?}", c0.0, c1.0),
        format!("server_opened_bidi={:?},{:?}", s0.0, s1.0),
        "remote_accept_and_local_reject_verified".to_owned(),
    ])
}

fn case_uni_stream_ids_and_directions() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);

    let c_uni = client
        .open_local_uni()
        .map_err(|err| format!("client open uni: {err}"))?;
    let s_uni = server
        .open_local_uni()
        .map_err(|err| format!("server open uni: {err}"))?;
    expect_eq("client uni id", &c_uni, &StreamId(2))?;
    expect_eq("server uni id", &s_uni, &StreamId(3))?;
    expect_eq(
        "c_uni direction",
        &c_uni.direction(),
        &StreamDirection::Unidirectional,
    )?;
    expect_eq(
        "s_uni direction",
        &s_uni.direction(),
        &StreamDirection::Unidirectional,
    )?;

    server
        .accept_remote_stream(c_uni)
        .map_err(|err| format!("server accept c_uni: {err}"))?;
    client
        .accept_remote_stream(s_uni)
        .map_err(|err| format!("client accept s_uni: {err}"))?;

    expect_eq(
        "client cannot read own uni stream",
        &client.read_stream_bytes(c_uni, 16),
        &Err(StreamTableError::StreamNotReadable(c_uni)),
    )?;
    expect_eq(
        "client cannot receive on own uni stream",
        &client.receive_stream_bytes(c_uni, 0, Bytes::from_static(b"bad"), false),
        &Err(StreamTableError::StreamNotReadable(c_uni)),
    )?;
    expect_eq(
        "server cannot write peer uni stream",
        &server.write_stream_bytes(c_uni, Bytes::from_static(b"bad"), false),
        &Err(StreamTableError::StreamNotWritable(c_uni)),
    )?;
    expect_eq(
        "server cannot read own uni stream",
        &server.read_stream_bytes(s_uni, 16),
        &Err(StreamTableError::StreamNotReadable(s_uni)),
    )?;
    expect_eq(
        "client cannot write peer uni stream",
        &client.write_stream_bytes(s_uni, Bytes::from_static(b"bad"), false),
        &Err(StreamTableError::StreamNotWritable(s_uni)),
    )?;

    Ok(vec![
        format!("client_uni_id={}", c_uni.0),
        format!("server_uni_id={}", s_uni.0),
        "uni_read_write_directionality_enforced".to_owned(),
    ])
}

fn case_bidi_graceful_exchange() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);

    let id = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi: {err}"))?;
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    client
        .write_stream_bytes(id, Bytes::from_static(b"hello "), false)
        .map_err(|err| format!("client write 1: {err}"))?;
    client
        .write_stream_bytes(id, Bytes::from_static(b"quic"), false)
        .map_err(|err| format!("client write 2: {err}"))?;
    client
        .finish_stream_send(id)
        .map_err(|err| format!("client finish: {err}"))?;
    expect_eq(
        "client rejects write after FIN",
        &client.write_stream_bytes(id, Bytes::from_static(b"!"), false),
        &Err(StreamTableError::Stream(QuicStreamError::SendFinished {
            final_size: 10,
        })),
    )?;

    let req_frames = drain_frames_to_peer(&mut client, &mut server, 4)?;
    expect_eq(
        "client acked offset after req",
        &client
            .stream(id)
            .map_err(|err| format!("client stream: {err}"))?
            .acknowledged_send_offset(),
        &Some(10),
    )?;

    let req_bytes = server
        .read_stream_bytes(id, 64)
        .map_err(|err| format!("server read: {err}"))?;
    expect_eq(
        "server received request",
        &req_bytes,
        &Bytes::from_static(b"hello quic"),
    )?;
    expect_eq(
        "server read eof",
        &server
            .is_stream_read_eof(id)
            .map_err(|err| format!("server eof: {err}"))?,
        &true,
    )?;

    server
        .write_stream_bytes(id, Bytes::from_static(b"ok-200"), true)
        .map_err(|err| format!("server write response: {err}"))?;
    expect_eq(
        "server rejects write after FIN",
        &server.write_stream_bytes(id, Bytes::from_static(b"x"), false),
        &Err(StreamTableError::Stream(QuicStreamError::SendFinished {
            final_size: 6,
        })),
    )?;

    let resp_frames = drain_frames_to_peer(&mut server, &mut client, 3)?;
    expect_eq(
        "server acked offset after resp",
        &server
            .stream(id)
            .map_err(|err| format!("server stream: {err}"))?
            .acknowledged_send_offset(),
        &Some(6),
    )?;

    let resp_bytes = client
        .read_stream_bytes(id, 64)
        .map_err(|err| format!("client read: {err}"))?;
    expect_eq(
        "client received response",
        &resp_bytes,
        &Bytes::from_static(b"ok-200"),
    )?;
    expect_eq(
        "client read eof",
        &client
            .is_stream_read_eof(id)
            .map_err(|err| format!("client eof: {err}"))?,
        &true,
    )?;

    Ok(vec![
        format!("bidi_stream_id={}", id.0),
        format!("req_frames={} acked=10 eof=true", req_frames.len()),
        format!("resp_frames={} acked=6 eof=true", resp_frames.len()),
        "post_fin_writes_rejected_both_sides".to_owned(),
    ])
}

fn case_uni_graceful_out_of_order_reassembly() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);

    let c_uni = client
        .open_local_uni()
        .map_err(|err| format!("client open uni: {err}"))?;
    server
        .accept_remote_stream(c_uni)
        .map_err(|err| format!("server accept c_uni: {err}"))?;

    client
        .write_stream_bytes(c_uni, Bytes::from_static(b"alpha-beta-gamma"), true)
        .map_err(|err| format!("client write uni: {err}"))?;

    let mut frames = Vec::new();
    while let Some(frame) = client.pop_next_stream_frame(6) {
        frames.push(frame);
    }
    expect_true("uni payload split into >=3 frames", frames.len() >= 3)?;

    // Deliver frames in reverse order (FIN tail arrives before offset 0).
    for frame in frames.iter().rev() {
        server
            .receive_stream_bytes(frame.stream_id, frame.offset, frame.data.clone(), frame.fin)
            .map_err(|err| format!("server receive reversed frame: {err}"))?;
        if frame.offset > 0 {
            let early = server
                .read_stream_bytes(c_uni, 64)
                .map_err(|err| format!("server early read: {err}"))?;
            expect_true("no premature read before gap closes", early.is_empty())?;
            expect_eq(
                "no premature EOF before gap closes",
                &server
                    .is_stream_read_eof(c_uni)
                    .map_err(|err| format!("server eof check: {err}"))?,
                &false,
            )?;
        }
    }
    for frame in &frames {
        client
            .release_sent_stream_frame(frame.stream_id, frame.offset)
            .map_err(|err| format!("client ack uni frame: {err}"))?;
    }

    let assembled = server
        .read_stream_bytes(c_uni, 64)
        .map_err(|err| format!("server read assembled: {err}"))?;
    expect_eq(
        "reassembled client uni payload",
        &assembled,
        &Bytes::from_static(b"alpha-beta-gamma"),
    )?;
    expect_eq(
        "server uni eof after full read",
        &server
            .is_stream_read_eof(c_uni)
            .map_err(|err| format!("server final eof: {err}"))?,
        &true,
    )?;

    // Mirror: server-initiated unidirectional stream to client.
    let s_uni = server
        .open_local_uni()
        .map_err(|err| format!("server open uni: {err}"))?;
    client
        .accept_remote_stream(s_uni)
        .map_err(|err| format!("client accept s_uni: {err}"))?;
    server
        .write_stream_bytes(s_uni, Bytes::from_static(b"server-push"), true)
        .map_err(|err| format!("server write uni: {err}"))?;
    let pushed = drain_frames_to_peer(&mut server, &mut client, 5)?;
    let client_read = client
        .read_stream_bytes(s_uni, 64)
        .map_err(|err| format!("client read s_uni: {err}"))?;
    expect_eq(
        "client read server uni",
        &client_read,
        &Bytes::from_static(b"server-push"),
    )?;
    expect_eq(
        "client s_uni eof",
        &client
            .is_stream_read_eof(s_uni)
            .map_err(|err| format!("client s_uni eof: {err}"))?,
        &true,
    )?;

    Ok(vec![
        format!(
            "client_uni_ooo_frames={} reassembled=16 eof=true",
            frames.len()
        ),
        format!("server_uni_frames={} reassembled=11 eof=true", pushed.len()),
    ])
}

fn case_send_retransmit_and_ack_completion() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);

    let id = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi: {err}"))?;
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    client
        .write_stream_bytes(id, Bytes::from_static(b"retransmit-me"), true)
        .map_err(|err| format!("write: {err}"))?;
    let initial = client
        .pop_stream_frame_for(id, 64)
        .ok_or_else(|| "expected initial frame".to_owned())?;
    expect_eq("initial frame retransmit flag", &initial.retransmit, &false)?;
    expect_eq(
        "acked offset before ack",
        &client
            .stream(id)
            .map_err(|err| format!("stream: {err}"))?
            .acknowledged_send_offset(),
        &Some(0),
    )?;

    // Simulate loss and retransmission.
    client
        .requeue_sent_stream_frame(id, initial.offset)
        .map_err(|err| format!("requeue lost frame: {err}"))?;
    expect_true(
        "pending frame queued after requeue",
        client.has_pending_stream_frames_for(id),
    )?;
    let retx = client
        .pop_stream_frame_for(id, 64)
        .ok_or_else(|| "expected retransmitted frame".to_owned())?;
    expect_eq("retransmit flag true", &retx.retransmit, &true)?;
    expect_eq(
        "retransmit payload identical",
        &retx.data,
        &Bytes::from_static(b"retransmit-me"),
    )?;
    expect_eq("retransmit fin preserved", &retx.fin, &true)?;

    server
        .receive_stream_bytes(retx.stream_id, retx.offset, retx.data, retx.fin)
        .map_err(|err| format!("server receive retx: {err}"))?;
    client
        .release_sent_stream_frame(id, retx.offset)
        .map_err(|err| format!("release acked retx: {err}"))?;
    expect_eq(
        "acked offset advances after release",
        &client
            .stream(id)
            .map_err(|err| format!("stream after ack: {err}"))?
            .acknowledged_send_offset(),
        &Some(13),
    )?;
    let read = server
        .read_stream_bytes(id, 64)
        .map_err(|err| format!("server read: {err}"))?;
    expect_eq(
        "server read retransmitted payload",
        &read,
        &Bytes::from_static(b"retransmit-me"),
    )?;
    expect_eq(
        "server eof after retx",
        &server
            .is_stream_read_eof(id)
            .map_err(|err| format!("server eof: {err}"))?,
        &true,
    )?;

    Ok(vec![
        "initial_frame_emitted_unacked_offset=0".to_owned(),
        "lost_frame_requeued_retransmit=true".to_owned(),
        "released_frame_acked_offset=13".to_owned(),
    ])
}

fn case_local_reset_send() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let id = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi: {err}"))?;

    client
        .write_stream_bytes(id, Bytes::from_static(b"0123456789"), false)
        .map_err(|err| format!("write 10 bytes: {err}"))?;
    expect_true(
        "pending frames exist before reset",
        client.has_pending_stream_frames_for(id),
    )?;

    // RFC 9000 §4.5: reset final size must equal sent offset.
    expect_eq(
        "reject reset final_size < send_offset",
        &client.reset_stream_send(id, 42, 5),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 5,
                received: 10,
            },
        )),
    )?;
    expect_eq(
        "reject reset final_size > send_offset",
        &client.reset_stream_send(id, 42, 12),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 12,
                received: 10,
            },
        )),
    )?;

    client
        .reset_stream_send(id, 42, 10)
        .map_err(|err| format!("valid reset_stream_send: {err}"))?;
    expect_true(
        "pending frames dropped after local reset",
        !client.has_pending_stream_frames_for(id),
    )?;
    expect_eq(
        "acked send offset becomes None after local reset",
        &client
            .stream(id)
            .map_err(|err| format!("stream: {err}"))?
            .acknowledged_send_offset(),
        &None,
    )?;
    expect_eq(
        "write after local reset rejected with SendStopped",
        &client.write_stream_bytes(id, Bytes::from_static(b"late"), false),
        &Err(StreamTableError::Stream(QuicStreamError::SendStopped {
            code: 42,
        })),
    )?;
    // Idempotent same final size succeeds.
    client
        .reset_stream_send(id, 42, 10)
        .map_err(|err| format!("idempotent reset: {err}"))?;

    Ok(vec![
        "invalid_reset_sizes_rejected=(5,12)".to_owned(),
        "valid_reset_code=42_final_size=10_dropped_pending_frames".to_owned(),
        "post_reset_write_rejected=SendStopped(42)".to_owned(),
    ])
}

fn case_peer_reset_receive() -> Result<Vec<String>, String> {
    let mut server =
        StreamTable::new_with_connection_limits(StreamRole::Server, 4, 4, 1024, 1024, 2048, 2048);
    let id = StreamId(0);
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    server
        .receive_stream_bytes(id, 0, Bytes::from_static(b"part"), false)
        .map_err(|err| format!("receive prefix: {err}"))?;
    server
        .reset_stream_receive(id, 99, 16)
        .map_err(|err| format!("reset_stream_receive: {err}"))?;

    expect_eq(
        "read after peer reset surfaces ReceiveReset",
        &server.read_stream_bytes(id, 64),
        &Err(StreamTableError::Stream(QuicStreamError::ReceiveReset {
            code: 99,
            final_size: 16,
        })),
    )?;
    expect_eq(
        "reset is not graceful read EOF",
        &server
            .is_stream_read_eof(id)
            .map_err(|err| format!("eof check: {err}"))?,
        &false,
    )?;
    expect_eq(
        "connection recv credit consumed final_size=16",
        &server.connection_recv_remaining(),
        &(2048 - 16),
    )?;

    // Reordered frame within final size is discarded without error.
    server
        .receive_stream_bytes(id, 4, Bytes::from_static(b"late"), false)
        .map_err(|err| format!("reordered frame within final size: {err}"))?;
    // Frame beyond final size is rejected.
    expect_eq(
        "late frame beyond reset final_size rejected",
        &server.receive_stream_bytes(id, 16, Bytes::from_static(b"x"), false),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 16,
                received: 17,
            },
        )),
    )?;
    // Conflicting FIN on reset stream is rejected.
    expect_eq(
        "conflicting FIN after reset rejected",
        &server.receive_stream_segment(id, 10, 0, true),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 10,
                received: 16,
            },
        )),
    )?;
    // Conflicting second RESET_STREAM final size is rejected.
    expect_eq(
        "inconsistent reset final_size rejected",
        &server.reset_stream_receive(id, 99, 20),
        &Err(StreamTableError::Stream(
            QuicStreamError::InconsistentReset {
                previous_final_size: 16,
                new_final_size: 20,
            },
        )),
    )?;

    Ok(vec![
        "peer_reset_applied_code=99_final_size=16".to_owned(),
        "read_returned_ReceiveReset_and_conn_credit_charged=16".to_owned(),
        "late_frame_over_final_size_and_inconsistent_reset_rejected".to_owned(),
    ])
}

fn case_peer_stop_sending() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    let id = client
        .open_local_uni()
        .map_err(|err| format!("open uni: {err}"))?;

    client
        .write_stream_bytes(id, Bytes::from_static(b"init"), false)
        .map_err(|err| format!("initial write: {err}"))?;
    client
        .on_stop_sending(id, 7)
        .map_err(|err| format!("on_stop_sending: {err}"))?;

    expect_eq(
        "write after peer STOP_SENDING rejected",
        &client.write_stream_bytes(id, Bytes::from_static(b"more"), false),
        &Err(StreamTableError::Stream(QuicStreamError::SendStopped {
            code: 7,
        })),
    )?;
    expect_eq(
        "finish after peer STOP_SENDING rejected",
        &client.finish_stream_send(id),
        &Err(StreamTableError::Stream(QuicStreamError::SendStopped {
            code: 7,
        })),
    )?;
    client
        .reset_stream_send(id, 7, 4)
        .map_err(|err| format!("matching reset_stream_send after stop_sending: {err}"))?;

    Ok(vec![
        format!("uni_stream_id={}_sent=4", id.0),
        "peer_stop_sending_code=7_blocked_write_and_fin".to_owned(),
        "matching_local_reset_send_succeeded".to_owned(),
    ])
}

fn case_local_stop_receiving() -> Result<Vec<String>, String> {
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);
    let id = StreamId(2);
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept client uni: {err}"))?;

    server
        .receive_stream_bytes(id, 0, Bytes::from_static(b"12345"), false)
        .map_err(|err| format!("receive 5 bytes: {err}"))?;
    server
        .stop_receiving(id, 55)
        .map_err(|err| format!("stop_receiving: {err}"))?;

    expect_eq(
        "read after stop_receiving returns ReceiveStopped",
        &server.read_stream_bytes(id, 64),
        &Err(StreamTableError::Stream(QuicStreamError::ReceiveStopped {
            code: 55,
        })),
    )?;

    // Late peer bytes up to a consistent FIN are validated and discarded.
    server
        .receive_stream_bytes(id, 5, Bytes::from_static(b"678"), true)
        .map_err(|err| format!("late consistent FIN after stop_receiving: {err}"))?;
    expect_eq(
        "read still returns ReceiveStopped after late FIN",
        &server.read_stream_bytes(id, 64),
        &Err(StreamTableError::Stream(QuicStreamError::ReceiveStopped {
            code: 55,
        })),
    )?;
    expect_eq(
        "late bytes beyond established final_size rejected",
        &server.receive_stream_bytes(id, 8, Bytes::from_static(b"9"), false),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 8,
                received: 9,
            },
        )),
    )?;

    Ok(vec![
        "local_stop_receiving_code=55_discarded_buffer".to_owned(),
        "late_consistent_fin=8_validated_and_discarded".to_owned(),
        "post_fin_byte_rejected_InvalidFinalSize".to_owned(),
    ])
}

fn case_reject_data_beyond_final_size() -> Result<Vec<String>, String> {
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);
    let id = StreamId(0);
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    server
        .receive_stream_bytes(id, 0, Bytes::from_static(b"abcde"), true)
        .map_err(|err| format!("receive fin at 5: {err}"))?;
    expect_eq(
        "overlapping segment beyond final_size rejected",
        &server.receive_stream_bytes(id, 4, Bytes::from_static(b"ef"), false),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 5,
                received: 6,
            },
        )),
    )?;
    expect_eq(
        "segment starting at final_size rejected",
        &server.receive_stream_bytes(id, 5, Bytes::from_static(b"f"), false),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 5,
                received: 6,
            },
        )),
    )?;

    let valid = server
        .read_stream_bytes(id, 64)
        .map_err(|err| format!("read preserved valid bytes: {err}"))?;
    expect_eq(
        "valid bytes preserved",
        &valid,
        &Bytes::from_static(b"abcde"),
    )?;
    expect_eq(
        "stream reaches EOF cleanly",
        &server
            .is_stream_read_eof(id)
            .map_err(|err| format!("eof: {err}"))?,
        &true,
    )?;

    Ok(vec![
        "fin_established_final_size=5".to_owned(),
        "segments_past_final_size_rejected".to_owned(),
        "original_5_bytes_intact_eof=true".to_owned(),
    ])
}

fn case_reject_fin_below_highest_received() -> Result<Vec<String>, String> {
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);
    let id = StreamId(0);
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    // Receive out-of-order bytes [6..10).
    server
        .receive_stream_bytes(id, 6, Bytes::from_static(b"6789"), false)
        .map_err(|err| format!("receive ooo tail: {err}"))?;

    // Conflicting FIN at offset 0 len 8 (end=8 < highest received 10) must fail.
    expect_eq(
        "FIN below highest received offset rejected",
        &server.receive_stream_bytes(id, 0, Bytes::from_static(b"01234567"), true),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 8,
                received: 10,
            },
        )),
    )?;

    // Stream remains usable for valid head [0..6) and consistent FIN at 10.
    server
        .receive_stream_bytes(id, 0, Bytes::from_static(b"012345"), false)
        .map_err(|err| format!("receive valid head: {err}"))?;
    server
        .receive_stream_segment(id, 10, 0, true)
        .map_err(|err| format!("receive consistent FIN at 10: {err}"))?;

    let payload = server
        .read_stream_bytes(id, 64)
        .map_err(|err| format!("read full payload: {err}"))?;
    expect_eq(
        "full payload assembled",
        &payload,
        &Bytes::from_static(b"0123456789"),
    )?;
    expect_eq(
        "eof after valid FIN",
        &server
            .is_stream_read_eof(id)
            .map_err(|err| format!("eof: {err}"))?,
        &true,
    )?;

    Ok(vec![
        "ooo_highest_offset=10".to_owned(),
        "fin_at_8_rejected_InvalidFinalSize".to_owned(),
        "valid_gap_fill_and_fin_10_succeeded".to_owned(),
    ])
}

fn case_reject_conflicting_final_size_and_overflow() -> Result<Vec<String>, String> {
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);
    let id = StreamId(2);
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept uni: {err}"))?;

    server
        .receive_stream_segment(id, 10, 0, true)
        .map_err(|err| format!("initial FIN at 10: {err}"))?;
    // Duplicate consistent FIN is idempotent.
    server
        .receive_stream_segment(id, 10, 0, true)
        .map_err(|err| format!("duplicate consistent FIN: {err}"))?;
    // Conflicting FIN and conflicting set_stream_final_size are rejected.
    expect_eq(
        "conflicting FIN rejected",
        &server.receive_stream_segment(id, 9, 0, true),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 9,
                received: 10,
            },
        )),
    )?;
    expect_eq(
        "conflicting set_stream_final_size rejected",
        &server.set_stream_final_size(id, 12),
        &Err(StreamTableError::Stream(
            QuicStreamError::InvalidFinalSize {
                final_size: 12,
                received: 10,
            },
        )),
    )?;
    expect_eq(
        "offset overflow rejected",
        &server.receive_stream_segment(id, u64::MAX - 2, 8, false),
        &Err(StreamTableError::Stream(QuicStreamError::OffsetOverflow {
            offset: u64::MAX - 2,
            len: 8,
        })),
    )?;

    Ok(vec![
        "duplicate_fin=10_idempotent".to_owned(),
        "conflicting_fin_sizes=(9,12)_rejected".to_owned(),
        "offset_overflow_rejected".to_owned(),
    ])
}

fn case_per_stream_flow_control() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 16, 16);
    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 16, 16);

    let id = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi: {err}"))?;
    server
        .accept_remote_stream(id)
        .map_err(|err| format!("accept bidi: {err}"))?;

    client
        .write_stream_bytes(id, Bytes::from(vec![b'a'; 12]), false)
        .map_err(|err| format!("write 12 bytes: {err}"))?;
    expect_eq(
        "write exceeding 16-byte stream send window fails atomically",
        &client.write_stream_bytes(id, Bytes::from(vec![b'b'; 5]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 5,
                remaining: 4,
            },
        ))),
    )?;

    // Grant MAX_STREAM_DATA(32), then ignore reordered MAX_STREAM_DATA(20).
    client
        .increase_stream_send_limit(id, 32)
        .map_err(|err| format!("increase stream send limit: {err}"))?;
    client
        .increase_stream_send_limit(id, 20)
        .map_err(|err| format!("ignore non-increasing MAX_STREAM_DATA: {err}"))?;
    expect_eq(
        "stream send limit stayed monotonic at 32",
        &client
            .stream_send_limit(id)
            .map_err(|err| format!("stream_send_limit: {err}"))?,
        &32,
    )?;

    client
        .write_stream_bytes(id, Bytes::from(vec![b'b'; 5]), true)
        .map_err(|err| format!("write 5 bytes after MAX_STREAM_DATA: {err}"))?;

    // Server receive window is 16: receiving 17 bytes must fail with FlowControlError::Exhausted.
    expect_eq(
        "server rejects segment exceeding 16-byte stream recv window",
        &server.receive_stream_bytes(id, 0, Bytes::from(vec![b'z'; 17]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 17,
                remaining: 16,
            },
        ))),
    )?;

    Ok(vec![
        "stream_send_window=16_exhausted_at_12+5".to_owned(),
        "max_stream_data_32_granted_reordered_20_ignored".to_owned(),
        "stream_recv_window=16_rejected_17_bytes".to_owned(),
    ])
}

fn case_connection_flow_control() -> Result<Vec<String>, String> {
    let mut client =
        StreamTable::new_with_connection_limits(StreamRole::Client, 4, 4, 64, 64, 20, 20);
    let s0 = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi: {err}"))?;
    let s2 = client
        .open_local_uni()
        .map_err(|err| format!("open uni: {err}"))?;

    client
        .write_stream_bytes(s0, Bytes::from(vec![b'x'; 12]), false)
        .map_err(|err| format!("write 12 on s0: {err}"))?;
    expect_eq(
        "conn send remaining after 12",
        &client.connection_send_remaining(),
        &8,
    )?;
    expect_eq(
        "write 10 on s2 blocked by shared connection send limit",
        &client.write_stream_bytes(s2, Bytes::from(vec![b'y'; 10]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 10,
                remaining: 8,
            },
        ))),
    )?;
    // Verify s2 per-stream credit was not leaked on connection refusal.
    expect_eq(
        "s2 stream credit unconsumed after conn refusal",
        &client
            .stream(s2)
            .map_err(|err| format!("stream s2: {err}"))?
            .send_credit
            .used(),
        &0,
    )?;

    client
        .increase_connection_send_limit(40)
        .map_err(|err| format!("increase conn send limit: {err}"))?;
    client
        .increase_connection_send_limit(25)
        .map_err(|err| format!("ignore reordered MAX_DATA: {err}"))?;
    client
        .write_stream_bytes(s2, Bytes::from(vec![b'y'; 10]), true)
        .map_err(|err| format!("write 10 on s2 after MAX_DATA: {err}"))?;
    expect_eq(
        "conn send remaining after MAX_DATA(40) and 22 bytes",
        &client.connection_send_remaining(),
        &18,
    )?;

    // Mirror connection receive flow control across two remote streams.
    let mut server =
        StreamTable::new_with_connection_limits(StreamRole::Server, 4, 4, 64, 64, 20, 20);
    server
        .accept_remote_stream(StreamId(0))
        .map_err(|err| format!("accept s0: {err}"))?;
    server
        .accept_remote_stream(StreamId(2))
        .map_err(|err| format!("accept s2: {err}"))?;
    server
        .receive_stream_bytes(StreamId(0), 0, Bytes::from(vec![b'a'; 14]), false)
        .map_err(|err| format!("recv 14 on s0: {err}"))?;
    expect_eq(
        "conn recv exhausted across streams",
        &server.receive_stream_bytes(StreamId(2), 0, Bytes::from(vec![b'b'; 7]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 7,
                remaining: 6,
            },
        ))),
    )?;
    server
        .increase_connection_recv_limit(32)
        .map_err(|err| format!("increase conn recv limit: {err}"))?;
    server
        .increase_connection_recv_limit(24)
        .map_err(|err| format!("ignore non-increasing conn recv limit: {err}"))?;
    server
        .receive_stream_bytes(StreamId(2), 0, Bytes::from(vec![b'b'; 7]), true)
        .map_err(|err| format!("recv 7 on s2 after MAX_DATA: {err}"))?;
    expect_eq(
        "conn recv remaining after MAX_DATA(32) and 21 bytes",
        &server.connection_recv_remaining(),
        &11,
    )?;

    Ok(vec![
        "shared_conn_send_limit=20_blocked_s2_without_stream_credit_leak".to_owned(),
        "conn_send_max_data=40_reordered_25_ignored_remaining=18".to_owned(),
        "shared_conn_recv_limit=20_blocked_then_replenished_to_32_remaining=11".to_owned(),
    ])
}

fn case_stream_concurrency_limits() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 2, 1, 1024, 1024);
    let _ = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi 0: {err}"))?;
    let _ = client
        .open_local_bidi()
        .map_err(|err| format!("open bidi 1: {err}"))?;
    expect_eq(
        "3rd local bidi rejected by MAX_STREAMS",
        &client.open_local_bidi(),
        &Err(StreamTableError::StreamLimitExceeded {
            direction: StreamDirection::Bidirectional,
            limit: 2,
        }),
    )?;

    let _ = client
        .open_local_uni()
        .map_err(|err| format!("open uni 0: {err}"))?;
    expect_eq(
        "2nd local uni rejected by MAX_STREAMS",
        &client.open_local_uni(),
        &Err(StreamTableError::StreamLimitExceeded {
            direction: StreamDirection::Unidirectional,
            limit: 1,
        }),
    )?;

    let mut server = StreamTable::new(StreamRole::Server, 4, 4, 1024, 1024);
    server.set_remote_stream_limits(2, 1);
    server
        .accept_remote_stream(StreamId(0))
        .map_err(|err| format!("accept remote bidi 0: {err}"))?;
    server
        .accept_remote_stream(StreamId(4))
        .map_err(|err| format!("accept remote bidi 1: {err}"))?;
    expect_eq(
        "remote bidi seq 2 rejected by remote MAX_STREAMS",
        &server.accept_remote_stream(StreamId(8)),
        &Err(StreamTableError::StreamLimitExceeded {
            direction: StreamDirection::Bidirectional,
            limit: 2,
        }),
    )?;
    server
        .accept_remote_stream(StreamId(2))
        .map_err(|err| format!("accept remote uni 0: {err}"))?;
    expect_eq(
        "remote uni seq 1 rejected by remote MAX_STREAMS",
        &server.accept_remote_stream(StreamId(6)),
        &Err(StreamTableError::StreamLimitExceeded {
            direction: StreamDirection::Unidirectional,
            limit: 1,
        }),
    )?;

    Ok(vec![
        "local_stream_limits_enforced=(bidi=2,uni=1)".to_owned(),
        "remote_stream_limits_enforced=(bidi=2,uni=1)".to_owned(),
    ])
}

fn case_per_type_initial_stream_windows() -> Result<Vec<String>, String> {
    let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
    client.set_initial_stream_windows(
        StreamWindows {
            local_bidi: 16,
            remote_bidi: 24,
            uni: 10,
        },
        StreamWindows {
            local_bidi: 32,
            remote_bidi: 20,
            uni: 12,
        },
    );

    let local_bidi = client
        .open_local_bidi()
        .map_err(|err| format!("open local bidi: {err}"))?;
    let local_uni = client
        .open_local_uni()
        .map_err(|err| format!("open local uni: {err}"))?;
    let remote_bidi = StreamId(1);
    client
        .accept_remote_stream(remote_bidi)
        .map_err(|err| format!("accept remote bidi: {err}"))?;
    let remote_uni = StreamId(3);
    client
        .accept_remote_stream(remote_uni)
        .map_err(|err| format!("accept remote uni: {err}"))?;

    expect_eq(
        "local bidi send window is 16",
        &client
            .stream_send_limit(local_bidi)
            .map_err(|err| format!("local_bidi limit: {err}"))?,
        &16,
    )?;
    expect_eq(
        "local uni send window is 10",
        &client
            .stream_send_limit(local_uni)
            .map_err(|err| format!("local_uni limit: {err}"))?,
        &10,
    )?;
    expect_eq(
        "remote bidi send window is 24",
        &client
            .stream_send_limit(remote_bidi)
            .map_err(|err| format!("remote_bidi limit: {err}"))?,
        &24,
    )?;

    expect_eq(
        "local uni write of 11 bytes rejected by 10-byte uni window",
        &client.write_stream_bytes(local_uni, Bytes::from(vec![b'u'; 11]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 11,
                remaining: 10,
            },
        ))),
    )?;
    expect_eq(
        "remote uni recv of 13 bytes rejected by 12-byte uni recv window",
        &client.receive_stream_bytes(remote_uni, 0, Bytes::from(vec![b'r'; 13]), false),
        &Err(StreamTableError::Stream(QuicStreamError::Flow(
            FlowControlError::Exhausted {
                attempted: 13,
                remaining: 12,
            },
        ))),
    )?;

    Ok(vec![
        "send_windows=(local_bidi=16,remote_bidi=24,uni=10)".to_owned(),
        "recv_windows=(local_bidi=32,remote_bidi=20,uni=12)".to_owned(),
        "per_type_window_isolation_enforced".to_owned(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_REV_A: &str = "1111111111111111111111111111111111111111";
    const TEST_REV_B: &str = "2222222222222222222222222222222222222222";
    const TEST_TARGET: &str = "x86_64-unknown-linux-gnu";

    fn verified_test_provenance(revision: Option<&str>) -> CaseProvenance {
        CaseProvenance {
            revision: revision.map(str::to_owned),
            target: TEST_TARGET.to_owned(),
            features: vec!["default".to_owned(), "full-runtime".to_owned()],
            runner: DEFAULT_RUNNER.to_owned(),
            implementation: ImplementationKind::NativeStream,
            implementation_target: NATIVE_IMPLEMENTATION_TARGET.to_owned(),
        }
    }

    fn model_only_sample_record(case_id: &str) -> CaseExecutionRecord {
        CaseExecutionRecord {
            case_id: case_id.to_owned(),
            rfc_section: "3.4".to_owned(),
            level: RequirementLevel::Must,
            stream_scope: StreamScope::Bidirectional,
            verdict: ExecutedVerdict::Pass,
            observed_transitions: vec!["simulated_state_machine_pass".to_owned()],
            failure_detail: None,
            provenance: CaseProvenance {
                revision: Some(TEST_REV_A.to_owned()),
                target: TEST_TARGET.to_owned(),
                features: vec!["default".to_owned(), "full-runtime".to_owned()],
                runner: "conformance_quic_stream_rfc9000".to_owned(),
                implementation: ImplementationKind::ModelOnly,
                implementation_target: "tests::conformance_quic_stream_rfc9000::StreamStateMachine"
                    .to_owned(),
            },
        }
    }

    fn parse_ci_kv(body: &str) -> BTreeMap<String, String> {
        body.lines()
            .filter_map(|line| {
                line.split_once('=')
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
            })
            .collect()
    }

    fn assert_cross_view_parity(report: &VerifiedConformanceReport) {
        let console = render_verified_report(report, "console", false).expect("console view");
        let ci = render_verified_report(report, "console", true).expect("ci view");
        let json = render_verified_report(report, "json", false).expect("json view");
        let md = render_verified_report(report, "md", false).expect("md view");

        // All four views must emit the exact same exit code.
        assert_eq!(console.exit_code, report.exit_code);
        assert_eq!(ci.exit_code, report.exit_code);
        assert_eq!(json.exit_code, report.exit_code);
        assert_eq!(md.exit_code, report.exit_code);

        // JSON view must preserve exact denominators, counts, identifiers, and provenance.
        let parsed: serde_json::Value = serde_json::from_str(&json.body).expect("valid JSON");
        assert_eq!(parsed["status"], report.status.as_str());
        assert_eq!(parsed["metrics_available"], report.metrics_available);
        assert_eq!(parsed["exit_code"], report.exit_code);
        assert_eq!(
            parsed["summary"]["expected_cases"],
            report.summary.expected_cases
        );
        assert_eq!(
            parsed["summary"]["executed_cases"],
            report.summary.executed_cases
        );
        assert_eq!(parsed["summary"]["passed"], report.summary.passed);
        assert_eq!(parsed["summary"]["failed"], report.summary.failed);
        assert_eq!(parsed["summary"]["unrun"], report.summary.unrun);
        assert_eq!(
            parsed["provenance"]["replay_command"],
            report.provenance.replay_command
        );

        let json_case_ids: Vec<&str> = parsed["cases"]
            .as_array()
            .expect("cases array")
            .iter()
            .map(|row| row["case_id"].as_str().expect("case_id string"))
            .collect();
        let expected_ids: Vec<&str> = NATIVE_STREAM_CATALOG.iter().map(|spec| spec.id).collect();
        assert_eq!(json_case_ids, expected_ids);

        // CI view must agree on every single denominator, count, ID list, and provenance field.
        let kv = parse_ci_kv(&ci.body);
        assert_eq!(kv["QUIC_CONFORMANCE_STATUS"], report.status.as_upper());
        assert_eq!(
            kv["QUIC_METRICS_AVAILABLE"],
            report.metrics_available.to_string()
        );
        assert_eq!(kv["QUIC_EXIT_CODE"], report.exit_code.to_string());
        assert_eq!(
            kv["QUIC_EXPECTED_CASES"],
            report.summary.expected_cases.to_string()
        );
        assert_eq!(
            kv["QUIC_EXECUTED_CASES"],
            report.summary.executed_cases.to_string()
        );
        assert_eq!(kv["QUIC_PASSED_CASES"], report.summary.passed.to_string());
        assert_eq!(kv["QUIC_FAILED_CASES"], report.summary.failed.to_string());
        assert_eq!(kv["QUIC_UNRUN_CASES"], report.summary.unrun.to_string());
        assert_eq!(
            kv["QUIC_FAILED_CASE_IDS"],
            display_id_list(&report.failed_case_ids)
        );
        assert_eq!(
            kv["QUIC_UNRUN_CASE_IDS"],
            display_id_list(&report.unrun_case_ids)
        );
        assert_eq!(
            kv["QUIC_REVISION"],
            display_opt(report.provenance.revision.as_deref())
        );
        assert_eq!(
            kv["QUIC_TARGET"],
            display_opt(report.provenance.target.as_deref())
        );
        assert_eq!(
            kv["QUIC_FEATURES"],
            display_features(&report.provenance.features)
        );
        assert_eq!(kv["QUIC_REPLAY_COMMAND"], report.provenance.replay_command);
        assert_eq!(
            kv["QUIC_MODEL_ONLY_CASES"],
            report.model_only_evidence.total_cases.to_string()
        );

        // Console view must contain identical denominators, counts, provenance, and every stable ID.
        assert!(
            console
                .body
                .contains(&format!("Status: {}", report.status.as_str()))
        );
        assert!(console.body.contains(&format!(
            "Expected Cases: {}",
            report.summary.expected_cases
        )));
        assert!(console.body.contains(&format!(
            "Executed Cases: {}",
            report.summary.executed_cases
        )));
        assert!(
            console
                .body
                .contains(&format!("Passed: {}", report.summary.passed))
        );
        assert!(
            console
                .body
                .contains(&format!("Failed: {}", report.summary.failed))
        );
        assert!(
            console
                .body
                .contains(&format!("Unrun: {}", report.summary.unrun))
        );
        assert!(console.body.contains(&format!(
            "Revision: {}",
            display_opt(report.provenance.revision.as_deref())
        )));
        assert!(console.body.contains(&format!(
            "Target: {}",
            display_opt(report.provenance.target.as_deref())
        )));
        assert!(console.body.contains(&format!(
            "Features: {}",
            display_features(&report.provenance.features)
        )));
        assert!(console.body.contains(&format!(
            "Replay Command: {}",
            report.provenance.replay_command
        )));
        for id in &expected_ids {
            assert!(console.body.contains(id), "console missing stable ID {id}");
        }

        // Markdown view must contain identical summary row, provenance, and every stable ID.
        let expected_md_row = format!(
            "| {} | {} | {} | {} | {} | {} |",
            report.summary.expected_cases,
            report.summary.executed_cases,
            report.summary.passed,
            report.summary.failed,
            report.summary.unrun,
            report.metrics_available,
        );
        assert!(
            md.body.contains(&expected_md_row),
            "markdown summary row mismatch:\n{}",
            md.body
        );
        assert!(
            md.body
                .contains(&format!("Status: {}", report.status.as_str()))
        );
        assert!(md.body.contains(&format!(
            "| Revision | `{}` |",
            display_opt(report.provenance.revision.as_deref())
        )));
        assert!(md.body.contains(&format!(
            "| Target | `{}` |",
            display_opt(report.provenance.target.as_deref())
        )));
        assert!(md.body.contains(&format!(
            "| Features | `{}` |",
            display_features(&report.provenance.features)
        )));
        assert!(md.body.contains(&format!(
            "| Replay Command | `{}` |",
            report.provenance.replay_command
        )));
        assert!(md.body.contains(&format!(
            "- Failed ({}): `{}`",
            report.summary.failed,
            display_id_list(&report.failed_case_ids)
        )));
        assert!(md.body.contains(&format!(
            "- Unrun ({}): `{}`",
            report.summary.unrun,
            display_id_list(&report.unrun_case_ids)
        )));
        for id in &expected_ids {
            assert!(md.body.contains(id), "markdown missing stable ID {id}");
        }

        // JSON report must round-trip cleanly through `parse_evidence_json` without regeneration.
        let reloaded = parse_evidence_json(&json.body).expect("reload evidence from JSON report");
        let re_verified = verify_and_aggregate(&reloaded, report.provenance.replay_command.clone());
        assert_eq!(re_verified, *report);
    }

    #[test]
    fn live_native_stream_suite_executes_bidi_and_uni_cases_and_passes_with_verified_provenance() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let bundle = execute_native_stream_suite(&provenance);
        assert_eq!(bundle.records.len(), NATIVE_STREAM_CATALOG.len());

        // Verify both bidirectional and unidirectional sessions executed with real transition witnesses.
        let bidi_count = bundle
            .records
            .iter()
            .filter(|rec| rec.stream_scope == StreamScope::Bidirectional)
            .count();
        let uni_count = bundle
            .records
            .iter()
            .filter(|rec| rec.stream_scope == StreamScope::Unidirectional)
            .count();
        assert!(
            bidi_count >= 8,
            "expected bidirectional cases, got {bidi_count}"
        );
        assert!(
            uni_count >= 5,
            "expected unidirectional cases, got {uni_count}"
        );

        for rec in &bundle.records {
            assert_eq!(
                rec.verdict,
                ExecutedVerdict::Pass,
                "case {} failed: {:?}",
                rec.case_id,
                rec.failure_detail
            );
            assert!(
                !rec.observed_transitions.is_empty(),
                "case {} missing observed transitions",
                rec.case_id
            );
            assert_eq!(
                rec.provenance.implementation,
                ImplementationKind::NativeStream
            );
            assert_eq!(
                rec.provenance.implementation_target,
                NATIVE_IMPLEMENTATION_TARGET
            );
            assert_eq!(rec.provenance.revision.as_deref(), Some(TEST_REV_A));
        }

        let report = verify_and_aggregate(&bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report.status, ReportStatus::Conformant);
        assert!(report.metrics_available);
        assert_eq!(report.conformant, Some(true));
        assert_eq!(report.exit_code, EXIT_CONFORMANT);
        assert_eq!(report.summary.expected_cases, NATIVE_STREAM_CATALOG.len());
        assert_eq!(report.summary.executed_cases, NATIVE_STREAM_CATALOG.len());
        assert_eq!(report.summary.passed, NATIVE_STREAM_CATALOG.len());
        assert_eq!(report.summary.failed, 0);
        assert_eq!(report.summary.unrun, 0);
        assert_eq!(report.summary.score_percent, Some(100.0));
        assert!(report.integrity_issues.is_empty());

        assert_cross_view_parity(&report);
    }

    #[test]
    fn omitted_required_case_leaves_verdict_incomplete_never_passing() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let mut bundle = execute_native_stream_suite(&provenance);
        let removed = bundle.records.pop().expect("non-empty suite");

        let report = verify_and_aggregate(&bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report.status, ReportStatus::Incomplete);
        assert!(!report.metrics_available);
        assert_eq!(report.conformant, None);
        assert_eq!(report.summary.score_percent, None);
        assert_eq!(report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(report.summary.expected_cases, NATIVE_STREAM_CATALOG.len());
        assert_eq!(
            report.summary.executed_cases,
            NATIVE_STREAM_CATALOG.len() - 1
        );
        assert_eq!(report.summary.passed, NATIVE_STREAM_CATALOG.len() - 1);
        assert_eq!(report.summary.failed, 0);
        assert_eq!(report.summary.unrun, 1);
        assert_eq!(report.unrun_case_ids, vec![removed.case_id]);
        assert!(
            report
                .integrity_issues
                .iter()
                .any(|issue| matches!(issue, IntegrityIssue::MissingRequiredCases { .. }))
        );

        assert_cross_view_parity(&report);
    }

    #[test]
    fn duplicate_passing_case_leaves_verdict_incomplete_even_with_full_catalog_or_replacement() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));

        // Variant A: duplicate added on top of all expected cases.
        let mut bundle_extra = execute_native_stream_suite(&provenance);
        let dup_id = bundle_extra.records[0].case_id.clone();
        bundle_extra.records.push(bundle_extra.records[0].clone());

        let report_extra = verify_and_aggregate(&bundle_extra, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report_extra.status, ReportStatus::Incomplete);
        assert!(!report_extra.metrics_available);
        assert_eq!(report_extra.conformant, None);
        assert_eq!(report_extra.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(report_extra.duplicate_case_ids, vec![dup_id.clone()]);
        assert_eq!(report_extra.summary.unrun, 0);
        assert_cross_view_parity(&report_extra);

        // Variant B: duplicate replaces a missing required case so total record count still equals catalog len.
        let mut bundle_swap = execute_native_stream_suite(&provenance);
        let omitted = bundle_swap.records.pop().expect("pop last");
        bundle_swap.records.push(bundle_swap.records[0].clone());
        assert_eq!(bundle_swap.records.len(), NATIVE_STREAM_CATALOG.len());

        let report_swap = verify_and_aggregate(&bundle_swap, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report_swap.status, ReportStatus::Incomplete);
        assert_eq!(report_swap.conformant, None);
        assert_eq!(report_swap.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(report_swap.duplicate_case_ids, vec![dup_id]);
        assert_eq!(report_swap.unrun_case_ids, vec![omitted.case_id]);
        assert_eq!(report_swap.summary.unrun, 1);
        assert_cross_view_parity(&report_swap);
    }

    #[test]
    fn mixed_revisions_leave_verdict_incomplete_never_passing() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let mut bundle = execute_native_stream_suite(&provenance);
        bundle.records[3].provenance.revision = Some(TEST_REV_B.to_owned());

        let report = verify_and_aggregate(&bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report.status, ReportStatus::Incomplete);
        assert!(!report.metrics_available);
        assert_eq!(report.conformant, None);
        assert_eq!(report.summary.score_percent, None);
        assert_eq!(report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(report.provenance.revision, None);
        assert!(report.integrity_issues.iter().any(|issue| {
            matches!(
                issue,
                IntegrityIssue::MixedRevisions { revisions }
                    if revisions == &vec![TEST_REV_A.to_owned(), TEST_REV_B.to_owned()]
            )
        }));

        assert_cross_view_parity(&report);
    }

    #[test]
    fn empty_run_and_unverifiable_revision_preserve_unavailable_output() {
        // Empty run.
        let empty_report = verify_and_aggregate(
            &EvidenceBundle { records: vec![] },
            LIVE_REPLAY_COMMAND.to_owned(),
        );
        assert_eq!(empty_report.status, ReportStatus::Unavailable);
        assert!(!empty_report.metrics_available);
        assert_eq!(empty_report.conformant, None);
        assert_eq!(empty_report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(
            empty_report.summary.expected_cases,
            NATIVE_STREAM_CATALOG.len()
        );
        assert_eq!(empty_report.summary.executed_cases, 0);
        assert_eq!(empty_report.summary.passed, 0);
        assert_eq!(empty_report.summary.failed, 0);
        assert_eq!(empty_report.summary.unrun, NATIVE_STREAM_CATALOG.len());
        assert_cross_view_parity(&empty_report);

        // Live execution without verifiable build revision (e.g. dirty checkout).
        let unverified_prov = verified_test_provenance(None);
        let unverified_bundle = execute_native_stream_suite(&unverified_prov);
        let unverified_report =
            verify_and_aggregate(&unverified_bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(unverified_report.status, ReportStatus::Unavailable);
        assert!(!unverified_report.metrics_available);
        assert_eq!(unverified_report.conformant, None);
        assert_eq!(unverified_report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert!(
            unverified_report
                .integrity_issues
                .iter()
                .any(|issue| matches!(issue, IntegrityIssue::UnverifiableRevision { .. }))
        );
        assert_cross_view_parity(&unverified_report);
    }

    #[test]
    fn model_only_results_remain_strictly_separate_from_native_verdicts() {
        // Model-only records alone must never produce a passing native score.
        let model_only_bundle = EvidenceBundle {
            records: vec![
                model_only_sample_record("RFC9000-3.4.1"),
                model_only_sample_record("RFC9000-3.4.2"),
                // Even attempting to reuse a native catalog ID under model-only must fail closed.
                model_only_sample_record(NATIVE_STREAM_CATALOG[0].id),
            ],
        };
        let model_only_report =
            verify_and_aggregate(&model_only_bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(model_only_report.status, ReportStatus::Unavailable);
        assert!(!model_only_report.metrics_available);
        assert_eq!(model_only_report.conformant, None);
        assert_eq!(model_only_report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(model_only_report.summary.executed_cases, 0);
        assert_eq!(model_only_report.summary.passed, 0);
        assert_eq!(model_only_report.summary.unrun, NATIVE_STREAM_CATALOG.len());
        assert_eq!(model_only_report.model_only_evidence.total_cases, 3);
        assert!(
            model_only_report
                .model_only_evidence
                .excluded_from_native_verdict
        );
        assert!(model_only_report.integrity_issues.iter().any(|issue| {
            matches!(
                issue,
                IntegrityIssue::ModelOnlyAttemptedNativeCaseIds { .. }
            )
        }));
        assert_cross_view_parity(&model_only_report);

        // Model-only records alongside a complete native run do not inflate native denominators.
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let mut mixed_bundle = execute_native_stream_suite(&provenance);
        mixed_bundle
            .records
            .push(model_only_sample_record("RFC9000-3.4.1"));
        mixed_bundle
            .records
            .push(model_only_sample_record("RFC9000-3.4.2"));
        let mixed_report = verify_and_aggregate(&mixed_bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(mixed_report.status, ReportStatus::Conformant);
        assert_eq!(
            mixed_report.summary.expected_cases,
            NATIVE_STREAM_CATALOG.len()
        );
        assert_eq!(mixed_report.summary.passed, NATIVE_STREAM_CATALOG.len());
        assert_eq!(mixed_report.model_only_evidence.total_cases, 2);
        assert_cross_view_parity(&mixed_report);
    }

    fn deliberately_wrong_reset_state_transition() -> Result<Vec<String>, String> {
        let mut client = StreamTable::new(StreamRole::Client, 4, 4, 1024, 1024);
        let id = client
            .open_local_bidi()
            .map_err(|err| format!("open bidi: {err}"))?;
        client
            .write_stream_bytes(id, Bytes::from_static(b"payload"), false)
            .map_err(|err| format!("write payload: {err}"))?;
        client
            .reset_stream_send(id, 42, 7)
            .map_err(|err| format!("reset send: {err}"))?;
        // Deliberately wrong expectation: a write after RESET_STREAM is illegal per RFC 9000 §3.1,
        // so expecting Ok(()) surfaces a real executed state-transition failure.
        let post_reset = client.write_stream_bytes(id, Bytes::from_static(b"illegal"), false);
        expect_eq(
            "deliberately wrong transition expected post-reset write to succeed",
            &post_reset,
            &Ok(()),
        )?;
        Ok(vec!["unexpectedly_succeeded".to_owned()])
    }

    #[test]
    fn deliberately_wrong_state_transition_surfaces_as_real_failure_across_all_views() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let target_case_id = "RFC9000-3.1-LOCAL-RESET-SEND-DROPS-PENDING-AND-BLOCKS-WRITES";

        let records: Vec<CaseExecutionRecord> = NATIVE_STREAM_CATALOG
            .iter()
            .map(|spec| {
                let override_fn = (spec.id == target_case_id).then_some(
                    deliberately_wrong_reset_state_transition
                        as fn() -> Result<Vec<String>, String>,
                );
                execute_catalog_case(*spec, &provenance, override_fn)
            })
            .collect();

        let report =
            verify_and_aggregate(&EvidenceBundle { records }, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report.status, ReportStatus::NonConformant);
        assert!(report.metrics_available);
        assert_eq!(report.conformant, Some(false));
        assert_eq!(report.exit_code, EXIT_NON_CONFORMANT);
        assert_eq!(report.summary.expected_cases, NATIVE_STREAM_CATALOG.len());
        assert_eq!(report.summary.executed_cases, NATIVE_STREAM_CATALOG.len());
        assert_eq!(report.summary.passed, NATIVE_STREAM_CATALOG.len() - 1);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(report.summary.unrun, 0);
        assert_eq!(report.failed_case_ids, vec![target_case_id.to_owned()]);
        assert!(report.unrun_case_ids.is_empty());
        assert!(report.integrity_issues.is_empty());

        let failed_row = report
            .cases
            .iter()
            .find(|row| row.case_id == target_case_id)
            .expect("failed case row");
        assert_eq!(failed_row.status, CaseReportStatus::Fail);
        assert!(
            failed_row
                .failure_detail
                .as_deref()
                .is_some_and(|detail| detail.contains("SendStopped")),
            "expected native SendStopped diagnostic, got {:?}",
            failed_row.failure_detail
        );

        assert_cross_view_parity(&report);
    }

    #[test]
    fn unknown_format_errors_without_rendering_static_scores() {
        let report = verify_and_aggregate(
            &EvidenceBundle { records: vec![] },
            LIVE_REPLAY_COMMAND.to_owned(),
        );
        let error =
            render_verified_report(&report, "xml", false).expect_err("unknown format should fail");
        assert_eq!(error, "Unknown format: xml");

        let cli_err = parse_cli_args(&["--format=xml".to_owned()])
            .expect_err("CLI parser should reject unknown format");
        assert_eq!(cli_err, "Unknown format: xml");
    }

    #[test]
    fn unreadable_input_file_fails_closed_across_all_views() {
        let path = "/nonexistent/asupersync/quic_conformance_evidence.json";
        for args in [
            vec![format!("--input={path}")],
            vec![format!("--input={path}"), "--ci".to_owned()],
            vec![format!("--input={path}"), "--format=json".to_owned()],
            vec![format!("--input={path}"), "--format=md".to_owned()],
        ] {
            let rendered =
                run_cli(&args).expect("unreadable input should render unavailable report");
            assert_eq!(rendered.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
            assert!(
                rendered.body.contains("unavailable") || rendered.body.contains("UNAVAILABLE"),
                "expected unavailable status in output for {args:?}:\n{}",
                rendered.body
            );
        }
    }

    #[test]
    fn unknown_case_id_missing_witness_and_mixed_target_or_features_leave_verdict_incomplete() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));

        // Unknown case ID.
        let mut with_unknown = execute_native_stream_suite(&provenance);
        let mut extra = with_unknown.records[0].clone();
        extra.case_id = "RFC9000-99.9-FABRICATED-CASE".to_owned();
        with_unknown.records.push(extra);
        let report_unknown = verify_and_aggregate(&with_unknown, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report_unknown.status, ReportStatus::Incomplete);
        assert_eq!(report_unknown.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(
            report_unknown.unknown_case_ids,
            vec!["RFC9000-99.9-FABRICATED-CASE".to_owned()]
        );
        assert_cross_view_parity(&report_unknown);

        // Missing execution witness.
        let mut no_witness = execute_native_stream_suite(&provenance);
        no_witness.records[1].observed_transitions.clear();
        let report_no_witness = verify_and_aggregate(&no_witness, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report_no_witness.status, ReportStatus::Incomplete);
        assert_eq!(report_no_witness.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert!(
            report_no_witness
                .integrity_issues
                .iter()
                .any(|issue| { matches!(issue, IntegrityIssue::MissingExecutionWitness { .. }) })
        );
        assert_cross_view_parity(&report_no_witness);

        // Mixed targets and mixed features.
        let mut mixed_env = execute_native_stream_suite(&provenance);
        mixed_env.records[2].provenance.target = "aarch64-apple-darwin".to_owned();
        mixed_env.records[4].provenance.features = vec!["full-runtime".to_owned()];
        let report_mixed_env = verify_and_aggregate(&mixed_env, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report_mixed_env.status, ReportStatus::Incomplete);
        assert_eq!(report_mixed_env.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert!(
            report_mixed_env
                .integrity_issues
                .iter()
                .any(|issue| matches!(issue, IntegrityIssue::MixedTargets { .. }))
        );
        assert!(
            report_mixed_env
                .integrity_issues
                .iter()
                .any(|issue| matches!(issue, IntegrityIssue::MixedFeatures { .. }))
        );
        assert_cross_view_parity(&report_mixed_env);
    }

    #[test]
    fn duplicate_passing_record_cannot_mask_failing_execution_for_same_case() {
        let provenance = verified_test_provenance(Some(TEST_REV_A));
        let mut bundle = execute_native_stream_suite(&provenance);
        let mut failing_copy = bundle.records[0].clone();
        failing_copy.verdict = ExecutedVerdict::Fail;
        failing_copy.failure_detail = Some("injected state mismatch".to_owned());
        bundle.records.push(failing_copy);

        let report = verify_and_aggregate(&bundle, LIVE_REPLAY_COMMAND.to_owned());
        assert_eq!(report.status, ReportStatus::Incomplete);
        assert_eq!(report.exit_code, EXIT_INCOMPLETE_OR_UNAVAILABLE);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(
            report.failed_case_ids,
            vec![bundle.records[0].case_id.clone()]
        );
        assert_eq!(
            report.duplicate_case_ids,
            vec![bundle.records[0].case_id.clone()]
        );
        assert_cross_view_parity(&report);
    }
}
