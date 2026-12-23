//! Tracing infrastructure for deterministic replay.
//!
//! This module provides structured tracing for the runtime, enabling:
//!
//! - Deterministic replay of executions
//! - Debugging and analysis of concurrent behavior
//! - Mazurkiewicz trace semantics for DPOR
//! - Geodesic normalization for minimal-entropy canonical traces
//!
//! # Quick Start: Trace Normalization
//!
//! ```ignore
//! use asupersync::trace::{normalize_trace_default, trace_switch_cost};
//!
//! // Record a trace...
//! let events: Vec<TraceEvent> = /* captured trace */;
//!
//! // Normalize for canonical replay (minimizes context switches)
//! let (normalized, result) = normalize_trace_default(&events);
//! println!("Reduced switches from {} to {}",
//!     trace_switch_cost(&events), result.switch_count);
//! ```
//!
//! # Submodules
//!
//! - [`event`]: Observability trace events for debugging and analysis
//! - [`replay`]: Compact replay events for deterministic record/replay
//! - [`recorder`]: Trace recorder for Lab runtime instrumentation
//! - [`replayer`]: Trace replayer for deterministic replay with stepping support
//! - [`file`](mod@file): Binary file format for trace persistence
//! - [`recovery`]: Explicit bounded salvage of unfinished crash traces
//! - [`verified`]: Pre-verified streaming replay and content-bound checkpoints
//! - [`buffer`]: Ring buffer for recent events
//! - [`format`](mod@format): Output formatting utilities
//! - [`streaming`]: Streaming replay for large traces with O(1) memory
//! - [`integrity`]: Trace file integrity verification
//! - [`filter`]: Trace event filtering during recording
//! - [`compat`]: Forward/backward compatibility and migration support
//! - [`independence`]: Independence relation over trace events for DPOR
//! - [`canonicalize`](mod@canonicalize): Foata normal form for trace equivalence classes
//! - [`geodesic`]: Low-switch-cost schedule normalization
//! - [`dpor`]: DPOR race detection and backtracking
//! - [`tla_export`]: TLA+ export for model checking

pub mod boundary;
pub mod buffer;
pub mod canonicalize;
#[cfg(feature = "full-runtime")]
pub mod capture;
pub mod causality;
pub mod certificate;
#[cfg(feature = "full-runtime")]
pub mod compat;
pub mod compression;
#[cfg(feature = "full-runtime")]
pub mod crashpack;
#[cfg(feature = "full-runtime")]
pub mod delta_debug;
pub mod distributed;
#[cfg(feature = "full-runtime")]
pub mod divergence;
pub mod dpor;
#[cfg(test)]
mod dpor_metamorphic_tests;
pub mod event;
pub mod event_structure;
#[cfg(feature = "full-runtime")]
pub mod file;
pub mod filter;
pub mod format;
pub mod geodesic;
pub mod gf2;
#[cfg(feature = "full-runtime")]
pub mod incident;
pub mod independence;
#[cfg(feature = "full-runtime")]
pub mod integrity;
pub mod lifecycle;
#[allow(
    dead_code,
    reason = "A2 keeps the owned LZ4 codec private and inactive until A4 integration"
)]
mod lz4_block;
#[cfg(any(feature = "fuzz", feature = "test-internals"))]
#[doc(hidden)]
pub use lz4_block::harness as lz4_harness;
pub mod minimizer;
#[cfg(feature = "full-runtime")]
pub mod raptorq_journal;
#[cfg(feature = "full-runtime")]
pub mod raptorq_journal_writer;
#[cfg(feature = "full-runtime")]
pub mod recorder;
#[cfg(feature = "full-runtime")]
pub mod recovery;
pub mod refinement_firewall;
#[cfg(feature = "full-runtime")]
pub mod replay;
#[cfg(feature = "full-runtime")]
pub mod replayer;
pub mod scoring;
#[cfg(feature = "full-runtime")]
pub mod streaming;
pub mod tla_export;
#[cfg(feature = "full-runtime")]
pub mod verified;

pub use boundary::{SquareComplex, matmul_gf2};
pub use buffer::{TraceBuffer, TraceBufferHandle};
pub use canonicalize::{
    FoataTrace, TraceEventKey, TraceMonoid, canonicalize, trace_event_key, trace_fingerprint,
};
#[cfg(feature = "full-runtime")]
pub use capture::{ScheduleCaptureError, ScheduleCaptureSnapshot, SchedulerEventContext};
pub use causality::{CausalOrderVerifier, CausalityViolation, CausalityViolationKind};
pub use certificate::{
    CertificateVerifier, TraceCertificate, VerificationResult as CertificateVerificationResult,
};
#[cfg(feature = "full-runtime")]
pub use compat::{
    CompatEvent, CompatEventIterator, CompatReader, CompatStats, CompatibilityResult,
    MIN_SUPPORTED_SCHEMA_VERSION, TraceMigration, TraceMigrator, check_schema_compatibility,
};
pub use compression::{CompressedTrace, Level as CompressionLevel, compress as compress_trace};
#[cfg(feature = "full-runtime")]
pub use crashpack::{
    CRASHPACK_SCHEMA_VERSION, CrashPack, CrashPackBuilder, CrashPackConfig, CrashPackManifest,
    EvidenceEntrySnapshot, FailureInfo, FailureOutcome, SupervisionSnapshot,
};
#[cfg(feature = "full-runtime")]
pub use delta_debug::{
    DeltaDebugConfig, DeltaDebugResult, MinimizationStats, generate_narrative,
    minimize as delta_debug_minimize,
};
#[cfg(feature = "full-runtime")]
pub use divergence::{
    AffectedEntities, DiagnosticConfig, DivergenceCategory, DivergenceReport, EventSummary,
    MinimizationConfig, MinimizationResult, diagnose_divergence, diagnose_replay_trace_divergence,
    minimal_divergent_prefix, minimize_divergent_prefix, replay_traces_foata_equivalent,
};
pub use dpor::{
    BacktrackPoint, DetectedRace, HappensBeforeGraph, Race, RaceAnalysis, RaceDetector, RaceKind,
    RaceReport, ResourceRaceDistribution, SleepSet, TraceCoverageAnalysis, detect_hb_races,
    detect_races, estimated_classes, racing_events, trace_coverage_analysis,
};
#[cfg(feature = "full-serialization")]
pub use event::decode_browser_trace_schema;
pub use event::{
    BROWSER_TRACE_SCHEMA_VERSION, BrowserCaptureMetadata, BrowserCaptureSource,
    BrowserTraceCategory, BrowserTraceCompatibility, BrowserTraceEventSpec, BrowserTraceSchema,
    TRACE_EVENT_SCHEMA_VERSION, TraceData, TraceEvent, TraceEventKind,
    browser_trace_category_for_kind, browser_trace_category_name, browser_trace_log_fields,
    browser_trace_log_fields_with_capture, browser_trace_schema_v1, redact_browser_trace_event,
    validate_browser_trace_schema,
};
pub use event_structure::{
    Event, EventId, EventStructure, HdaCell, HdaComplex, OwnerKey, TracePoset,
};
#[cfg(feature = "full-runtime")]
pub use file::{
    CompressionMode, FLAG_CHECKSUMMED, TRACE_CHECKSUM_LEN, TRACE_FILE_VERSION, TRACE_MAGIC,
    TraceContainerLimits, TraceEventIterator, TraceFileConfig, TraceFileError,
    TraceFileMigrationReceipt, TraceReader, TraceRecovery, TraceRecoveryStatus, TraceWriter,
    migrate_trace_file, read_trace, recover_trace_prefix, write_trace,
};
pub use filter::{EventCategory, FilterBuilder, FilterableEvent, TraceFilter};
#[cfg(feature = "test-internals")]
pub use geodesic::{DecisionEntry, DecisionLedger, normalize_with_ledger};
pub use geodesic::{
    GeodesicAlgorithm, GeodesicConfig, GeodesicResult, count_switches, is_valid_linear_extension,
    normalize as geodesic_normalize,
};
pub use gf2::{BitVec, BoundaryMatrix, PersistencePairs, ReducedMatrix};
#[cfg(feature = "full-runtime")]
pub use incident::{
    INCIDENT_BUNDLE_SCHEMA_VERSION, INCIDENT_MINIMIZED_REPRO_SCHEMA_VERSION,
    INCIDENT_PROOF_REPORT_SCHEMA_VERSION, INCIDENT_REGRESSION_PROOF_SCHEMA_VERSION,
    INCIDENT_REPLAY_PACKAGE_SCHEMA_VERSION, IncidentBundle, IncidentCommand, IncidentDeterminism,
    IncidentEnvVar, IncidentMinimizedReplayRepro, IncidentOracleKind, IncidentPrivacy,
    IncidentPrivacyClass, IncidentProofEvidenceQuality, IncidentProofReport,
    IncidentProofReportGateConfig, IncidentProofReportStatus, IncidentProofReportValidationIssue,
    IncidentProofReportValidationIssueKind, IncidentProofReportValidationReport,
    IncidentProofSupportClass, IncidentProvenance, IncidentRedactionStatus,
    IncidentRegressionPromotionBlock, IncidentRegressionPromotionBlockKind,
    IncidentRegressionPromotionPolicy, IncidentRegressionPromotionReport,
    IncidentRegressionPromotionVerdict, IncidentRegressionProofArtifact,
    IncidentRegressionProofCommand, IncidentRegressionProofTarget, IncidentReplayBlockReason,
    IncidentReplayBlockReasonKind, IncidentReplayCanonicalization, IncidentReplayImportReport,
    IncidentReplayImportVerdict, IncidentReplayMinimizationConfig, IncidentReplayMinimizationIssue,
    IncidentReplayMinimizationIssueKind, IncidentReplayMinimizationReport,
    IncidentReplayMinimizationSummary, IncidentReplayMinimizationVerdict, IncidentReplayOracle,
    IncidentReplayPackage, IncidentReplayShrinkStep, IncidentReplayShrinkStepKind,
    IncidentReplaySource, IncidentReplaySourceRole, IncidentSource, IncidentSourceKind,
    IncidentValidationIssue, IncidentValidationIssueKind, IncidentValidationReport,
    IncidentValidationVerdict, build_incident_proof_report, compiled_feature_flags,
    import_incident_bundle_json, incident_content_hash, minimize_incident_replay_package,
    promote_minimized_incident_repro, render_incident_proof_report_summary,
    validate_incident_proof_report, validate_incident_proof_report_json,
};
pub use independence::{
    AccessMode, Resource, ResourceAccess, accesses_conflict, independent, resource_footprint,
};
#[cfg(feature = "full-runtime")]
pub use integrity::{
    IntegrityIssue, IssueSeverity, VerificationOptions, VerificationResult, find_first_corruption,
    is_trace_valid_quick, verify_trace,
};
#[cfg(feature = "full-serialization")]
pub use lifecycle::decode_and_check_lifecycle_trace_json;
pub use lifecycle::{
    BudgetChargeKind, DEFAULT_LIFECYCLE_OBSERVATION_CAPACITY, DivergentScheduleArtifact,
    FormalLifecycleCheckOptions, FormalLifecycleVerdict, LifecycleAbortReason,
    LifecycleAuditReport, LifecycleCancelKind, LifecycleCaseReport, LifecycleCaseStatus,
    LifecycleEvent, LifecycleEventKind, LifecycleObligationKind, LifecycleObservationConfig,
    LifecycleObserverHandle, LifecycleRegionState, LifecycleRuleMismatch, LifecycleRuntimeKind,
    LifecycleSeedSweepReport, LifecycleSeverity, LifecycleTraceSnapshot, RegionTransitionCause,
    SlotIdentity, TaskRetirementMode, check_lifecycle_trace, run_lifecycle_seed_sweep,
};
pub use minimizer::{
    MinimizationReport, MinimizationStep, ScenarioElement, StepKind, TraceMinimizer,
    generate_narrative as generate_scenario_narrative,
};
#[cfg(feature = "full-runtime")]
pub use recorder::{
    DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_MEMORY, LimitAction, LimitKind, LimitReached,
    RecorderConfig, TraceRecorder, TraceRecording, TraceRecordingError, TraceRecordingStatus,
};
#[cfg(feature = "full-runtime")]
pub use recovery::{
    CrashRecovery, CrashRecoveryLimits, CrashRecoveryStop, recover_crashed_trace_prefix,
};
pub use refinement_firewall::{
    RefinementFirewallReport, RefinementViolation, check_refinement_firewall,
    first_counterexample_prefix, first_refinement_violation, verify_refinement_firewall,
};
#[cfg(feature = "full-runtime")]
pub use replay::{
    CompactRegionId, CompactTaskId, ProductionSchedule, ProjectionError, ProjectionOptions,
    ProjectionSummary, REPLAY_SCHEMA_VERSION, ReplayEvent, ReplayTrace, ReplayTraceError,
    TraceMetadata,
};
#[cfg(feature = "full-runtime")]
pub use replayer::{
    Breakpoint, BrowserReplayReport, DivergenceError, ReplayError, ReplayMode, TraceReplayer,
};
pub use scoring::{
    ClassId, EvidenceEntry, EvidenceLedger, TopologicalScore, score_boundary_matrix,
    score_persistence, seed_fingerprint,
};
#[cfg(feature = "full-runtime")]
pub use streaming::{
    EvidenceDeliveryError, EvidenceOverflowPolicy, EvidenceSinkDecision, ReplayCheckpoint,
    ReplayProgress, StreamingReplayError, StreamingReplayResult, StreamingReplayer,
    TraceEvidenceChunk, TraceEvidenceSink, TraceEvidenceStreamConfig, TraceEvidenceStreamStats,
    TraceEvidenceStreamer, VerifiedEvidenceDelivery,
};
pub use tla_export::{TlaExporter, TlaModule, TlaStateSnapshot};
#[cfg(feature = "full-runtime")]
pub use verified::{
    TraceReadLimits, VerifiedReplayCheckpoint, VerifiedReplayPrefixCheckpoint, VerifiedTraceError,
    VerifiedTraceReader,
};

// ============================================================================
// Convenience API for geodesic normalization
// ============================================================================

/// Normalize a trace for canonical, low-switch-cost replay.
///
/// This is a convenience wrapper that:
/// 1. Builds a [`TracePoset`] from the events
/// 2. Applies geodesic normalization to minimize owner switches
/// 3. Returns the reordered events in the normalized schedule
///
/// The normalized trace is a valid linear extension of the dependency DAG
/// (respects all happens-before relationships) while minimizing context switches.
///
/// # Arguments
///
/// * `events` - The trace events to normalize
/// * `config` - Configuration for the normalization algorithm
///
/// # Returns
///
/// A tuple of `(normalized_events, result)` where:
/// - `normalized_events` is the reordered trace
/// - `result` contains statistics about the normalization (switch count, algorithm used)
///
/// # Example
///
/// ```ignore
/// use asupersync::trace::{normalize_trace, GeodesicConfig};
///
/// let (normalized, result) = normalize_trace(&events, &GeodesicConfig::default());
/// println!("Switch count: {} (using {:?})", result.switch_count, result.algorithm);
/// ```
#[must_use]
pub fn normalize_trace(
    events: &[TraceEvent],
    config: &GeodesicConfig,
) -> (Vec<TraceEvent>, GeodesicResult) {
    let poset = TracePoset::from_trace(events);
    let result = geodesic_normalize(&poset, config);

    let normalized: Vec<TraceEvent> = result
        .schedule
        .iter()
        .map(|&idx| events[idx].clone())
        .collect();

    (normalized, result)
}

/// Normalize a trace using default configuration.
///
/// Convenience wrapper for [`normalize_trace`] with [`GeodesicConfig::default()`].
#[must_use]
pub fn normalize_trace_default(events: &[TraceEvent]) -> (Vec<TraceEvent>, GeodesicResult) {
    normalize_trace(events, &GeodesicConfig::default())
}

/// Compute the switch cost of a trace (number of owner changes between adjacent events).
///
/// This is useful for comparing traces before and after normalization.
#[must_use]
pub fn trace_switch_cost(events: &[TraceEvent]) -> usize {
    if events.len() < 2 {
        return 0;
    }

    events
        .windows(2)
        .filter(|w| OwnerKey::for_event(&w[0]) != OwnerKey::for_event(&w[1]))
        .count()
}

#[cfg(test)]
#[path = "mod_normalize_tests_inline_tests.rs"]
mod normalize_tests;
