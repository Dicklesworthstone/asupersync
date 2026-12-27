//! Experimental: not used by the runtime. Agent swarm control plane for high-core
//! AI workloads.
//!
//! No program of this crate runs it (br-asupersync-bi2462.287).
//!
//! This module provides coordination and handoff mechanisms for multi-agent
//! software development workflows, including safe session resumption after
//! compaction and agent coordination protocols.

pub mod control_plane;
pub mod handoff_verifier;
pub mod release_proof_aggregator;

pub use handoff_verifier::{
    BeadClaim, BeadStatus, BlockerInfo, BlockerType, CommitInfo, ConflictInfo, ConflictSeverity,
    CoordinationRequirement, CoordinationType, DirtyPathSummary, DocReceipt, FileReservation,
    GitState, HandoffCapsule, HandoffDecision, HandoffVerifier, InboxState, MessagePriority,
    MessageRef, ProofCommand, ProofCommandType, RefreshTarget, RiskAssessment, RiskCategory,
    RiskLevel, SafetyViolation, SessionMetadata, SessionType, StalenessThresholds,
    ViolationCategory,
};

pub use release_proof_aggregator::{
    AggregatorConfig, AggregatorError, AggregatorMetrics, BlockerRecord, CommitRecord,
    FileReservation as ProofFileReservation, GitRef, HandoffStatus, LeaseReceipt, ProofStatus,
    ProofSummary, RchCommandRecord, ReleaseProofAggregator, ReleaseProofRecord,
};

pub use control_plane::{
    AdmissionController, AdmissionPriority, AdmissionRejectionReason, AgentAdmissionRequest,
    AgentAdmissionResult, AgentAuthPolicy, AgentId, AgentSession, AgentStatus,
    AgentSwarmControlPlane, ControlPlaneConfig, ControlPlaneMetrics, LaneId, LaneStatus,
    PressureMonitor, ResourceRequirements, ResourceUsage, SessionId, SystemPressure,
    ValidationCoordinator, ValidationLane, ValidationType,
};
