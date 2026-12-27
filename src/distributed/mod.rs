//! Distributed region encoding, symbol distribution, recovery, and consensus.
//!
//! This module implements encoding of distributed region state into
//! RaptorQ symbols, their distribution to replicas, and recovery of
//! region state from collected symbols. It builds on the state model
//! from [`crate::record::distributed_region`] and the symbol types
//! from [`crate::types::symbol`].
//!
//! Additionally provides an experimental PBFT consensus implementation.
//! The normal case, view changes, checkpoints and log pruning exist, but the
//! caller has to start a view change, the signed transport refuses its messages,
//! and nothing survives a restart. Do not rely on it for Byzantine fault
//! tolerance. See [`consensus`] for the supported boundary.
//!
//! # Modules
//!
//! - `snapshot`: Serializable region state snapshots
//! - [`encoding`]: RaptorQ encoding pipeline for snapshots
//! - [`assignment`]: Symbol-to-replica assignment strategies
//! - [`consistent_hash`]: Deterministic consistent hash ring
//! - [`distribution`]: Quorum-based symbol distribution
//! - [`recovery`]: Region recovery protocol
//! - [`bridge`]: Local-to-distributed region bridge
//! - [`consensus`]: Experimental PBFT consensus
//! - [`membership`]: SWIM-style cluster membership and failure detection

pub mod adaptive_layout;
pub mod anti_entropy;
pub mod assignment;
pub mod bridge;
pub mod computation_schema;
pub mod consensus;
pub mod consistent_hash;
pub mod distribution;
pub mod encoding;
pub mod global_names;
pub mod membership;
/// Structured ownership of prevalidated native distributed services.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub mod node;
pub mod recovery;
pub mod snapshot;
pub mod symbol_service;

pub use adaptive_layout::{AdaptiveLayoutConfig, BlockLayoutChoice, PathQuality};
pub use anti_entropy::{DiffKind, DiffReport, KeyDiff, MerkleRangeTree};
pub use assignment::{AssignmentStrategy, ReplicaAssignment, SymbolAssigner};
pub use bridge::{
    BridgeConfig, CloseResult, ConflictResolution, DistributedToLocal, EffectiveState,
    LocalToDistributed, RegionBridge, RegionMode, SyncMode, SyncResult, SyncState, UpgradeResult,
};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub use bridge::{ReplicaSync, ReplicaSyncError, ReplicaSyncResult};
pub use computation_schema::{
    ComputationRegistryFingerprint, ComputationSchemaRegistry, ComputationSchemaRegistryError,
    HasSchema, RegisteredComputationSchema, SchemaDescriptor, SchemaFingerprint, SchemaMismatch,
    SchemaMismatchKind,
};
pub use consensus::{
    ConsensusBatch, ConsensusError, ConsensusRequest, ConsensusResponse, MessageDigest, PbftConfig,
    PbftConsensus, PbftNode, PbftState, PhaseKind, ReplicaId, SequenceNumber, ViewNumber,
};
pub use consistent_hash::{BoundedLoadConfig, BoundedLoadDecision, BoundedLoadFallback, HashRing};
pub use distribution::{
    DistributionConfig, DistributionMetrics, DistributionResult, ReplicaAck, ReplicaFailure,
    SymbolDistributor,
};
pub use encoding::{
    ADAPTIVE_BLOCK_LAYOUT_POLICY_ID, EncodedState, EncodingConfig, EncodingError,
    EncodingLayoutDecision, PathQualitySnapshot, STATIC_BLOCK_LAYOUT_POLICY_ID, StateEncoder,
};
pub use membership::{
    MemberState, MembershipEvent, MembershipKind, Swim, SwimConfig, SwimConfigError,
};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub use node::{
    NativeDistributedClient, NativeDistributedComponent, NativeDistributedComponentResult,
    NativeDistributedDiscoveryHandle, NativeDistributedDiscoveryResult,
    NativeDistributedDiscoveryStartError, NativeDistributedNode, NativeDistributedNodeReport,
    NativeDistributedNodeStartError, NativeDistributedNodeStartFailure,
    NativeDistributedNodeStopCause, NativeDistributedOutboundConfig,
    NativeDistributedOutboundError, NativeDistributedOutboundReport, NativeDistributedRemoteError,
    NativeDistributedRemoteHandle, NativeDistributedRemoteResult, NativeDistributedSymbolConfig,
    NativeDistributedSymbolError, NativeDistributedSymbolReport, NativeDistributedSymbolRoute,
    NativeDistributedSymbolTransport, NativeDistributedTypedRemoteError,
    NativeDistributedTypedRemoteHandle, NativeDistributedTypedRemoteReport,
    NativeDistributedTypedRemoteResult, NativeListenerResult, NativeMembershipResult,
};
pub use recovery::{
    CollectedSymbol, CollectionConsistency, CollectionMetrics, RecoveryCollector, RecoveryConfig,
    RecoveryDecodingConfig, RecoveryOrchestrator, RecoveryPhase, RecoveryProgress, RecoveryResult,
    RecoveryTrigger, StateDecoder,
};
pub use snapshot::{BudgetSnapshot, RegionSnapshot, SnapshotError, TaskSnapshot, TaskState};

#[cfg(test)]
mod tests;

/// Checked child-region ownership for ordinary named remote invocations.
pub mod remote_owned;
