//! Bridge between local and distributed region operations.
//!
//! Provides transparent upgrade paths from local to distributed operation,
//! lifecycle synchronization between local and distributed state machines,
//! and type conversions that preserve structured concurrency guarantees.
//!
//! # Architecture
//!
//! ```text
//! RegionRecord ↔ RegionBridge ↔ DistributedRegionRecord
//! ```

#![allow(clippy::result_large_err)]

use crate::sync::atomic::{AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::time::Duration;

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use super::distribution::SymbolDistributor;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use super::encoding::{EncodedState, EncodingError, StateEncoder};
use super::snapshot::{BudgetSnapshot, RegionSnapshot, TaskSnapshot, TaskState};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use super::symbol_service::RemoteSymbolTransport;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use super::symbol_service::checkpoint::{
    CheckpointAuthority, CheckpointConfig, CheckpointError, ReplicatedCheckpoint,
};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use super::symbol_service::recovery::SnapshotIdentity;
use crate::error::{Error, ErrorKind};
use crate::record::distributed_region::{
    ConflictResolutionResult, ConsistencyLevel, DistributedRegionConfig, DistributedRegionRecord,
    DistributedRegionState, ReplicaInfo, StateTransition, TransitionReason,
};
use crate::record::region::{RegionRecord, RegionState};
use crate::remote::NodeId;
use crate::security::AuthKey;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use crate::security::SecurityContext;
use crate::trace::distributed::vclock::{CausalOrder, VectorClock};
use crate::types::budget::Budget;
use crate::types::cancel::CancelReason;
use crate::types::{RegionId, TaskId, Time};

// ---------------------------------------------------------------------------
// RegionMode
// ---------------------------------------------------------------------------

/// Operating mode for a region.
///
/// Determines whether a region operates locally or with distributed
/// replication. Can be promoted (but not demoted) during the region's
/// lifetime.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RegionMode {
    /// Local operation only — no replication.
    #[default]
    Local,
    /// Distributed operation with configurable replication.
    Distributed {
        /// Number of replicas.
        replication_factor: u32,
        /// Consistency level for operations.
        consistency: ConsistencyLevel,
    },
    /// Hybrid mode — local primary with async replication.
    Hybrid {
        /// Number of backup replicas.
        replication_factor: u32,
        /// Maximum replication lag before blocking.
        max_lag: Duration,
    },
}

impl RegionMode {
    /// Creates a local-only mode.
    #[must_use]
    pub const fn local() -> Self {
        Self::Local
    }

    /// Creates a distributed mode with quorum consistency.
    #[must_use]
    pub fn distributed(replication_factor: u32) -> Self {
        assert!(
            replication_factor > 0,
            "distributed region mode requires at least one replica"
        );
        Self::Distributed {
            replication_factor,
            consistency: ConsistencyLevel::Quorum,
        }
    }

    /// Creates a hybrid mode with async replication.
    #[must_use]
    pub fn hybrid(replication_factor: u32) -> Self {
        assert!(
            replication_factor > 0,
            "hybrid region mode requires at least one replica"
        );
        Self::Hybrid {
            replication_factor,
            max_lag: Duration::from_secs(5),
        }
    }

    fn assert_valid(self) {
        match self {
            Self::Local => {}
            Self::Distributed {
                replication_factor, ..
            } => assert!(
                replication_factor > 0,
                "distributed region mode requires at least one replica"
            ),
            Self::Hybrid {
                replication_factor, ..
            } => assert!(
                replication_factor > 0,
                "hybrid region mode requires at least one replica"
            ),
        }
    }

    const fn min_quorum(replication_factor: u32, consistency: ConsistencyLevel) -> u32 {
        match consistency {
            ConsistencyLevel::One | ConsistencyLevel::Local => 1,
            ConsistencyLevel::Quorum => (replication_factor / 2).saturating_add(1),
            ConsistencyLevel::All => replication_factor,
        }
    }

    /// Returns true if this mode involves any replication.
    #[must_use]
    pub const fn is_replicated(&self) -> bool {
        !matches!(self, Self::Local)
    }

    /// Returns true if this mode is fully distributed.
    #[must_use]
    pub const fn is_distributed(&self) -> bool {
        matches!(self, Self::Distributed { .. })
    }

    /// Returns the replication factor, or 1 for local mode.
    #[must_use]
    pub const fn replication_factor(&self) -> u32 {
        match self {
            Self::Local => 1,
            Self::Distributed {
                replication_factor, ..
            }
            | Self::Hybrid {
                replication_factor, ..
            } => *replication_factor,
        }
    }
}

// ---------------------------------------------------------------------------
// BridgeConfig / SyncMode / ConflictResolution
// ---------------------------------------------------------------------------

/// How synchronization is performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Operations block until replicated.
    Synchronous,
    /// Operations complete locally, replicate in background.
    Asynchronous,
    /// Block only for writes, reads are local.
    WriteSync,
}

/// How to resolve conflicts between local and distributed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Distributed state wins.
    DistributedWins,
    /// Local state wins.
    LocalWins,
    /// Use highest sequence number.
    HighestSequence,
    /// Use vector clock causality to resolve conflicts.
    ///
    /// Resolves conflicts based on happened-before relationships:
    ///
    /// - If local causally dominates remote: local wins
    /// - If remote causally dominates local: remote wins
    /// - If concurrent (neither dominates): use sequence number tie-break
    ///
    /// This prevents causal inconsistencies during partition merge.
    VectorClockBased,
    /// Report error on conflict.
    Error,
}

/// Configuration for bridge behavior.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Whether to allow mode upgrades during lifetime.
    pub allow_upgrade: bool,
    /// Timeout for synchronization operations.
    pub sync_timeout: Duration,
    /// How synchronization is performed.
    pub sync_mode: SyncMode,
    /// Conflict resolution strategy.
    pub conflict_resolution: ConflictResolution,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            allow_upgrade: true,
            sync_timeout: Duration::from_secs(5),
            sync_mode: SyncMode::Synchronous,
            conflict_resolution: ConflictResolution::VectorClockBased,
        }
    }
}

// ---------------------------------------------------------------------------
// SyncState
// ---------------------------------------------------------------------------

/// Current synchronization state between local and distributed.
#[derive(Debug, Clone, Default)]
pub struct SyncState {
    /// Last successfully synchronized sequence number.
    pub last_synced_sequence: u64,
    /// Whether synchronization is pending.
    pub sync_pending: bool,
    /// Number of pending operations to sync.
    pub pending_ops: u32,
    /// Last sync timestamp.
    pub last_sync_time: Option<Time>,
    /// Last sync error, if any.
    pub last_sync_error: Option<String>,
    /// br-asupersync-nyp2ts: separate inbound dedup gate. Tracks the
    /// highest sequence number we have applied via
    /// [`RegionBridge::apply_snapshot`] (inbound traffic from peers
    /// or recovery). Kept distinct from `last_synced_sequence`
    /// (which is updated by outbound `sync()` and so reflects the
    /// LOCAL sequence counter we last published) and from
    /// `RegionBridge::sequence` (the local outbound generation
    /// counter, bumped by `create_snapshot`). Conflating these
    /// namespaces caused valid newer inbound snapshots to be
    /// silently dropped whenever the local node had generated more
    /// outbound snapshots than the inbound carried — see
    /// br-asupersync-nyp2ts.
    pub last_applied_inbound_sequence: u64,
    /// Origin ID of the last applied inbound snapshot authority.
    pub last_applied_inbound_origin_id: u64,
    /// Epoch of the last applied inbound snapshot authority branch.
    pub last_applied_inbound_epoch: u64,
}

// ---------------------------------------------------------------------------
// EffectiveState
// ---------------------------------------------------------------------------

/// Effective state considering both local and distributed status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveState {
    /// Region is open and accepting work.
    Open,
    /// Region is active but in degraded mode (distributed only).
    Degraded,
    /// Region is recovering (distributed only).
    Recovering,
    /// Region is closing.
    Closing,
    /// Region is closed.
    Closed,
    /// States are inconsistent (error condition).
    Inconsistent {
        /// Local state.
        local: RegionState,
        /// Distributed state.
        distributed: DistributedRegionState,
    },
}

impl EffectiveState {
    /// Computes effective state from local and optional distributed state.
    #[must_use]
    pub fn compute(local: RegionState, distributed: Option<DistributedRegionState>) -> Self {
        match (local, distributed) {
            // Local-only mode.
            (local_s, None) => Self::from_local(local_s),

            // Distributed mode — both must agree.
            (
                RegionState::Open,
                Some(DistributedRegionState::Active | DistributedRegionState::Initializing),
            ) => Self::Open,
            (RegionState::Open, Some(DistributedRegionState::Degraded)) => Self::Degraded,
            (RegionState::Open, Some(DistributedRegionState::Recovering)) => Self::Recovering,

            // Closing states.
            (
                RegionState::Closing | RegionState::Draining | RegionState::Finalizing,
                Some(DistributedRegionState::Closing),
            ) => Self::Closing,

            // Closed states.
            (RegionState::Closed, Some(DistributedRegionState::Closed)) => Self::Closed,

            // Inconsistent states.
            (local_s, Some(dist_s)) => Self::Inconsistent {
                local: local_s,
                distributed: dist_s,
            },
        }
    }

    fn from_local(local: RegionState) -> Self {
        match local {
            RegionState::Open => Self::Open,
            RegionState::Closing | RegionState::Draining | RegionState::Finalizing => Self::Closing,
            RegionState::Closed => Self::Closed,
        }
    }

    /// Returns true if work can be spawned.
    #[must_use]
    pub const fn can_spawn(&self) -> bool {
        matches!(self, Self::Open)
    }

    /// Returns true if the region is in an error state.
    #[must_use]
    pub const fn is_inconsistent(&self) -> bool {
        matches!(self, Self::Inconsistent { .. })
    }

    /// Returns true if the region needs recovery.
    #[must_use]
    pub const fn needs_recovery(&self) -> bool {
        matches!(
            self,
            Self::Degraded | Self::Recovering | Self::Inconsistent { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// Type Conversion Traits
// ---------------------------------------------------------------------------

/// Converts local types to their distributed equivalents.
pub trait LocalToDistributed {
    /// The distributed equivalent type.
    type Distributed;

    /// Converts to the distributed equivalent.
    fn to_distributed(&self) -> Self::Distributed;
}

/// Converts distributed types to their local equivalents.
pub trait DistributedToLocal {
    /// The local equivalent type.
    type Local;

    /// Converts to the local equivalent.
    fn to_local(&self) -> Self::Local;

    /// Returns true if lossless conversion is possible.
    fn is_lossless(&self) -> bool;
}

impl LocalToDistributed for RegionState {
    type Distributed = DistributedRegionState;

    fn to_distributed(&self) -> DistributedRegionState {
        match self {
            Self::Open => DistributedRegionState::Active,
            Self::Closing | Self::Draining | Self::Finalizing => DistributedRegionState::Closing,
            Self::Closed => DistributedRegionState::Closed,
        }
    }
}

impl DistributedToLocal for DistributedRegionState {
    type Local = RegionState;

    fn to_local(&self) -> RegionState {
        match self {
            Self::Initializing | Self::Active | Self::Degraded | Self::Recovering => {
                RegionState::Open
            }
            Self::Closing => RegionState::Closing,
            Self::Closed => RegionState::Closed,
        }
    }

    fn is_lossless(&self) -> bool {
        matches!(self, Self::Active | Self::Closing | Self::Closed)
    }
}

impl LocalToDistributed for Budget {
    type Distributed = BudgetSnapshot;

    fn to_distributed(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            deadline_nanos: self.deadline.map(Time::as_nanos),
            polls_remaining: if self.poll_quota > 0 {
                Some(self.poll_quota)
            } else {
                None
            },
            cost_remaining: self.cost_quota,
        }
    }
}

impl DistributedToLocal for BudgetSnapshot {
    type Local = Budget;

    fn to_local(&self) -> Budget {
        let mut budget = Budget::default();
        if let Some(d) = self.deadline_nanos {
            budget.deadline = Some(Time::from_nanos(d));
        }
        if let Some(p) = self.polls_remaining {
            budget.poll_quota = p;
        }
        if let Some(c) = self.cost_remaining {
            budget.cost_quota = Some(c);
        }
        budget
    }

    fn is_lossless(&self) -> bool {
        false // Priority is lost
    }
}

// ---------------------------------------------------------------------------
// CloseResult / UpgradeResult / SyncResult
// ---------------------------------------------------------------------------

/// Result of a close operation.
#[derive(Debug)]
pub struct CloseResult {
    /// Whether the local state changed.
    pub local_changed: bool,
    /// Distributed transition, if any.
    pub distributed_transition: Option<StateTransition>,
    /// New effective state.
    pub effective_state: EffectiveState,
}

/// Result of a mode upgrade operation.
#[derive(Debug)]
pub struct UpgradeResult {
    /// Previous operating mode.
    pub previous_mode: RegionMode,
    /// New operating mode.
    pub new_mode: RegionMode,
    /// Sequence number of the snapshot taken during upgrade.
    pub snapshot_sequence: u64,
}

/// Result of a sync operation.
#[derive(Debug)]
pub enum SyncResult {
    /// Sync was not needed (local mode or no changes).
    NotNeeded,
    /// Sync completed successfully.
    Synced {
        /// Synced sequence number.
        sequence: u64,
    },
    /// Sync is pending (async mode).
    Pending {
        /// Pending sequence number.
        sequence: u64,
    },
}

// ---------------------------------------------------------------------------
// Replication over a transport
// ---------------------------------------------------------------------------

/// What [`RegionBridge::sync_replicas`] works with. The caller owns all of it and sets every limit.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub struct ReplicaSync<'a> {
    /// Authenticated routes to the replicas. Its owner context carries cancellation and the timer.
    pub transport: &'a RemoteSymbolTransport,
    /// Counts the acknowledgements. Its consistency level must be the region's write consistency.
    pub distributor: &'a mut SymbolDistributor,
    /// Encodes a new snapshot. A snapshot that is sent again is not encoded again.
    pub encoder: &'a mut StateEncoder,
    /// The replicas to write to, at least as many as the region's replication factor.
    pub replicas: &'a [ReplicaInfo],
    /// Signs the symbols and names the replicas that may receive them.
    pub security: &'a SecurityContext,
    /// Signs the region snapshot itself.
    pub snapshot_key: &'a AuthKey,
    /// Signs the recovery manifest.
    pub manifest_key: &'a AuthKey,
    /// Bounds and deadline of one publication.
    pub config: CheckpointConfig,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::fmt::Debug for ReplicaSync<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplicaSync")
            .field("replicas", &self.replicas.len())
            .finish_non_exhaustive()
    }
}

/// What [`RegionBridge::sync_replicas`] achieved.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug)]
#[non_exhaustive]
pub enum ReplicaSyncResult {
    /// The replicas have acknowledged every local change already.
    NotNeeded,
    /// Enough replicas hold this snapshot.
    Synced {
        /// Number of the snapshot in the bridge's series.
        sequence: u64,
        /// The acknowledgements and the manifest that a later owner needs to recover the snapshot.
        /// Store the manifest before giving up this state; the bridge does not keep it.
        checkpoint: Box<ReplicatedCheckpoint>,
    },
    /// Too few replicas acknowledged in time, although some may hold the snapshot. The next call
    /// sends it again unchanged.
    Pending {
        /// Number of the snapshot in the bridge's series.
        sequence: u64,
        /// What was missing.
        reason: CheckpointError,
    },
}

/// Why [`RegionBridge::sync_replicas`] could not work as called. The local changes stay pending.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReplicaSyncError {
    /// [`RegionBridge::begin_replication`] has not been called.
    #[error("the bridge has not begun a replication series")]
    NoSeries,
    /// The transport speaks for another node than the bridge.
    #[error("the transport's node is not the bridge's node")]
    Node,
    /// A quorum of this call would be weaker than the region's configuration.
    #[error("the distributor or the replica list does not meet the region's write consistency")]
    Policy,
    /// The snapshot could not be encoded.
    #[error("region snapshot: {0}")]
    Encoding(#[from] EncodingError),
    /// The checkpoint path refused, or the owner cancelled.
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
}

/// What an inbound snapshot means for the local state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inbound {
    /// It replaces the local state.
    Replaces,
    /// The local state stays and gains the tasks and children that only the snapshot knows.
    Adds,
    /// The local state already contains it.
    Known,
}

/// The numbered snapshots that a bridge sends to its replicas. Exports are counted elsewhere, so
/// they leave no gaps here.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug)]
struct ReplicationSeries {
    origin_id: u64,
    epoch: u64,
    /// Number of the newest snapshot of the series.
    sequence: u64,
    /// Local changes that the newest snapshot does not contain.
    new_changes: u32,
    /// Local changes that only `unacknowledged` contains.
    sent_changes: u32,
    unacknowledged: Option<EncodedState>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl ReplicationSeries {
    /// Local changes that no quorum has acknowledged.
    fn outstanding(&self) -> u32 {
        self.new_changes.saturating_add(self.sent_changes)
    }
}

// ---------------------------------------------------------------------------
// RegionBridge
// ---------------------------------------------------------------------------

/// Coordinates local and distributed region state.
///
/// Keeps both state machines synchronized, translates operations between
/// systems, handles mode upgrades, and manages replication lifecycle.
#[derive(Debug)]
pub struct RegionBridge {
    local: RegionRecord,
    distributed: Option<DistributedRegionRecord>,
    mode: RegionMode,
    /// Current synchronization state (accessible for tests).
    pub sync_state: SyncState,
    /// Bridge configuration (accessible for tests).
    pub config: BridgeConfig,
    /// Monotonic sequence counter for snapshots.
    sequence: u64,
    /// Stable origin ID for snapshots emitted by this bridge incarnation.
    snapshot_origin_id: u64,
    /// Monotonic epoch for snapshots emitted by this bridge branch.
    snapshot_epoch: u64,
    /// Whether [`RegionBridge::set_local_node`] has given the vector clock a name to count under.
    node_named: bool,
    /// State and priority of tasks, as reported. The region record holds nothing but their ids.
    task_states: BTreeMap<TaskId, (TaskState, u8)>,
    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    replication: Option<ReplicationSeries>,
}

impl RegionBridge {
    fn next_snapshot_origin_id() -> u64 {
        static SNAPSHOT_ORIGIN_COUNTER: AtomicU64 = AtomicU64::new(1);
        SNAPSHOT_ORIGIN_COUNTER.fetch_add(1, Ordering::Relaxed)
    }

    fn mark_sync_pending(&mut self) {
        self.sync_state.sync_pending = true;
        self.sync_state.pending_ops = self.sync_state.pending_ops.saturating_add(1);
        if let Some(dist) = self.distributed.as_mut().filter(|_| self.node_named) {
            dist.vector_clock.increment(&dist.local_node_id);
        }
        #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
        if let Some(series) = &mut self.replication {
            series.new_changes = series.new_changes.saturating_add(1);
        }
    }

    /// Creates a new bridge in local-only mode.
    #[must_use]
    pub fn new_local(id: RegionId, parent: Option<RegionId>, budget: Budget) -> Self {
        Self {
            local: RegionRecord::new(id, parent, budget),
            distributed: None,
            mode: RegionMode::Local,
            sync_state: SyncState::default(),
            config: BridgeConfig::default(),
            sequence: 0,
            snapshot_origin_id: Self::next_snapshot_origin_id(),
            snapshot_epoch: 1,
            node_named: false,
            task_states: BTreeMap::new(),
            #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
            replication: None,
        }
    }

    /// Creates a new bridge in distributed mode.
    #[must_use]
    pub fn new_distributed(
        id: RegionId,
        parent: Option<RegionId>,
        budget: Budget,
        config: DistributedRegionConfig,
    ) -> Self {
        let replication_factor = config.replication_factor;
        let consistency = config.write_consistency;
        let local_node_id = NodeId::new("local-node");
        let distributed = DistributedRegionRecord::new(id, config, parent, budget, local_node_id);
        Self {
            local: RegionRecord::new(id, parent, budget),
            distributed: Some(distributed),
            mode: RegionMode::Distributed {
                replication_factor,
                consistency,
            },
            sync_state: SyncState::default(),
            config: BridgeConfig::default(),
            sequence: 0,
            snapshot_origin_id: Self::next_snapshot_origin_id(),
            snapshot_epoch: 1,
            node_named: false,
            task_states: BTreeMap::new(),
            #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
            replication: None,
        }
    }

    /// Creates a new bridge with a specified mode.
    #[must_use]
    pub fn with_mode(
        id: RegionId,
        parent: Option<RegionId>,
        budget: Budget,
        mode: RegionMode,
    ) -> Self {
        mode.assert_valid();
        match mode {
            RegionMode::Local => Self {
                local: RegionRecord::new(id, parent, budget),
                distributed: None,
                mode,
                sync_state: SyncState::default(),
                config: BridgeConfig::default(),
                sequence: 0,
                snapshot_origin_id: Self::next_snapshot_origin_id(),
                snapshot_epoch: 1,
                node_named: false,
                task_states: BTreeMap::new(),
                #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
                replication: None,
            },
            RegionMode::Hybrid {
                replication_factor,
                max_lag,
            } => {
                // Hybrid = local-primary with async replication. We must keep a
                // local copy AND replicate. ConsistencyLevel::One + min_quorum=1
                // means the local write is sufficient to consider the operation
                // committed; replicas are asynchronously caught up. SyncMode is
                // Asynchronous and sync_timeout is the max replication lag.
                let dist_config = DistributedRegionConfig {
                    min_quorum: 1,
                    replication_factor,
                    write_consistency: ConsistencyLevel::One,
                    ..Default::default()
                };
                let bridge_config = BridgeConfig {
                    sync_mode: SyncMode::Asynchronous,
                    sync_timeout: max_lag,
                    ..Default::default()
                };
                let local_node_id = NodeId::new("local-node");
                let distributed =
                    DistributedRegionRecord::new(id, dist_config, parent, budget, local_node_id);
                Self {
                    local: RegionRecord::new(id, parent, budget),
                    distributed: Some(distributed),
                    mode,
                    sync_state: SyncState::default(),
                    config: bridge_config,
                    sequence: 0,
                    snapshot_origin_id: Self::next_snapshot_origin_id(),
                    snapshot_epoch: 1,
                    node_named: false,
                    task_states: BTreeMap::new(),
                    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
                    replication: None,
                }
            }
            RegionMode::Distributed {
                replication_factor,
                consistency,
            } => {
                let config = DistributedRegionConfig {
                    min_quorum: RegionMode::min_quorum(replication_factor, consistency),
                    replication_factor,
                    write_consistency: consistency,
                    ..Default::default()
                };
                Self::new_distributed(id, parent, budget, config)
            }
        }
    }

    // =========================================================================
    // Query Operations
    // =========================================================================

    /// Returns the region ID.
    #[must_use]
    pub fn id(&self) -> RegionId {
        self.local.id
    }

    /// Returns the current mode.
    #[must_use]
    pub fn mode(&self) -> RegionMode {
        self.mode
    }

    /// Returns the local region state.
    #[must_use]
    pub fn local_state(&self) -> RegionState {
        self.local.state()
    }

    /// Returns the distributed state if in distributed mode.
    #[must_use]
    pub fn distributed_state(&self) -> Option<DistributedRegionState> {
        self.distributed.as_ref().map(|d| d.state)
    }

    /// Returns the effective state (considering both local and distributed).
    #[must_use]
    pub fn effective_state(&self) -> EffectiveState {
        EffectiveState::compute(self.local_state(), self.distributed_state())
    }

    /// Returns true if the region can accept new work.
    #[must_use]
    pub fn can_spawn(&self) -> bool {
        self.effective_state().can_spawn()
    }

    /// Returns true if the region has any active work.
    #[must_use]
    pub fn has_live_work(&self) -> bool {
        self.local.has_live_work()
    }

    /// Returns the local region record (read-only).
    #[must_use]
    pub fn local(&self) -> &RegionRecord {
        &self.local
    }

    /// Returns the distributed record if in distributed mode.
    #[must_use]
    pub fn distributed(&self) -> Option<&DistributedRegionRecord> {
        self.distributed.as_ref()
    }

    // =========================================================================
    // Lifecycle Operations
    // =========================================================================

    /// Begins closing the region.
    ///
    /// Coordinates between local and distributed close sequences.
    pub fn begin_close(
        &mut self,
        reason: Option<CancelReason>,
        now: Time,
    ) -> Result<CloseResult, Error> {
        // Extract transition reason before consuming the cancel reason.
        let transition_reason = reason.as_ref().map_or(TransitionReason::LocalClose, |r| {
            TransitionReason::Cancelled {
                reason: r.kind.as_str().to_owned(),
            }
        });

        // br-asupersync-60rane: attempt the distributed transition
        // FIRST so that its `?` failure bails out before any local
        // mutation. The previous order (local first) left the bridge
        // in `local=Closing, distributed=Active` on dist failure,
        // which `effective_state()` then reports as
        // `Inconsistent` with no rollback path.
        let distributed_transition = if let Some(ref mut dist) = self.distributed {
            match dist.state {
                DistributedRegionState::Closing | DistributedRegionState::Closed => None,
                _ => Some(dist.begin_close(transition_reason, now)?),
            }
        } else {
            None
        };

        let local_changed = self.local.begin_close(reason);

        if local_changed || distributed_transition.is_some() {
            self.mark_sync_pending();
        }

        Ok(CloseResult {
            local_changed,
            distributed_transition,
            effective_state: self.effective_state(),
        })
    }

    /// Transitions to draining state.
    pub fn begin_drain(&mut self) -> Result<bool, Error> {
        let changed = self.local.begin_drain();
        if changed {
            self.mark_sync_pending();
        }
        Ok(changed)
    }

    /// Transitions to finalizing state.
    pub fn begin_finalize(&mut self) -> Result<bool, Error> {
        let changed = self.local.begin_finalize();
        if changed {
            self.mark_sync_pending();
        }
        Ok(changed)
    }

    /// Completes the close operation.
    pub fn complete_close(&mut self, now: Time) -> Result<CloseResult, Error> {
        // br-asupersync-60rane: attempt the distributed transition
        // FIRST so that its `?` failure bails out before any local
        // mutation. The previous order (local first) could leave the
        // bridge in `local=Closed, distributed=non-Closed` on dist
        // failure, which `effective_state()` then reports as
        // `Inconsistent` with no rollback path.
        let distributed_transition = if let Some(ref mut dist) = self.distributed {
            match dist.state {
                DistributedRegionState::Closed => None,
                _ => Some(dist.complete_close(now)?),
            }
        } else {
            None
        };

        let local_changed = self.local.complete_close();

        if local_changed || distributed_transition.is_some() {
            self.mark_sync_pending();
        }

        Ok(CloseResult {
            local_changed,
            distributed_transition,
            effective_state: self.effective_state(),
        })
    }

    // =========================================================================
    // Child/Task Management
    // =========================================================================

    /// Adds a child region.
    pub fn add_child(&mut self, child: RegionId) -> Result<(), Error> {
        if !self.can_spawn() {
            return Err(
                Error::new(ErrorKind::RegionClosed).with_message("region not accepting new work")
            );
        }

        let before = self.local.child_ids().len();
        self.local
            .add_child(child)
            .map_err(|e| Error::new(ErrorKind::AdmissionDenied).with_message(format!("{e:?}")))?;
        if self.local.child_ids().len() > before {
            self.mark_sync_pending();
        }
        Ok(())
    }

    /// Removes a child region.
    pub fn remove_child(&mut self, child: RegionId) {
        let before = self.local.child_ids().len();
        self.local.remove_child(child);
        if self.local.child_ids().len() < before {
            self.mark_sync_pending();
        }
    }

    /// Adds a task to the region.
    pub fn add_task(&mut self, task: TaskId) -> Result<(), Error> {
        if !self.can_spawn() {
            return Err(
                Error::new(ErrorKind::RegionClosed).with_message("region not accepting new work")
            );
        }

        let before = self.local.task_ids().len();
        self.local
            .add_task(task)
            .map_err(|e| Error::new(ErrorKind::AdmissionDenied).with_message(format!("{e:?}")))?;
        if self.local.task_ids().len() > before {
            self.mark_sync_pending();
        }
        Ok(())
    }

    /// Removes a task from the region.
    pub fn remove_task(&mut self, task: TaskId) {
        let before = self.local.task_ids().len();
        self.local.remove_task(task);
        self.task_states.remove(&task);
        if self.local.task_ids().len() < before {
            self.mark_sync_pending();
        }
    }

    /// Reports what a task of this region is doing, for the snapshots that follow.
    ///
    /// The region record holds only task ids, so the owner of the tasks has to say this. A task
    /// without a report is exported as running with priority 0. A task that came with an applied
    /// snapshot keeps the state it had there until a new report.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::TaskNotOwned`] if the region does not hold the task.
    pub fn set_task_state(
        &mut self,
        task: TaskId,
        state: TaskState,
        priority: u8,
    ) -> Result<(), Error> {
        if !self.local.task_ids().contains(&task) {
            return Err(Error::new(ErrorKind::TaskNotOwned)
                .with_message("the region does not hold the task"));
        }
        if self.task_states.insert(task, (state, priority)) != Some((state, priority)) {
            self.mark_sync_pending();
        }
        Ok(())
    }

    /// The reported state and priority of a task, if there is a report.
    #[must_use]
    pub fn task_state(&self, task: TaskId) -> Option<(TaskState, u8)> {
        self.task_states.get(&task).copied()
    }

    // =========================================================================
    // Synchronization
    // =========================================================================

    /// Synchronizes local state to distributed replicas (sync test path).
    ///
    /// This method has no transport and sends nothing: `Synced` says only that a snapshot was
    /// numbered. Use `sync_replicas` (feature `tls`) to reach replicas and count their
    /// acknowledgements.
    ///
    /// Returns [`SyncResult::NotNeeded`] if in local mode or no changes pending.
    pub fn sync(&mut self, now: Time) -> Result<SyncResult, Error> {
        if !self.mode.is_replicated() || !self.sync_state.sync_pending || self.distributed.is_none()
        {
            return Ok(SyncResult::NotNeeded);
        }

        let snapshot = self.create_snapshot(now);
        let seq = snapshot.sequence;
        let timestamp = snapshot.timestamp;

        self.sync_state.last_synced_sequence = seq;
        self.sync_state.last_sync_time = Some(timestamp);
        self.sync_state.sync_pending = false;
        self.sync_state.pending_ops = 0;

        Ok(SyncResult::Synced { sequence: seq })
    }

    /// Creates a snapshot of current region state.
    #[must_use]
    pub fn create_snapshot(&mut self, now: Time) -> RegionSnapshot {
        self.sequence = self
            .sequence
            .checked_add(1)
            .expect("distributed bridge snapshot sequence counter exhausted");
        self.snapshot_as(
            now,
            self.snapshot_origin_id,
            self.snapshot_epoch,
            self.sequence,
        )
    }

    /// The region as it is now, unsigned, under the given snapshot identity.
    fn snapshot_as(&self, now: Time, origin_id: u64, epoch: u64, sequence: u64) -> RegionSnapshot {
        let tasks: Vec<TaskSnapshot> = self
            .local
            .task_ids()
            .into_iter()
            .map(|task_id| {
                let (state, priority) = self.task_state(task_id).unwrap_or((TaskState::Running, 0));
                TaskSnapshot {
                    task_id,
                    state,
                    priority,
                }
            })
            .collect();
        let vector_clock = match &self.distributed {
            Some(dist) if self.node_named => dist.vector_clock.clone(),
            _ => VectorClock::new(),
        };

        RegionSnapshot {
            region_id: self.local.id,
            state: self.local.state(),
            timestamp: now,
            sequence,
            vector_clock,
            origin_id,
            epoch,
            tasks,
            children: self.local.child_ids(),
            finalizer_count: u32::try_from(self.local.finalizer_count()).unwrap_or(u32::MAX),
            budget: self.local.budget().to_distributed(),
            cancel_reason: self
                .local
                .cancel_reason()
                .map(|r| r.kind.as_str().to_owned()),
            parent: self.local.parent,
            metadata: vec![],
            auth_tag: crate::security::AuthenticationTag::zero(), // Requires signing with key
        }
    }

    /// Creates and authenticates a snapshot for transfer or durable recovery.
    ///
    /// The regular [`Self::create_snapshot`] surface remains useful for local
    /// inspection. Any snapshot crossing a trust boundary must use this method
    /// so its serialized bytes carry a verifiable authentication tag.
    #[must_use]
    pub fn create_authenticated_snapshot(
        &mut self,
        now: Time,
        snapshot_auth_key: &AuthKey,
    ) -> RegionSnapshot {
        self.create_snapshot(now).signed(snapshot_auth_key)
    }

    /// Names the node of this bridge, which makes its snapshots comparable with those of others.
    ///
    /// From here on every local change counts in the region's vector clock, snapshots carry that
    /// clock, and [`Self::apply_snapshot`] compares it with the clock of what arrives. Without a
    /// name the clock stays out of all this, because every bridge would count under the same name.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidStateTransition`] for a local region, which has no clock, and for a
    /// second, different name.
    pub fn set_local_node(&mut self, node: NodeId) -> Result<(), Error> {
        let Some(dist) = &mut self.distributed else {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("a local region has no vector clock"));
        };
        if self.node_named {
            if dist.local_node_id == node {
                return Ok(());
            }
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("the bridge's node already has another name"));
        }
        // The record began to count under a placeholder. What a snapshot brought in stays.
        let mut clock = VectorClock::new();
        for (name, &count) in dist.vector_clock.iter() {
            if *name != dist.local_node_id {
                clock.set(name, count);
            }
        }
        if self.sync_state.sync_pending {
            clock.increment(&node);
        }
        dist.vector_clock = clock;
        dist.local_node_id = node;
        self.node_named = true;
        Ok(())
    }

    /// Applies a recovered snapshot to this bridge.
    ///
    /// If the bridge has a node name and the snapshot a vector clock, an older snapshot does not
    /// replace a newer local state, and [`BridgeConfig::conflict_resolution`] decides between two
    /// states that do not know of each other: `LocalWins` and `DistributedWins` as they say,
    /// `Error` refuses and changes nothing, `VectorClockBased` and `HighestSequence` take the
    /// higher sequence number, then the node name. The loser of a conflict still adds the tasks and
    /// children that the winner did not know, so both sides end with the same ones. A snapshot that
    /// loses is accounted for, so the next one of its series is no gap.
    ///
    /// A snapshot adds tasks and children and never removes any: report a task as completed before
    /// you remove it.
    pub fn apply_snapshot(&mut self, snapshot: &RegionSnapshot) -> Result<(), Error> {
        self.apply_inbound(snapshot, false)
    }

    /// Compares an inbound snapshot with the local state and takes over what its clock knows.
    fn classify_inbound(&mut self, snapshot: &RegionSnapshot) -> Result<Inbound, Error> {
        let local_sequence = self.newest_own_sequence();
        let Some(dist) = &mut self.distributed else {
            return Ok(Inbound::Replaces);
        };
        if !self.node_named || snapshot.vector_clock.is_zero() {
            dist.vector_clock.merge_in(&snapshot.vector_clock);
            return Ok(Inbound::Replaces);
        }
        let concurrent =
            dist.vector_clock.causal_order(&snapshot.vector_clock) == CausalOrder::Concurrent;
        let replaces = match self.config.conflict_resolution {
            ConflictResolution::Error if concurrent => {
                return Err(Error::new(ErrorKind::CoordinationFailed).with_message(
                    "snapshot conflicts with local changes that its author did not know of",
                ));
            }
            rule @ (ConflictResolution::LocalWins | ConflictResolution::DistributedWins)
                if concurrent =>
            {
                dist.vector_clock.merge_in(&snapshot.vector_clock);
                rule == ConflictResolution::DistributedWins
            }
            _ => {
                // The resolver counts the receipt as a change of this node. The clock of a bridge
                // counts changes of the region only; otherwise a mere reader would look like a
                // second author, and the next snapshot of the first one like a conflict.
                let clock = dist.vector_clock.merge(&snapshot.vector_clock);
                let decision = dist.resolve_conflict(
                    &snapshot.vector_clock,
                    snapshot.sequence,
                    local_sequence,
                    snapshot.timestamp,
                )?;
                dist.vector_clock = clock;
                decision == ConflictResolutionResult::AcceptRemote
            }
        };
        Ok(match (replaces, concurrent) {
            (true, _) => Inbound::Replaces,
            (false, true) => Inbound::Adds,
            (false, false) => Inbound::Known,
        })
    }

    /// Adds the tasks and children that only the losing snapshot knows. The other side of the
    /// conflict unites both sets when it applies the winner. A closed region stays empty.
    fn add_unknown_work(&mut self, snapshot: &RegionSnapshot) {
        if self.local.state() == RegionState::Closed {
            return;
        }
        let held = self.local.task_ids();
        for task in snapshot.tasks.iter().filter(|t| !held.contains(&t.task_id)) {
            self.task_states
                .insert(task.task_id, (task.state, task.priority));
        }
        self.local.apply_distributed_snapshot(
            self.local.state(),
            self.local.budget(),
            snapshot.children.clone(),
            snapshot.tasks.iter().map(|t| t.task_id).collect(),
            self.local.cancel_reason(),
        );
        #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
        self.resend_after_inbound();
    }

    /// The highest number that this bridge has given to a snapshot.
    fn newest_own_sequence(&self) -> u64 {
        #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
        if let Some(series) = &self.replication {
            return self.sequence.max(series.sequence);
        }
        self.sequence
    }

    /// `recovered`: the caller has named exactly this snapshot, so a gap before it is no surprise.
    fn apply_inbound(&mut self, snapshot: &RegionSnapshot, recovered: bool) -> Result<(), Error> {
        if snapshot.region_id != self.local.id {
            return Err(Error::new(ErrorKind::ObjectMismatch)
                .with_message("snapshot region ID does not match bridge"));
        }

        let last_provenance = (
            self.sync_state.last_applied_inbound_epoch,
            self.sync_state.last_applied_inbound_origin_id,
        );
        let incoming_provenance = (snapshot.epoch, snapshot.origin_id);

        let has_applied_inbound_snapshot = self.sync_state.last_applied_inbound_sequence > 0;

        match incoming_provenance.cmp(&last_provenance) {
            std::cmp::Ordering::Less => {
                return Err(
                    Error::new(ErrorKind::CoordinationFailed).with_message(format!(
                        "stale snapshot provenance replay rejected: incoming origin={} epoch={} \
                         is older than last applied origin={} epoch={}",
                        snapshot.origin_id,
                        snapshot.epoch,
                        self.sync_state.last_applied_inbound_origin_id,
                        self.sync_state.last_applied_inbound_epoch
                    )),
                );
            }
            std::cmp::Ordering::Greater
                if has_applied_inbound_snapshot && snapshot.sequence != 1 && !recovered =>
            {
                return Err(
                    Error::new(ErrorKind::CoordinationFailed).with_message(format!(
                        "snapshot provenance advanced to origin={} epoch={} but sequence={} \
                         did not restart at 1",
                        snapshot.origin_id, snapshot.epoch, snapshot.sequence
                    )),
                );
            }
            std::cmp::Ordering::Greater | std::cmp::Ordering::Equal => {}
        }

        // br-asupersync-nyp2ts + br-asupersync-oepbl8: inbound dedup
        // uses the inbound counter ONLY within a single provenance
        // branch. Cross-cluster delivery can reorder or duplicate
        // inbound snapshots, and the gate must drop those — but it
        // must NOT also drop perfectly valid inbound snapshots just
        // because the local node has generated more outbound snapshots
        // in the meantime (`self.sequence`) or already pushed a
        // higher sequence outbound via `sync()`
        // (`last_synced_sequence`). Outbound and inbound live in
        // independent namespaces, and branch replay protection is
        // handled by the origin/epoch check above.
        if incoming_provenance == last_provenance
            && snapshot.sequence <= self.sync_state.last_applied_inbound_sequence
        {
            return Ok(());
        }

        // br-asupersync-yppplg: GAP DETECTION. Pre-fix the gate above
        // accepted ANY snapshot.sequence that exceeded
        // `last_applied_inbound_sequence`, including arbitrarily
        // large gaps. That left a replay-attack surface: an attacker
        // who captured a legitimate snapshot frame at sequence=N
        // (e.g., from a long-running peer) could replay it against a
        // victim peer whose state was at sequence=K << N, and the
        // victim would silently jump to N — skipping every
        // intermediate state and accepting whatever the captured
        // snapshot encoded as if every intermediate snapshot had
        // been processed.
        //
        // The fix: enforce strict in-order delivery by rejecting any
        // snapshot whose sequence is more than 1 ahead of the
        // already-applied watermark. Cross-cluster reordering may
        // momentarily deliver out-of-order frames, but those should
        // be re-fetched / re-delivered in order rather than
        // accepted with a gap. Callers that observe this error
        // should re-sync from a known-good ancestor (or from
        // sequence 0 for a fresh peer).
        let expected_sequence = if incoming_provenance > last_provenance {
            if has_applied_inbound_snapshot {
                1
            } else {
                // First inbound apply is a catch-up checkpoint; there
                // is no existing watermark from which to prove a gap.
                snapshot.sequence
            }
        } else {
            self.sync_state
                .last_applied_inbound_sequence
                .saturating_add(1)
        };
        if snapshot.sequence > expected_sequence && !recovered {
            return Err(
                Error::new(ErrorKind::CoordinationFailed).with_message(format!(
                    "snapshot sequence gap: expected {expected_sequence}, got {} \
                 (gap of {} frames); resync required",
                    snapshot.sequence,
                    snapshot
                        .sequence
                        .saturating_sub(expected_sequence)
                        .saturating_add(1),
                )),
            );
        }

        let inbound = self.classify_inbound(snapshot)?;
        if inbound != Inbound::Replaces {
            if inbound == Inbound::Adds {
                self.add_unknown_work(snapshot);
            }
            self.sync_state.last_applied_inbound_origin_id = snapshot.origin_id;
            self.sync_state.last_applied_inbound_epoch = snapshot.epoch;
            self.sync_state.last_applied_inbound_sequence = snapshot.sequence;
            return Ok(());
        }

        // Reconstruct Budget
        let budget = Budget {
            deadline: snapshot.budget.deadline_nanos.map(Time::from_nanos),
            poll_quota: snapshot.budget.polls_remaining.unwrap_or(0),
            cost_quota: snapshot.budget.cost_remaining,
            priority: 128, // Default priority (not preserved in snapshot)
        };

        // Reconstruct CancelReason
        let cancel_reason = snapshot.cancel_reason.as_ref().map(|reason_str| {
            // Attempt to parse known kinds from the string
            let kind = match reason_str.as_str() {
                "Timeout" => crate::types::cancel::CancelKind::Timeout,
                "Deadline" => crate::types::cancel::CancelKind::Deadline,
                "PollQuota" => crate::types::cancel::CancelKind::PollQuota,
                "CostBudget" => crate::types::cancel::CancelKind::CostBudget,
                "FailFast" => crate::types::cancel::CancelKind::FailFast,
                "RaceLost" => crate::types::cancel::CancelKind::RaceLost,
                "ParentCancelled" => crate::types::cancel::CancelKind::ParentCancelled,
                "ResourceUnavailable" => crate::types::cancel::CancelKind::ResourceUnavailable,
                "Shutdown" => crate::types::cancel::CancelKind::Shutdown,
                "LinkedExit" => crate::types::cancel::CancelKind::LinkedExit,
                _ => crate::types::cancel::CancelKind::User, // Fallback (includes "User")
            };

            crate::types::cancel::CancelReason::with_origin(
                kind,
                snapshot.region_id,
                snapshot.timestamp,
            )
        });

        // Extract tasks IDs
        let tasks: Vec<TaskId> = snapshot.tasks.iter().map(|t| t.task_id).collect();
        self.task_states.extend(
            snapshot
                .tasks
                .iter()
                .map(|t| (t.task_id, (t.state, t.priority))),
        );

        // Apply state from snapshot to local record
        self.local.apply_distributed_snapshot(
            snapshot.state,
            budget,
            snapshot.children.clone(),
            tasks,
            cancel_reason,
        );

        // br-asupersync-c2m5w7: also align the distributed record's
        // state machine. Without this, applying a snapshot that
        // transitions local from Open to Closing leaves
        // self.distributed in its prior state — and
        // `effective_state()` would then report `Inconsistent` until
        // some other lifecycle op realigns. We bypass
        // `validate_transition` here because recovery is an
        // out-of-band restore, not an in-band lifecycle step;
        // RegionRecord::apply_distributed_snapshot already follows
        // the same convention. The transitions-history VecDeque is
        // intentionally NOT mutated from here — that history is for
        // in-band lifecycle events and reaching into it from the
        // bridge would bypass the private `MAX_TRANSITION_HISTORY`
        // cap enforced by `record_transition`.
        if let Some(ref mut dist) = self.distributed {
            let target = snapshot.state.to_distributed();
            if dist.state != target {
                dist.state = target;
                dist.last_replicated = Some(snapshot.timestamp);
            }
        }

        // Keep future locally created snapshots monotonic after recovery/apply.
        self.sequence = self.sequence.max(snapshot.sequence);
        self.sync_state.last_synced_sequence = snapshot.sequence;
        self.sync_state.last_applied_inbound_origin_id = snapshot.origin_id;
        self.sync_state.last_applied_inbound_epoch = snapshot.epoch;
        // br-asupersync-nyp2ts: track the inbound high-water mark
        // separately so the dedup gate above can compare against it
        // without conflating with outbound generation.
        self.sync_state.last_applied_inbound_sequence = snapshot.sequence;
        self.sync_state.last_sync_time = Some(snapshot.timestamp);
        self.sync_state.sync_pending = false;
        self.sync_state.pending_ops = 0;
        #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
        self.resend_after_inbound();

        Ok(())
    }

    // =========================================================================
    // Mode Upgrade
    // =========================================================================

    /// Upgrades from local to distributed mode (sync test path).
    ///
    /// Validates preconditions and creates the distributed record.
    /// In production, this would also encode and distribute the snapshot.
    pub fn upgrade_to_distributed(
        &mut self,
        now: Time,
        config: DistributedRegionConfig,
        _replicas: &[ReplicaInfo],
    ) -> Result<UpgradeResult, Error> {
        if !self.config.allow_upgrade {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("mode upgrade not allowed"));
        }

        if self.mode.is_replicated() {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("already in distributed mode"));
        }

        if self.local.state() != RegionState::Open {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("can only upgrade open regions"));
        }

        config.validate()?;

        let snapshot = self.create_snapshot(now);
        let snapshot_sequence = snapshot.sequence;

        let replication_factor = config.replication_factor;
        let consistency = config.write_consistency;

        let local_node_id = NodeId::new("local-node");
        let distributed = DistributedRegionRecord::new(
            self.local.id,
            config,
            self.local.parent,
            self.local.budget(),
            local_node_id,
        );

        let previous_mode = self.mode;
        self.distributed = Some(distributed);
        self.mode = RegionMode::Distributed {
            replication_factor,
            consistency,
        };

        Ok(UpgradeResult {
            previous_mode,
            new_mode: self.mode,
            snapshot_sequence,
        })
    }
}

// ---------------------------------------------------------------------------
// Replication over a transport
// ---------------------------------------------------------------------------

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RegionBridge {
    /// Begins the series of snapshots that [`Self::sync_replicas`] sends, with the region as it is.
    ///
    /// `origin_id` and `epoch` name the author. With the region and the sequence number, which
    /// starts at 1, they identify a snapshot for good, so no two processes may ever use the same
    /// pair: take them from whatever decides who owns the region, with a higher epoch for every
    /// new owner. Beginning again gives up a snapshot that is not acknowledged yet; the first
    /// snapshot of the new series contains its changes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidStateTransition`] without [`Self::set_local_node`], and for a pair that
    /// does not come after the current series and after the last applied snapshot: replicas and
    /// readers would take the new series for an old one.
    pub fn begin_replication(&mut self, origin_id: u64, epoch: u64) -> Result<(), Error> {
        if !self.node_named {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("replication needs the name of the bridge's node"));
        }
        let author = (epoch, origin_id);
        let current = self.replication.as_ref().map(|s| (s.epoch, s.origin_id));
        let inbound = (self.sync_state.last_applied_inbound_sequence > 0).then_some((
            self.sync_state.last_applied_inbound_epoch,
            self.sync_state.last_applied_inbound_origin_id,
        ));
        if current.max(inbound).is_some_and(|last| author <= last) {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("a new replication series needs a higher epoch"));
        }
        if author == (self.snapshot_epoch, self.snapshot_origin_id) {
            // Exports have numbers of their own and must not share the name of the series.
            self.snapshot_origin_id = Self::next_snapshot_origin_id();
            self.sequence = 0;
        }
        let outstanding = self
            .replication
            .as_ref()
            .map_or(self.sync_state.pending_ops, ReplicationSeries::outstanding);
        self.replication = Some(ReplicationSeries {
            origin_id,
            epoch,
            sequence: 0,
            new_changes: outstanding,
            sent_changes: 0,
            unacknowledged: None,
        });
        // No replica has seen this series, so there is something to send even without a change.
        self.mark_sync_pending();
        self.report_outstanding();
        Ok(())
    }

    /// Sends the region to its replicas and counts their acknowledgements.
    ///
    /// Returns [`ReplicaSyncResult::Synced`] only when as many replicas as the region's write
    /// consistency demands have acknowledged exactly this snapshot. `ConsistencyLevel::Local` asks
    /// for no acknowledgement and is therefore refused. Until a snapshot is acknowledged, every
    /// call sends the same bytes under the same number, and only then does
    /// [`SyncState::pending_ops`] fall. One call sends one snapshot, so after a time without
    /// replicas the first `Synced` may leave later changes pending.
    ///
    /// The call runs under the owner context and the deadline of `replicas`. Dropping its future
    /// leaves the snapshot unacknowledged.
    ///
    /// # Errors
    ///
    /// [`ReplicaSyncError`] if the call cannot succeed as made, or the owner cancelled it. Nothing
    /// is lost by that: the changes stay pending.
    pub async fn sync_replicas(
        &mut self,
        now: Time,
        replicas: ReplicaSync<'_>,
    ) -> Result<ReplicaSyncResult, ReplicaSyncError> {
        let (Some(dist), Some(series)) = (&self.distributed, &self.replication) else {
            return Err(ReplicaSyncError::NoSeries);
        };
        if series.outstanding() == 0 {
            return Ok(ReplicaSyncResult::NotNeeded);
        }
        if *replicas.transport.node() != dist.local_node_id {
            return Err(ReplicaSyncError::Node);
        }
        if replicas.distributor.config().consistency != dist.config.write_consistency
            || replicas.replicas.len() < dist.config.replication_factor as usize
        {
            return Err(ReplicaSyncError::Policy);
        }

        let (origin_id, epoch) = (series.origin_id, series.epoch);
        if series.unacknowledged.is_none() {
            let sequence = series
                .sequence
                .checked_add(1)
                .expect("replication sequence counter exhausted");
            let snapshot = self
                .snapshot_as(now, origin_id, epoch, sequence)
                .signed(replicas.snapshot_key);
            let encoded = replicas.encoder.encode(&snapshot, now)?;
            if let Some(series) = &mut self.replication {
                series.sequence = sequence;
                series.sent_changes = std::mem::take(&mut series.new_changes);
                series.unacknowledged = Some(encoded);
            }
        }
        let Some((sequence, encoded)) = self
            .replication
            .as_ref()
            .and_then(|series| Some((series.sequence, series.unacknowledged.as_ref()?)))
        else {
            return Err(ReplicaSyncError::NoSeries);
        };

        let outcome = replicas
            .transport
            .replicate_checkpoint(
                replicas.distributor,
                encoded,
                replicas.replicas,
                replicas.security,
                CheckpointAuthority {
                    expected: SnapshotIdentity {
                        region_id: self.local.id,
                        origin_id,
                        epoch,
                        sequence,
                    },
                    snapshot_key: replicas.snapshot_key,
                    manifest_key: replicas.manifest_key,
                },
                replicas.config,
            )
            .await;
        match outcome {
            Ok(checkpoint) => {
                if let Some(series) = &mut self.replication {
                    series.unacknowledged = None;
                    series.sent_changes = 0;
                }
                if let Some(dist) = &mut self.distributed {
                    dist.last_replicated = Some(now);
                }
                self.sync_state.last_synced_sequence = sequence;
                self.sync_state.last_sync_time = Some(now);
                self.sync_state.last_sync_error = None;
                self.report_outstanding();
                Ok(ReplicaSyncResult::Synced {
                    sequence,
                    checkpoint: Box::new(checkpoint),
                })
            }
            Err(reason) => {
                self.sync_state.last_sync_error = Some(reason.to_string());
                match reason {
                    CheckpointError::Quorum { .. }
                    | CheckpointError::InsufficientCoverage { .. }
                    | CheckpointError::Deadline => {
                        Ok(ReplicaSyncResult::Pending { sequence, reason })
                    }
                    refused => Err(refused.into()),
                }
            }
        }
    }

    /// Applies a snapshot that the caller has recovered under exactly this identity.
    ///
    /// Works like [`Self::apply_snapshot`], but a missed predecessor is no obstacle: a snapshot is
    /// the whole state of the region, and naming it exactly is what the gap check stands in for.
    /// This is how a reader that lost snapshot 5 goes on with snapshot 6. An older snapshot than
    /// the last applied one is still refused.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ObjectMismatch`] if the snapshot is not the expected one, otherwise as
    /// [`Self::apply_snapshot`].
    pub fn apply_checkpoint(
        &mut self,
        snapshot: &RegionSnapshot,
        expected: SnapshotIdentity,
    ) -> Result<(), Error> {
        let identity = SnapshotIdentity {
            region_id: snapshot.region_id,
            origin_id: snapshot.origin_id,
            epoch: snapshot.epoch,
            sequence: snapshot.sequence,
        };
        if identity != expected {
            return Err(Error::new(ErrorKind::ObjectMismatch)
                .with_message("snapshot is not the expected checkpoint"));
        }
        self.apply_inbound(snapshot, true)
    }

    /// What another author sent is news to this bridge's own replicas, though no change of its own.
    fn resend_after_inbound(&mut self) {
        if let Some(series) = &mut self.replication {
            series.new_changes = series.new_changes.saturating_add(1);
        }
        self.report_outstanding();
    }

    /// Shows what is not acknowledged in the public synchronization state.
    fn report_outstanding(&mut self) {
        if let Some(series) = &self.replication {
            self.sync_state.pending_ops = series.outstanding();
            self.sync_state.sync_pending = series.outstanding() > 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Task states, the vector clock and the replication series. The tests that reach real replicas are
/// in `tests/distributed_process_e2e.rs`.
#[cfg(test)]
mod replication_tests {
    use super::*;
    use proptest::prelude::*;

    const NOW: Time = Time::from_secs(10);

    fn task(index: u32) -> TaskId {
        TaskId::new_for_test(index, 0)
    }

    fn unnamed() -> RegionBridge {
        RegionBridge::new_distributed(
            RegionId::new_for_test(7, 1),
            None,
            Budget::default(),
            DistributedRegionConfig::default(),
        )
    }

    fn named(node: &str) -> RegionBridge {
        let mut bridge = unnamed();
        bridge.set_local_node(NodeId::new(node)).expect("name");
        bridge
    }

    /// The bridge of NODE with one task of its own, so with one change.
    fn with_task(node: &str, index: u32) -> RegionBridge {
        let mut bridge = named(node);
        bridge.add_task(task(index)).expect("task");
        bridge
    }

    /// As `with_task`, and task 9 is known to every rival: its priority shows whose report stands.
    fn rival(node: &str, index: u32, priority: u8) -> RegionBridge {
        let mut bridge = with_task(node, index);
        bridge.add_task(task(9)).expect("task");
        bridge
            .set_task_state(task(9), TaskState::Running, priority)
            .expect("report");
        bridge
    }

    /// The tasks with their states, and the children, as a snapshot says them.
    fn contents(bridge: &RegionBridge) -> (Vec<(TaskId, TaskState, u8)>, Vec<RegionId>) {
        let snapshot = bridge.snapshot_as(NOW, 0, 0, 0);
        let mut tasks: Vec<_> = snapshot
            .tasks
            .iter()
            .map(|t| (t.task_id, t.state, t.priority))
            .collect();
        tasks.sort_by_key(|entry| entry.0);
        let mut children = snapshot.children;
        children.sort_unstable();
        (tasks, children)
    }

    fn clock(bridge: &RegionBridge) -> &VectorClock {
        &bridge.distributed().expect("distributed").vector_clock
    }

    fn holds(bridge: &RegionBridge, index: u32) -> bool {
        bridge.local().task_ids().contains(&task(index))
    }

    #[test]
    fn reported_task_states_are_exported_and_survive_a_recovery() {
        let mut author = with_task("a", 1);
        author.add_task(task(2)).expect("task");
        author
            .set_task_state(task(1), TaskState::Completed, 9)
            .expect("report");
        let expected = [
            (task(1), TaskState::Completed, 9),
            (task(2), TaskState::Running, 0),
        ];
        assert_eq!(contents(&author).0, expected);

        let mut heir = named("b");
        heir.apply_snapshot(&author.create_snapshot(NOW))
            .expect("recovery");
        assert_eq!(contents(&heir).0, expected);

        author.remove_task(task(1));
        assert_eq!(author.task_state(task(1)), None);
        let refused = author.set_task_state(task(1), TaskState::Completed, 9);
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::TaskNotOwned);
    }

    #[test]
    fn only_a_new_report_is_a_change() {
        let mut bridge = with_task("a", 1);
        let before = bridge.sync_state.pending_ops;
        for _ in 0..3 {
            bridge
                .set_task_state(task(1), TaskState::Pending, 1)
                .expect("report");
        }
        assert_eq!(bridge.sync_state.pending_ops, before + 1);
        assert_eq!(clock(&bridge).get(&NodeId::new("a")), 2);
    }

    #[test]
    fn a_bridge_without_a_name_works_as_it_always_has() {
        let mut bridge = unnamed();
        bridge.add_task(task(1)).expect("task");
        assert!(bridge.create_snapshot(NOW).vector_clock.is_zero());

        // Nothing is compared, whatever the rule says and whatever arrives.
        bridge.config.conflict_resolution = ConflictResolution::Error;
        let arrived = with_task("b", 2).create_snapshot(NOW);
        bridge.apply_snapshot(&arrived).expect("applied");
        assert!(holds(&bridge, 2));

        // The same holds for a bridge with a name when the sender has none.
        let mut reader = with_task("a", 1);
        reader.config.conflict_resolution = ConflictResolution::Error;
        let mut sender = unnamed();
        sender.add_task(task(3)).expect("task");
        reader
            .apply_snapshot(&sender.create_snapshot(NOW))
            .expect("applied");
        assert!(holds(&reader, 3));
    }

    #[test]
    fn a_name_is_given_once_and_only_to_a_region_with_a_clock() {
        let mut local =
            RegionBridge::new_local(RegionId::new_for_test(7, 1), None, Budget::default());
        assert!(local.set_local_node(NodeId::new("a")).is_err());

        let mut bridge = unnamed();
        bridge.add_task(task(1)).expect("task");
        bridge.set_local_node(NodeId::new("a")).expect("name");
        bridge.set_local_node(NodeId::new("a")).expect("same name");
        assert!(bridge.set_local_node(NodeId::new("b")).is_err());
        assert_eq!(*clock(&bridge), VectorClock::for_node(&NodeId::new("a")));
    }

    #[test]
    fn two_states_that_do_not_know_of_each_other_are_a_conflict() {
        let remote = rival("b", 2, 20).create_snapshot(NOW);
        for (rule, winner) in [
            (ConflictResolution::LocalWins, 10),
            (ConflictResolution::DistributedWins, 20),
        ] {
            let mut bridge = rival("a", 1, 10);
            bridge.config.conflict_resolution = rule;
            bridge.apply_snapshot(&remote).expect("resolved");
            let expected = [
                (task(1), TaskState::Running, 0),
                (task(2), TaskState::Running, 0),
                (task(9), TaskState::Running, winner),
            ];
            assert_eq!(contents(&bridge).0, expected, "{rule:?}");
            // Either way the next change is newer than both states.
            bridge
                .add_child(RegionId::new_for_test(8, 0))
                .expect("child");
            assert!(remote.vector_clock.happens_before(clock(&bridge)));
        }

        let mut bridge = with_task("a", 1);
        bridge.config.conflict_resolution = ConflictResolution::Error;
        let clock_before = clock(&bridge).clone();
        let refused = bridge.apply_snapshot(&remote).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::CoordinationFailed);
        assert!(!holds(&bridge, 2));
        assert_eq!(*clock(&bridge), clock_before);
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, 0);
    }

    #[test]
    fn both_sides_of_a_conflict_choose_the_same_state() {
        for rule in [
            ConflictResolution::VectorClockBased,
            ConflictResolution::HighestSequence,
        ] {
            let (mut a, mut b) = (rival("a", 1, 10), rival("b", 2, 20));
            a.add_child(RegionId::new_for_test(8, 0)).expect("child");
            b.add_child(RegionId::new_for_test(8, 1)).expect("child");
            a.config.conflict_resolution = rule;
            b.config.conflict_resolution = rule;
            let (from_a, from_b) = (a.create_snapshot(NOW), b.create_snapshot(NOW));
            assert!(from_a.vector_clock.is_concurrent_with(&from_b.vector_clock));
            a.apply_snapshot(&from_b).expect("resolved");
            b.apply_snapshot(&from_a).expect("resolved");
            // Equal numbers: the later node name decides, on both sides, and no work is lost.
            assert_eq!(a.task_state(task(9)), Some((TaskState::Running, 20)));
            assert_eq!(contents(&a), contents(&b), "{rule:?}");
            assert_eq!(clock(&a), clock(&b), "{rule:?}");
            assert_eq!((contents(&a).0.len(), contents(&a).1.len()), (3, 2));
        }
    }

    #[test]
    fn a_closed_region_takes_no_work_from_a_conflict() {
        let mut bridge = named("a");
        bridge.config.conflict_resolution = ConflictResolution::LocalWins;
        let record = bridge.distributed.as_mut().expect("distributed");
        record.state = DistributedRegionState::Active;
        bridge.begin_close(None, NOW).expect("closing");
        bridge.begin_drain().expect("draining");
        bridge.begin_finalize().expect("finalizing");
        bridge.complete_close(NOW).expect("closed");

        let remote = with_task("b", 2).create_snapshot(NOW);
        assert!(remote.vector_clock.is_concurrent_with(clock(&bridge)));
        bridge.apply_snapshot(&remote).expect("resolved");
        assert_eq!(contents(&bridge), (vec![], vec![]));
        assert_eq!(bridge.effective_state(), EffectiveState::Closed);
    }

    proptest! {
        /// Two bridges change and tell each other in any order. A clock counts exactly the changes
        /// that its region has heard of, and equal clocks mean equal contents.
        #[test]
        fn a_clock_counts_the_changes_that_its_region_knows(
            steps in prop::collection::vec((0_usize..2, 0_u8..3, 0_u32..4), 0..48)
        ) {
            let nodes = [NodeId::new("a"), NodeId::new("b")];
            let mut bridges = [named("a"), named("b")];
            let mut known = [[0_u64; 2]; 2];
            let mut numbers = [0_u64; 2];
            for (round, (side, action, index)) in (1_u8..).zip(steps) {
                let other = 1 - side;
                match action {
                    0 => {
                        known[side][side] += u64::from(!holds(&bridges[side], index));
                        bridges[side].add_task(task(index)).expect("task");
                    }
                    1 if holds(&bridges[side], index) => {
                        known[side][side] += 1;
                        bridges[side]
                            .set_task_state(task(index), TaskState::Running, round)
                            .expect("report");
                    }
                    1 => {}
                    _ => {
                        numbers[side] += 1;
                        let author = if side == 0 { 1 } else { 2 };
                        let told = bridges[side].snapshot_as(NOW, author, 1, numbers[side]);
                        bridges[other].apply_snapshot(&told).expect("in order");
                        for (heard, count) in known[side].into_iter().enumerate() {
                            known[other][heard] = known[other][heard].max(count);
                        }
                    }
                }
                for (bridge, known) in bridges.iter().zip(known) {
                    prop_assert_eq!([0, 1].map(|n: usize| clock(bridge).get(&nodes[n])), known);
                }
                if known[0] == known[1] {
                    prop_assert_eq!(contents(&bridges[0]), contents(&bridges[1]));
                }
            }
        }
    }

    #[test]
    fn an_older_state_does_not_replace_a_newer_one_and_leaves_no_gap() {
        let mut author = with_task("a", 1);
        let first = author.create_snapshot(NOW);
        let mut heir = named("b");
        heir.apply_snapshot(&first).expect("recovery");
        heir.set_task_state(task(1), TaskState::Completed, 0)
            .expect("report");

        // The same state under a new number: the heir's change came after it.
        let second = author.create_snapshot(NOW);
        heir.apply_snapshot(&second).expect("known already");
        assert_eq!(heir.task_state(task(1)), Some((TaskState::Completed, 0)));
        assert!(heir.sync_state.sync_pending, "the change is still unsent");

        // The author learns of the change and goes on from there.
        author
            .apply_snapshot(&heir.create_snapshot(NOW))
            .expect("newer");
        author.add_task(task(3)).expect("task");
        heir.apply_snapshot(&author.create_snapshot(NOW))
            .expect("the number after the one that lost");
        assert!(holds(&heir, 3));
    }

    #[test]
    fn a_reader_is_not_taken_for_a_second_author() {
        let mut author = named("a");
        let mut reader = named("b");
        reader.config.conflict_resolution = ConflictResolution::Error;
        for index in 1..=4 {
            author.add_task(task(index)).expect("task");
            reader
                .apply_snapshot(&author.create_snapshot(NOW))
                .expect("no conflict without a change of the reader");
            assert!(holds(&reader, index));
        }
        assert_eq!(clock(&reader), clock(&author));
    }

    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    #[test]
    fn a_checkpoint_named_exactly_may_follow_a_gap() {
        let mut author = with_task("a", 1);
        let mut reader = named("b");
        reader
            .apply_snapshot(&author.create_snapshot(NOW))
            .expect("first");
        let _lost = author.create_snapshot(NOW);
        author.add_task(task(3)).expect("task");
        let third = author.create_snapshot(NOW);
        let identity = SnapshotIdentity {
            region_id: third.region_id,
            origin_id: third.origin_id,
            epoch: third.epoch,
            sequence: third.sequence,
        };

        assert!(reader.apply_snapshot(&third).is_err(), "a gap");
        let other = SnapshotIdentity {
            sequence: identity.sequence + 1,
            ..identity
        };
        let refused = reader.apply_checkpoint(&third, other).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ObjectMismatch);
        assert!(!holds(&reader, 3));

        reader.apply_checkpoint(&third, identity).expect("named");
        assert!(holds(&reader, 3));
        assert_eq!(reader.sync_state.last_applied_inbound_sequence, 3);
        author.add_task(task(4)).expect("task");
        reader
            .apply_snapshot(&author.create_snapshot(NOW))
            .expect("in order again");
    }

    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    #[test]
    fn a_replication_series_needs_a_name_and_a_newer_author() {
        let refused = |bridge: &mut RegionBridge, origin_id, epoch| {
            let error = bridge.begin_replication(origin_id, epoch).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidStateTransition);
        };
        refused(&mut unnamed(), 1, 1);

        let mut author = with_task("a", 1);
        author.begin_replication(5, 2).expect("series");
        assert!(author.sync_state.sync_pending);
        refused(&mut author, 5, 2);
        refused(&mut author, 9, 1);
        author.begin_replication(5, 3).expect("newer series");

        let mut heir = named("b");
        let snapshot = author.snapshot_as(NOW, 5, 3, 1);
        heir.apply_snapshot(&snapshot).expect("recovery");
        refused(&mut heir, 5, 3);
        heir.begin_replication(4, 4).expect("newer owner");
        assert!(snapshot.vector_clock.happens_before(clock(&heir)));
    }

    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    #[test]
    fn what_another_author_sent_goes_to_the_own_replicas_once() {
        let mut bridge = with_task("a", 1);
        bridge.begin_replication(5, 2).expect("series");
        let series = bridge.replication.as_mut().expect("series");
        series.new_changes = 0;
        let arrived = with_task("b", 2).create_snapshot(NOW);
        for _ in 0..2 {
            bridge.apply_snapshot(&arrived).expect("applied");
            assert_eq!(bridge.sync_state.pending_ops, 1);
            assert!(bridge.sync_state.sync_pending);
        }
    }

    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    #[test]
    fn exports_take_neither_numbers_nor_the_name_of_the_series() {
        let mut bridge = with_task("a", 1);
        let author = (bridge.snapshot_origin_id, bridge.snapshot_epoch);
        bridge
            .begin_replication(author.0, author.1)
            .expect("series");
        for number in 1..=3 {
            let export = bridge.create_snapshot(NOW);
            assert_eq!(export.sequence, number);
            assert_ne!((export.origin_id, export.epoch), author);
        }
        let series = bridge.replication.as_ref().expect("series");
        assert_eq!(series.sequence, 0);

        // The old call without a transport sends nothing, so it leaves everything to be sent.
        let outstanding = series.outstanding();
        bridge.sync(NOW).expect("sync");
        let series = bridge.replication.as_ref().expect("series");
        assert_eq!(series.outstanding(), outstanding);
        assert!(outstanding > 0);
    }
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;
    use serde_json::json;

    // =====================================================================
    // RegionMode Tests
    // =====================================================================

    #[test]
    fn mode_local() {
        let mode = RegionMode::local();
        assert!(!mode.is_replicated());
        assert!(!mode.is_distributed());
        assert_eq!(mode.replication_factor(), 1);
    }

    #[test]
    fn mode_distributed() {
        let mode = RegionMode::distributed(3);
        assert!(mode.is_replicated());
        assert!(mode.is_distributed());
        assert_eq!(mode.replication_factor(), 3);
    }

    #[test]
    fn mode_hybrid() {
        let mode = RegionMode::hybrid(2);
        assert!(mode.is_replicated());
        assert!(!mode.is_distributed());
        assert_eq!(mode.replication_factor(), 2);
    }

    #[test]
    #[should_panic(expected = "distributed region mode requires at least one replica")]
    fn mode_distributed_rejects_zero_replication() {
        let _ = RegionMode::distributed(0);
    }

    #[test]
    #[should_panic(expected = "hybrid region mode requires at least one replica")]
    fn mode_hybrid_rejects_zero_replication() {
        let _ = RegionMode::hybrid(0);
    }

    #[test]
    fn mode_default_is_local() {
        assert_eq!(RegionMode::default(), RegionMode::Local);
    }

    // =====================================================================
    // EffectiveState Tests
    // =====================================================================

    #[test]
    fn effective_state_local_open() {
        let state = EffectiveState::compute(RegionState::Open, None);
        assert_eq!(state, EffectiveState::Open);
        assert!(state.can_spawn());
        assert!(!state.needs_recovery());
    }

    #[test]
    fn effective_state_local_closing() {
        let state = EffectiveState::compute(RegionState::Closing, None);
        assert_eq!(state, EffectiveState::Closing);
        assert!(!state.can_spawn());
    }

    #[test]
    fn effective_state_local_closed() {
        let state = EffectiveState::compute(RegionState::Closed, None);
        assert_eq!(state, EffectiveState::Closed);
    }

    #[test]
    fn effective_state_distributed_active() {
        let state =
            EffectiveState::compute(RegionState::Open, Some(DistributedRegionState::Active));
        assert_eq!(state, EffectiveState::Open);
        assert!(state.can_spawn());
    }

    #[test]
    fn effective_state_distributed_initializing() {
        let state = EffectiveState::compute(
            RegionState::Open,
            Some(DistributedRegionState::Initializing),
        );
        assert_eq!(state, EffectiveState::Open);
    }

    #[test]
    fn effective_state_degraded() {
        let state =
            EffectiveState::compute(RegionState::Open, Some(DistributedRegionState::Degraded));
        assert_eq!(state, EffectiveState::Degraded);
        assert!(!state.can_spawn());
        assert!(state.needs_recovery());
    }

    #[test]
    fn effective_state_recovering() {
        let state =
            EffectiveState::compute(RegionState::Open, Some(DistributedRegionState::Recovering));
        assert_eq!(state, EffectiveState::Recovering);
        assert!(state.needs_recovery());
    }

    #[test]
    fn effective_state_inconsistent() {
        let state =
            EffectiveState::compute(RegionState::Closed, Some(DistributedRegionState::Active));
        assert!(state.is_inconsistent());
        assert!(state.needs_recovery());
    }

    #[test]
    fn effective_state_closing_distributed() {
        let state =
            EffectiveState::compute(RegionState::Closing, Some(DistributedRegionState::Closing));
        assert_eq!(state, EffectiveState::Closing);
    }

    #[test]
    fn effective_state_closed_distributed() {
        let state =
            EffectiveState::compute(RegionState::Closed, Some(DistributedRegionState::Closed));
        assert_eq!(state, EffectiveState::Closed);
    }

    // =====================================================================
    // Type Conversion Tests
    // =====================================================================

    #[test]
    fn local_state_to_distributed() {
        assert_eq!(
            RegionState::Open.to_distributed(),
            DistributedRegionState::Active
        );
        assert_eq!(
            RegionState::Closing.to_distributed(),
            DistributedRegionState::Closing
        );
        assert_eq!(
            RegionState::Draining.to_distributed(),
            DistributedRegionState::Closing
        );
        assert_eq!(
            RegionState::Finalizing.to_distributed(),
            DistributedRegionState::Closing
        );
        assert_eq!(
            RegionState::Closed.to_distributed(),
            DistributedRegionState::Closed
        );
    }

    #[test]
    fn distributed_state_to_local() {
        assert_eq!(DistributedRegionState::Active.to_local(), RegionState::Open);
        assert_eq!(
            DistributedRegionState::Initializing.to_local(),
            RegionState::Open
        );
        assert_eq!(
            DistributedRegionState::Degraded.to_local(),
            RegionState::Open
        );
        assert_eq!(
            DistributedRegionState::Recovering.to_local(),
            RegionState::Open
        );
        assert_eq!(
            DistributedRegionState::Closing.to_local(),
            RegionState::Closing
        );
        assert_eq!(
            DistributedRegionState::Closed.to_local(),
            RegionState::Closed
        );
    }

    #[test]
    fn is_lossless_conversion() {
        assert!(DistributedRegionState::Active.is_lossless());
        assert!(DistributedRegionState::Closing.is_lossless());
        assert!(DistributedRegionState::Closed.is_lossless());
        assert!(!DistributedRegionState::Degraded.is_lossless());
        assert!(!DistributedRegionState::Recovering.is_lossless());
        assert!(!DistributedRegionState::Initializing.is_lossless());
    }

    #[test]
    fn budget_to_distributed() {
        let budget = Budget::new().with_poll_quota(100).with_cost_quota(500);
        let snapshot = budget.to_distributed();

        assert_eq!(snapshot.polls_remaining, Some(100));
        assert_eq!(snapshot.cost_remaining, Some(500));
    }

    // =====================================================================
    // Bridge Creation Tests
    // =====================================================================

    #[test]
    fn bridge_new_local() {
        let bridge = RegionBridge::new_local(RegionId::new_for_test(1, 0), None, Budget::default());

        assert_eq!(bridge.mode(), RegionMode::Local);
        assert!(bridge.distributed().is_none());
        assert!(bridge.can_spawn());
        assert_eq!(bridge.local_state(), RegionState::Open);
    }

    #[test]
    fn bridge_new_distributed() {
        let bridge = RegionBridge::new_distributed(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            DistributedRegionConfig::default(),
        );

        assert!(bridge.mode().is_distributed());
        assert!(bridge.distributed().is_some());
    }

    #[test]
    fn bridge_with_mode_local() {
        let bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::Local,
        );

        assert_eq!(bridge.mode(), RegionMode::Local);
    }

    #[test]
    fn bridge_with_mode_distributed() {
        let bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::distributed(3),
        );

        assert!(bridge.mode().is_distributed());
        assert!(bridge.distributed().is_some());
    }

    #[test]
    fn bridge_with_mode_distributed_single_replica_derives_valid_quorum() {
        let bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::distributed(1),
        );

        let distributed = bridge.distributed().expect("distributed mode");
        assert_eq!(distributed.config.replication_factor, 1);
        assert_eq!(distributed.config.min_quorum, 1);
        assert_eq!(
            distributed.config.write_consistency,
            ConsistencyLevel::Quorum
        );
    }

    #[test]
    #[should_panic(expected = "distributed region mode requires at least one replica")]
    fn bridge_with_mode_distributed_rejects_zero_replication_literal() {
        let _ = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::Distributed {
                replication_factor: 0,
                consistency: ConsistencyLevel::Quorum,
            },
        );
    }

    // =====================================================================
    // Lifecycle Coordination Tests
    // =====================================================================

    #[test]
    fn bridge_begin_close_local() {
        let mut bridge = create_local_bridge();

        let result = bridge.begin_close(None, Time::from_secs(0)).unwrap();

        assert!(result.local_changed);
        assert!(result.distributed_transition.is_none());
        assert_eq!(result.effective_state, EffectiveState::Closing);
    }

    #[test]
    fn bridge_begin_close_distributed() {
        let mut bridge = create_active_bridge();

        let result = bridge.begin_close(None, Time::from_secs(1)).unwrap();

        assert!(result.local_changed);
        assert!(result.distributed_transition.is_some());
        assert_eq!(result.effective_state, EffectiveState::Closing);
    }

    #[test]
    fn bridge_full_lifecycle() {
        let mut bridge = create_local_bridge();

        // Close.
        bridge.begin_close(None, Time::from_secs(0)).unwrap();
        assert!(!bridge.can_spawn());

        // Drain.
        bridge.begin_drain().unwrap();

        // Finalize.
        bridge.begin_finalize().unwrap();

        // Complete.
        bridge.complete_close(Time::from_secs(1)).unwrap();
        assert_eq!(bridge.effective_state(), EffectiveState::Closed);
    }

    #[test]
    fn bridge_cannot_spawn_when_closed() {
        let mut bridge = create_local_bridge();
        bridge.begin_close(None, Time::from_secs(0)).unwrap();

        let result = bridge.add_task(TaskId::new_for_test(1, 0));
        assert!(result.is_err());
    }

    // =====================================================================
    // Child/Task Management Tests
    // =====================================================================

    #[test]
    fn bridge_add_remove_task() {
        let mut bridge = create_local_bridge();
        let task_id = TaskId::new_for_test(1, 0);

        bridge.add_task(task_id).unwrap();
        assert!(bridge.has_live_work());
        assert!(bridge.sync_state.sync_pending);

        bridge.remove_task(task_id);
        assert!(!bridge.has_live_work());
    }

    #[test]
    fn bridge_add_remove_child() {
        let mut bridge = create_local_bridge();
        let child_id = RegionId::new_for_test(2, 0);

        bridge.add_child(child_id).unwrap();
        assert!(bridge.has_live_work());

        bridge.remove_child(child_id);
        assert!(!bridge.has_live_work());
    }

    // =====================================================================
    // Sync Tests
    // =====================================================================

    #[test]
    fn sync_not_needed_local() {
        let mut bridge = create_local_bridge();
        let result = bridge.sync(Time::from_secs(1)).unwrap();
        assert!(matches!(result, SyncResult::NotNeeded));
    }

    #[test]
    fn sync_after_changes() {
        let mut bridge = create_distributed_bridge();
        bridge.sync_state.sync_pending = true;

        let sync_time = Time::from_secs(10);
        let result = bridge.sync(sync_time).unwrap();
        assert!(matches!(result, SyncResult::Synced { .. }));
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.last_sync_time, Some(sync_time));
    }

    // =====================================================================
    // Snapshot Tests
    // =====================================================================

    #[test]
    fn create_snapshot_increments_sequence() {
        let mut bridge = create_local_bridge();

        let snap1 = bridge.create_snapshot(Time::from_secs(10));
        let snap2 = bridge.create_snapshot(Time::from_secs(11));

        assert_eq!(snap1.sequence, 1);
        assert_eq!(snap2.sequence, 2);
        assert_eq!(snap1.region_id, bridge.id());
        assert_eq!(snap1.timestamp, Time::from_secs(10));
        assert_eq!(snap2.timestamp, Time::from_secs(11));
    }

    #[test]
    fn snapshot_includes_tasks() {
        let mut bridge = create_local_bridge();
        bridge.add_task(TaskId::new_for_test(1, 0)).unwrap();
        bridge.add_task(TaskId::new_for_test(2, 0)).unwrap();

        let snap = bridge.create_snapshot(Time::from_secs(20));
        assert_eq!(snap.tasks.len(), 2);
    }

    #[test]
    fn apply_snapshot_updates_sync_state() {
        let mut bridge = create_local_bridge();
        bridge.sync_state.sync_pending = true;
        bridge.sync_state.pending_ops = 7;

        let snap = RegionSnapshot {
            region_id: bridge.id(),
            state: RegionState::Open,
            timestamp: Time::from_secs(100),
            sequence: 42,
            vector_clock: crate::trace::distributed::vclock::VectorClock::new(),
            origin_id: 1,
            epoch: 1,
            tasks: vec![],
            children: vec![],
            finalizer_count: 0,
            budget: BudgetSnapshot {
                deadline_nanos: None,
                polls_remaining: None,
                cost_remaining: None,
            },
            cancel_reason: None,
            parent: None,
            metadata: vec![],
            auth_tag: crate::security::AuthenticationTag::zero(),
        };

        bridge.apply_snapshot(&snap).unwrap();
        assert_eq!(bridge.sync_state.last_synced_sequence, 42);
        assert_eq!(bridge.sync_state.last_sync_time, Some(Time::from_secs(100)));
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.pending_ops, 0);
    }

    #[test]
    fn apply_snapshot_advances_local_sequence_counter() {
        let mut bridge = create_local_bridge();

        let snap = RegionSnapshot {
            region_id: bridge.id(),
            state: RegionState::Open,
            timestamp: Time::from_secs(100),
            sequence: 42,
            vector_clock: crate::trace::distributed::vclock::VectorClock::new(),
            origin_id: 1,
            epoch: 1,
            tasks: vec![],
            children: vec![],
            finalizer_count: 0,
            budget: BudgetSnapshot {
                deadline_nanos: None,
                polls_remaining: None,
                cost_remaining: None,
            },
            cancel_reason: None,
            parent: None,
            metadata: vec![],
            auth_tag: crate::security::AuthenticationTag::zero(),
        };

        bridge.apply_snapshot(&snap).unwrap();

        let next = bridge.create_snapshot(Time::from_secs(101));
        assert_eq!(next.sequence, 43);
    }

    #[test]
    fn apply_snapshot_mismatch() {
        let mut bridge = create_local_bridge();

        let snap = RegionSnapshot {
            region_id: RegionId::new_for_test(999, 0),
            state: RegionState::Open,
            timestamp: Time::ZERO,
            sequence: 1,
            vector_clock: crate::trace::distributed::vclock::VectorClock::new(),
            origin_id: 1,
            epoch: 1,
            tasks: vec![],
            children: vec![],
            finalizer_count: 0,
            budget: BudgetSnapshot {
                deadline_nanos: None,
                polls_remaining: None,
                cost_remaining: None,
            },
            cancel_reason: None,
            parent: None,
            metadata: vec![],
            auth_tag: crate::security::AuthenticationTag::zero(),
        };

        let result = bridge.apply_snapshot(&snap);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ObjectMismatch);
    }

    // =====================================================================
    // Mode Upgrade Tests
    // =====================================================================

    #[test]
    fn upgrade_local_to_distributed() {
        let mut bridge = create_local_bridge();

        let config = DistributedRegionConfig {
            replication_factor: 3,
            ..Default::default()
        };
        let replicas = create_test_replicas(3);

        let result = bridge
            .upgrade_to_distributed(Time::from_secs(30), config, &replicas)
            .unwrap();

        assert_eq!(result.previous_mode, RegionMode::Local);
        assert!(result.new_mode.is_distributed());
        assert!(bridge.distributed().is_some());
    }

    #[test]
    fn upgrade_not_allowed() {
        let mut bridge = create_local_bridge();
        bridge.config.allow_upgrade = false;

        let result = bridge.upgrade_to_distributed(
            Time::from_secs(31),
            DistributedRegionConfig::default(),
            &create_test_replicas(3),
        );

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::InvalidStateTransition
        );
    }

    #[test]
    fn upgrade_already_distributed() {
        let mut bridge = create_distributed_bridge();

        let result = bridge.upgrade_to_distributed(
            Time::from_secs(32),
            DistributedRegionConfig::default(),
            &create_test_replicas(3),
        );

        assert!(result.is_err());
    }

    #[test]
    fn upgrade_only_from_open() {
        let mut bridge = create_local_bridge();
        bridge.begin_close(None, Time::from_secs(0)).unwrap();

        let result = bridge.upgrade_to_distributed(
            Time::from_secs(33),
            DistributedRegionConfig::default(),
            &create_test_replicas(3),
        );

        assert!(result.is_err());
    }

    // =====================================================================
    // Helpers
    // =====================================================================

    fn create_local_bridge() -> RegionBridge {
        RegionBridge::new_local(RegionId::new_for_test(1, 0), None, Budget::default())
    }

    fn create_distributed_bridge() -> RegionBridge {
        RegionBridge::new_distributed(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            DistributedRegionConfig::default(),
        )
    }

    /// A distributed bridge with the two replicas that an active region needs.
    fn create_active_bridge() -> RegionBridge {
        let mut bridge = create_distributed_bridge();
        let dist = bridge.distributed.as_mut().unwrap();
        for replica in create_test_replicas(2) {
            dist.add_replica(replica).unwrap();
        }
        dist.activate(Time::from_secs(0)).unwrap();
        bridge
    }

    fn create_test_replicas(count: usize) -> Vec<ReplicaInfo> {
        (0..count)
            .map(|i| ReplicaInfo::new(&format!("r{i}"), &format!("addr{i}")))
            .collect()
    }

    fn scrub_region_snapshot_for_snapshot_test(snapshot: &RegionSnapshot) -> serde_json::Value {
        json!({
            "region_id": "[region_id]",
            "state": format!("{:?}", snapshot.state),
            "timestamp_nanos": "[timestamp_nanos]",
            "sequence": snapshot.sequence,
            "tasks": snapshot.tasks.iter().map(|task| {
                json!({
                    "task_id": "[task_id]",
                    "state": format!("{:?}", task.state),
                    "priority": task.priority,
                })
            }).collect::<Vec<_>>(),
            "children": snapshot.children.iter().map(|_| "[child_region_id]").collect::<Vec<_>>(),
            "finalizer_count": snapshot.finalizer_count,
            "budget": {
                "deadline_nanos": snapshot
                    .budget
                    .deadline_nanos
                    .map(|_| "[deadline_nanos]"),
                "polls_remaining": snapshot.budget.polls_remaining,
                "cost_remaining": snapshot.budget.cost_remaining,
            },
            "cancel_reason": snapshot.cancel_reason,
            "parent": snapshot.parent.map(|_| "[parent_region_id]"),
            "metadata": snapshot.metadata,
        })
    }

    fn scrub_bridge_sequence_advancement_step(
        applied_sequence: u64,
        bridge: &RegionBridge,
    ) -> serde_json::Value {
        json!({
            "applied_sequence": applied_sequence,
            "bridge_sequence": bridge.sequence,
            "last_synced_sequence": bridge.sync_state.last_synced_sequence,
            "last_sync_time_nanos": bridge.sync_state.last_sync_time.map(|_| "[timestamp_nanos]"),
            "sync_pending": bridge.sync_state.sync_pending,
            "pending_ops": bridge.sync_state.pending_ops,
            "local_state": format!("{:?}", bridge.local.state()),
            "task_count": bridge.local.task_ids().len(),
            "child_count": bridge.local.child_ids().len(),
            "cancel_reason": bridge
                .local
                .cancel_reason()
                .map(|reason| reason.kind.as_str().to_owned()),
        })
    }

    fn run_bridge_sequence_advancement_scenario(
        snapshots: &[&RegionSnapshot],
    ) -> Vec<serde_json::Value> {
        let mut bridge = create_local_bridge();
        let mut steps = Vec::with_capacity(snapshots.len());

        for &snapshot in snapshots {
            bridge.apply_snapshot(snapshot).unwrap();
            steps.push(scrub_bridge_sequence_advancement_step(
                snapshot.sequence,
                &bridge,
            ));
        }

        steps
    }

    fn strip_applied_sequence(step: &serde_json::Value) -> serde_json::Value {
        let mut object = step
            .as_object()
            .expect("bridge sequence snapshot step should be an object")
            .clone();
        object.remove("applied_sequence");
        serde_json::Value::Object(object)
    }

    // =====================================================================
    // Lifecycle Race / Edge Case Tests (bd-fgs0)
    // =====================================================================

    #[test]
    fn upgrade_while_tasks_running() {
        // Upgrade Local→Distributed while tasks are active in the region.
        let mut bridge = create_local_bridge();
        bridge.add_task(TaskId::new_for_test(1, 0)).unwrap();
        bridge.add_task(TaskId::new_for_test(2, 0)).unwrap();
        assert!(bridge.has_live_work());

        let config = DistributedRegionConfig {
            replication_factor: 3,
            ..Default::default()
        };
        let result = bridge
            .upgrade_to_distributed(Time::from_secs(34), config, &create_test_replicas(3))
            .unwrap();

        assert!(result.new_mode.is_distributed());
        // Tasks should still be present after upgrade.
        assert!(bridge.has_live_work());
        // Snapshot taken during upgrade should include the tasks.
        assert!(result.snapshot_sequence > 0);
    }

    #[test]
    fn snapshot_monotonic_under_rapid_changes() {
        let mut bridge = create_local_bridge();

        let mut prev_seq = 0;
        for i in 0u32..20 {
            // Interleave task add/remove with snapshots.
            let tid = TaskId::new_for_test(i, 0);
            bridge.add_task(tid).unwrap();
            let snap = bridge.create_snapshot(Time::from_secs(u64::from(i).saturating_add(1)));
            assert!(
                snap.sequence > prev_seq,
                "sequence must be monotonically increasing"
            );
            prev_seq = snap.sequence;
            bridge.remove_task(tid);
        }
    }

    #[test]
    fn double_close_local() {
        let mut bridge = create_local_bridge();

        let result1 = bridge.begin_close(None, Time::from_secs(0)).unwrap();
        assert!(result1.local_changed);

        // Second close — should not change state (already closing).
        let result2 = bridge.begin_close(None, Time::from_secs(1)).unwrap();
        assert!(!result2.local_changed);
        assert_eq!(result2.effective_state, EffectiveState::Closing);
    }

    #[test]
    fn double_close_distributed() {
        let mut bridge = create_distributed_bridge();

        let result1 = bridge.begin_close(None, Time::from_secs(0)).unwrap();
        assert!(result1.local_changed);
        assert!(result1.distributed_transition.is_some());
        assert_eq!(result1.effective_state, EffectiveState::Closing);

        let result2 = bridge.begin_close(None, Time::from_secs(1)).unwrap();
        assert!(!result2.local_changed);
        assert!(result2.distributed_transition.is_none());
        assert_eq!(result2.effective_state, EffectiveState::Closing);
    }

    #[test]
    fn double_complete_close_local() {
        let mut bridge = create_local_bridge();
        bridge.begin_close(None, Time::from_secs(0)).unwrap();
        bridge.begin_drain().unwrap();
        bridge.begin_finalize().unwrap();

        let result1 = bridge.complete_close(Time::from_secs(1)).unwrap();
        assert!(result1.local_changed);
        assert_eq!(result1.effective_state, EffectiveState::Closed);

        // Second complete_close — already closed, no change.
        let result2 = bridge.complete_close(Time::from_secs(2)).unwrap();
        assert!(!result2.local_changed);
    }

    #[test]
    fn double_complete_close_distributed() {
        let mut bridge = create_distributed_bridge();
        bridge.begin_close(None, Time::from_secs(0)).unwrap();
        bridge.begin_drain().unwrap();
        bridge.begin_finalize().unwrap();

        let result1 = bridge.complete_close(Time::from_secs(1)).unwrap();
        assert!(result1.local_changed);
        assert!(result1.distributed_transition.is_some());
        assert_eq!(result1.effective_state, EffectiveState::Closed);

        let result2 = bridge.complete_close(Time::from_secs(2)).unwrap();
        assert!(!result2.local_changed);
        assert!(result2.distributed_transition.is_none());
        assert_eq!(result2.effective_state, EffectiveState::Closed);
    }

    /// br-asupersync-60rane: regression. complete_close must attempt the
    /// distributed transition first so a `?`-bail leaves local untouched.
    /// Without this ordering, `local=Closed, dist=Initializing` is reachable
    /// and `effective_state()` reports Inconsistent with no rollback path.
    #[test]
    fn complete_close_dist_failure_does_not_advance_local() {
        let mut bridge = create_distributed_bridge();
        // Bridge starts with dist in Initializing — `complete_close` requires
        // Closing→Closed and so will fail validate_transition. Local also
        // starts in Open and has not been driven through begin_close.
        let local_state_before = bridge.local_state();
        let dist_state_before = bridge
            .distributed_state()
            .expect("distributed bridge has dist record");

        let result = bridge.complete_close(Time::from_secs(0));
        assert!(
            result.is_err(),
            "complete_close on Initializing dist must return Err"
        );
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::InvalidStateTransition
        );

        // Atomicity: neither local nor dist may have been mutated.
        assert_eq!(bridge.local_state(), local_state_before);
        assert_eq!(
            bridge.distributed_state(),
            Some(dist_state_before),
            "dist state must be untouched on Err"
        );
        // sync_pending must NOT have been bumped on a failed transition.
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.pending_ops, 0);
    }

    /// br-asupersync-60rane: regression. begin_close must attempt the
    /// distributed transition first so a `?`-bail leaves local untouched.
    /// The path is dead in practice (the bridge filters Closing/Closed before
    /// calling dist.begin_close), but the ordering invariant must hold so
    /// future loosening of validate_transition cannot reintroduce the leak.
    #[test]
    fn begin_close_then_complete_close_dist_failure_does_not_advance_local() {
        // Construct a bridge where begin_close has already moved both into
        // Closing, then forcibly desync dist back to Active so complete_close
        // fails on dist (Active→Closed not allowed) — this is the only
        // scenario in which complete_close's `?` actually fires under the
        // current state machine.
        let mut bridge = create_active_bridge();
        // Drive both into Closing via the public API.
        bridge.begin_close(None, Time::from_secs(1)).unwrap();
        // Forcibly revert dist to Active to simulate a desync where
        // complete_close on dist would fail validate_transition.
        if let Some(ref mut dist) = bridge.distributed {
            dist.state = DistributedRegionState::Active;
        }
        let local_state_before = bridge.local_state();

        let result = bridge.complete_close(Time::from_secs(2));
        assert!(result.is_err(), "Active→Closed must be rejected");
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::InvalidStateTransition
        );

        // Local state must be exactly what it was before the call —
        // no advance to Closed despite the dist failure.
        assert_eq!(bridge.local_state(), local_state_before);
        assert_eq!(
            bridge.distributed_state(),
            Some(DistributedRegionState::Active),
            "dist state must be untouched on Err"
        );
    }

    #[test]
    fn close_with_cancel_reason() {
        let mut bridge = create_local_bridge();

        let reason = CancelReason::timeout();
        let result = bridge
            .begin_close(Some(reason), Time::from_secs(0))
            .unwrap();

        assert!(result.local_changed);
        assert_eq!(result.effective_state, EffectiveState::Closing);
    }

    #[test]
    fn add_child_after_close_rejected() {
        let mut bridge = create_local_bridge();
        bridge.begin_close(None, Time::from_secs(0)).unwrap();

        let result = bridge.add_child(RegionId::new_for_test(2, 0));
        assert!(result.is_err());
    }

    #[test]
    fn sync_not_needed_when_no_changes() {
        let mut bridge = create_distributed_bridge();
        // sync_pending is false by default.
        assert!(!bridge.sync_state.sync_pending);

        let result = bridge.sync(Time::from_secs(40)).unwrap();
        assert!(matches!(result, SyncResult::NotNeeded));
    }

    #[test]
    fn sync_clears_pending_ops() {
        let mut bridge = create_distributed_bridge();
        bridge.sync_state.sync_pending = true;
        bridge.sync_state.pending_ops = 5;

        let sync_time = Time::from_secs(41);
        let result = bridge.sync(sync_time).unwrap();
        assert!(matches!(result, SyncResult::Synced { .. }));
        assert_eq!(bridge.sync_state.pending_ops, 0);
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.last_sync_time, Some(sync_time));
    }

    #[test]
    fn pending_ops_counts_only_real_mutations() {
        let mut bridge = create_distributed_bridge();

        bridge.add_task(TaskId::new_for_test(1, 0)).unwrap();
        bridge.add_task(TaskId::new_for_test(1, 0)).unwrap(); // duplicate, no mutation
        bridge.remove_task(TaskId::new_for_test(999, 0)); // absent, no mutation
        bridge.remove_task(TaskId::new_for_test(1, 0)); // present, mutation

        bridge.add_child(RegionId::new_for_test(2, 0)).unwrap();
        bridge.add_child(RegionId::new_for_test(2, 0)).unwrap(); // duplicate, no mutation
        bridge.remove_child(RegionId::new_for_test(777, 0)); // absent, no mutation
        bridge.remove_child(RegionId::new_for_test(2, 0)); // present, mutation

        assert!(bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.pending_ops, 4);
    }

    #[test]
    fn close_transitions_mark_sync_pending() {
        let mut bridge = create_active_bridge();
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.pending_ops, 0);

        bridge.begin_close(None, Time::from_secs(1)).unwrap();
        assert!(bridge.sync_state.sync_pending);
        assert!(bridge.sync_state.pending_ops >= 1);
    }

    #[test]
    fn upgrade_snapshot_sequence_matches() {
        let mut bridge = create_local_bridge();

        // Create two snapshots first to advance sequence.
        let _ = bridge.create_snapshot(Time::from_secs(50));
        let _ = bridge.create_snapshot(Time::from_secs(51));
        assert_eq!(bridge.sequence, 2);

        let config = DistributedRegionConfig {
            replication_factor: 3,
            ..Default::default()
        };
        let result = bridge
            .upgrade_to_distributed(Time::from_secs(52), config, &create_test_replicas(3))
            .unwrap();

        // Upgrade creates a snapshot, so sequence should be 3.
        assert_eq!(result.snapshot_sequence, 3);
    }

    #[test]
    fn bridge_with_mode_hybrid() {
        let bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::hybrid(2),
        );

        assert!(bridge.mode().is_replicated());
        assert!(!bridge.mode().is_distributed());
        // Hybrid keeps a local copy AND replicates asynchronously: the
        // distributed record must exist so replication paths fire.
        let dist = bridge
            .distributed()
            .expect("hybrid mode must create a distributed record so it actually replicates");
        assert_eq!(dist.config.replication_factor, 2);
        assert_eq!(dist.config.min_quorum, 1);
        assert_eq!(dist.config.write_consistency, ConsistencyLevel::One);
        // Bridge config should reflect async-with-lag semantics.
        assert_eq!(bridge.config.sync_mode, SyncMode::Asynchronous);
    }

    #[test]
    #[should_panic(expected = "hybrid region mode requires at least one replica")]
    fn bridge_with_mode_hybrid_rejects_zero_replication_literal() {
        let _ = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::Hybrid {
                replication_factor: 0,
                max_lag: Duration::from_secs(1),
            },
        );
    }

    #[test]
    fn upgrade_to_distributed_rejects_zero_replication_without_panicking() {
        let mut bridge = create_local_bridge();
        let config = DistributedRegionConfig {
            min_quorum: 1,
            replication_factor: 0,
            ..Default::default()
        };

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bridge.upgrade_to_distributed(Time::from_secs(53), config, &[])
        }))
        .expect("invalid config should return Err rather than panic");
        let err = result.expect_err("zero-replica config must be rejected");

        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("replication_factor >= 1"));
        assert_eq!(bridge.mode(), RegionMode::Local);
        assert!(bridge.distributed().is_none());
    }

    #[test]
    fn upgrade_to_distributed_rejects_invalid_quorum_without_panicking() {
        let mut bridge = create_local_bridge();
        let config = DistributedRegionConfig {
            min_quorum: 3,
            replication_factor: 2,
            ..Default::default()
        };

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bridge.upgrade_to_distributed(Time::from_secs(54), config, &[])
        }))
        .expect("invalid config should return Err rather than panic");
        let err = result.expect_err("out-of-range quorum must be rejected");

        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("min_quorum in 1..=replication_factor")
        );
        assert_eq!(bridge.mode(), RegionMode::Local);
        assert!(bridge.distributed().is_none());
    }

    #[test]
    fn effective_state_draining_with_distributed_closing() {
        let state =
            EffectiveState::compute(RegionState::Draining, Some(DistributedRegionState::Closing));
        assert_eq!(state, EffectiveState::Closing);
    }

    #[test]
    fn effective_state_finalizing_with_distributed_closing() {
        let state = EffectiveState::compute(
            RegionState::Finalizing,
            Some(DistributedRegionState::Closing),
        );
        assert_eq!(state, EffectiveState::Closing);
    }

    #[test]
    fn bridge_config_defaults() {
        let config = BridgeConfig::default();
        assert!(config.allow_upgrade);
        assert_eq!(config.sync_timeout, Duration::from_secs(5));
        assert_eq!(config.sync_mode, SyncMode::Synchronous);
        assert_eq!(
            config.conflict_resolution,
            ConflictResolution::VectorClockBased
        );
    }

    #[test]
    fn sync_state_default() {
        let state = SyncState::default();
        assert_eq!(state.last_synced_sequence, 0);
        assert!(!state.sync_pending);
        assert_eq!(state.pending_ops, 0);
        assert!(state.last_sync_time.is_none());
        assert!(state.last_sync_error.is_none());
    }

    #[test]
    fn snapshot_includes_children() {
        let mut bridge = create_local_bridge();
        bridge.add_child(RegionId::new_for_test(2, 0)).unwrap();
        bridge.add_child(RegionId::new_for_test(3, 0)).unwrap();

        let snap = bridge.create_snapshot(Time::from_secs(60));
        assert_eq!(snap.children.len(), 2);
    }

    #[test]
    fn region_snapshot_json_snapshot_scrubs_ids_and_wall_clock() {
        let budget = Budget::new()
            .with_deadline(Time::from_secs(90))
            .with_poll_quota(12)
            .with_cost_quota(34);
        let mut bridge = RegionBridge::new_local(
            RegionId::new_for_test(7, 0),
            Some(RegionId::new_for_test(4, 1)),
            budget,
        );

        bridge.add_task(TaskId::new_for_test(3, 0)).unwrap();
        bridge.add_task(TaskId::new_for_test(5, 2)).unwrap();
        bridge.add_child(RegionId::new_for_test(8, 0)).unwrap();
        bridge.add_child(RegionId::new_for_test(9, 1)).unwrap();
        bridge
            .begin_close(Some(CancelReason::timeout()), Time::from_secs(55))
            .unwrap();

        let snapshot = bridge.create_snapshot(Time::from_secs(56));

        insta::assert_json_snapshot!(
            "region_snapshot_scrubbed",
            scrub_region_snapshot_for_snapshot_test(&snapshot)
        );
    }

    #[test]
    fn bridge_sequence_advancement_scrubbed() {
        let mut source = create_local_bridge();

        source.add_task(TaskId::new_for_test(11, 0)).unwrap();
        let snap1 = source.create_snapshot(Time::from_secs(10));

        source.add_child(RegionId::new_for_test(2, 0)).unwrap();
        source.add_task(TaskId::new_for_test(12, 0)).unwrap();
        let snap2 = source.create_snapshot(Time::from_secs(11));

        source
            .begin_close(Some(CancelReason::timeout()), Time::from_secs(12))
            .unwrap();
        // The target keeps this task: a snapshot only adds tasks.
        source.remove_task(TaskId::new_for_test(11, 0));
        let snap3 = source.create_snapshot(Time::from_secs(13));

        let normal = run_bridge_sequence_advancement_scenario(&[&snap1, &snap2, &snap3]);
        let reordered = run_bridge_sequence_advancement_scenario(&[&snap2, &snap1, &snap3]);
        let duplicate =
            run_bridge_sequence_advancement_scenario(&[&snap1, &snap1, &snap2, &snap2, &snap3]);

        assert_eq!(
            normal.last(),
            reordered.last(),
            "reordered delivery should converge to the same final state"
        );
        assert_eq!(
            normal.last(),
            duplicate.last(),
            "duplicate delivery should converge to the same final state"
        );
        assert_eq!(
            strip_applied_sequence(&reordered[0]),
            strip_applied_sequence(&reordered[1]),
            "older snapshots must be ignored after a newer sequence lands"
        );
        assert_eq!(
            strip_applied_sequence(&duplicate[0]),
            strip_applied_sequence(&duplicate[1]),
            "duplicate sequence 1 delivery must be idempotent"
        );
        assert_eq!(
            strip_applied_sequence(&duplicate[2]),
            strip_applied_sequence(&duplicate[3]),
            "duplicate sequence 2 delivery must be idempotent"
        );

        insta::assert_json_snapshot!(
            "bridge_sequence_advancement_scrubbed",
            json!({
                "normal": normal,
                "reordered": reordered,
                "duplicate": duplicate,
            })
        );
    }

    #[test]
    fn region_mode_debug_clone_copy_default_eq() {
        let m = RegionMode::default();
        assert_eq!(m, RegionMode::Local);
        let dbg = format!("{m:?}");
        assert!(dbg.contains("Local"), "{dbg}");

        let dist = RegionMode::distributed(3);
        let copied: RegionMode = dist;
        let cloned = dist;
        assert_eq!(copied, cloned);
        assert_ne!(dist, RegionMode::Local);
    }

    #[test]
    fn sync_mode_debug_clone_copy_eq() {
        let s = SyncMode::Synchronous;
        let dbg = format!("{s:?}");
        assert!(dbg.contains("Synchronous"), "{dbg}");
        let copied: SyncMode = s;
        let cloned = s;
        assert_eq!(copied, cloned);
        assert_ne!(s, SyncMode::Asynchronous);
    }

    #[test]
    fn conflict_resolution_debug_clone_copy_eq() {
        let c = ConflictResolution::DistributedWins;
        let dbg = format!("{c:?}");
        assert!(dbg.contains("DistributedWins"), "{dbg}");
        let copied: ConflictResolution = c;
        let cloned = c;
        assert_eq!(copied, cloned);
    }

    #[test]
    fn bridge_config_debug_clone_default() {
        let c = BridgeConfig::default();
        let dbg = format!("{c:?}");
        assert!(dbg.contains("BridgeConfig"), "{dbg}");
        assert!(c.allow_upgrade);
        let cloned = c;
        assert_eq!(format!("{cloned:?}"), dbg);
    }

    #[test]
    fn effective_state_debug_clone_copy_eq() {
        let e = EffectiveState::Open;
        let dbg = format!("{e:?}");
        assert!(dbg.contains("Open"), "{dbg}");
        let copied: EffectiveState = e;
        let cloned = e;
        assert_eq!(copied, cloned);
        assert_ne!(e, EffectiveState::Closed);
    }

    #[test]
    fn sync_state_debug_clone_default() {
        let s = SyncState::default();
        let dbg = format!("{s:?}");
        assert!(dbg.contains("SyncState"), "{dbg}");
        assert_eq!(s.pending_ops, 0);
        let cloned = s;
        assert_eq!(format!("{cloned:?}"), dbg);
    }

    #[test]
    fn distributed_close_full_lifecycle() {
        let mut bridge = create_active_bridge();

        // Begin close — both local and distributed should transition.
        let result = bridge.begin_close(None, Time::from_secs(1)).unwrap();
        assert!(result.local_changed);
        assert!(result.distributed_transition.is_some());

        // Drain and finalize.
        bridge.begin_drain().unwrap();
        bridge.begin_finalize().unwrap();

        // Complete close.
        let result = bridge.complete_close(Time::from_secs(2)).unwrap();
        assert_eq!(result.effective_state, EffectiveState::Closed);
    }

    // =================================================================
    // B6 Invariant Tests (asupersync-3narc.2.6)
    // =================================================================

    /// Invariant: all state pairs that do NOT match an explicit rule in
    /// `EffectiveState::compute` must produce `Inconsistent` with the
    /// correct local and distributed states preserved.
    #[test]
    fn effective_state_inconsistent_pairs_are_exhaustive() {
        // These pairs should all produce Inconsistent.
        let inconsistent_pairs: &[(RegionState, DistributedRegionState)] = &[
            (RegionState::Closed, DistributedRegionState::Active),
            (RegionState::Closed, DistributedRegionState::Initializing),
            (RegionState::Closed, DistributedRegionState::Degraded),
            (RegionState::Closed, DistributedRegionState::Recovering),
            (RegionState::Closed, DistributedRegionState::Closing),
            (RegionState::Closing, DistributedRegionState::Active),
            (RegionState::Closing, DistributedRegionState::Initializing),
            (RegionState::Closing, DistributedRegionState::Degraded),
            (RegionState::Closing, DistributedRegionState::Recovering),
            (RegionState::Closing, DistributedRegionState::Closed),
            (RegionState::Draining, DistributedRegionState::Active),
            (RegionState::Draining, DistributedRegionState::Initializing),
            (RegionState::Draining, DistributedRegionState::Degraded),
            (RegionState::Draining, DistributedRegionState::Recovering),
            (RegionState::Draining, DistributedRegionState::Closed),
            (RegionState::Finalizing, DistributedRegionState::Active),
            (
                RegionState::Finalizing,
                DistributedRegionState::Initializing,
            ),
            (RegionState::Finalizing, DistributedRegionState::Degraded),
            (RegionState::Finalizing, DistributedRegionState::Recovering),
            (RegionState::Finalizing, DistributedRegionState::Closed),
            (RegionState::Open, DistributedRegionState::Closing),
            (RegionState::Open, DistributedRegionState::Closed),
        ];

        for (local, distributed) in inconsistent_pairs {
            let state = EffectiveState::compute(*local, Some(*distributed));
            assert!(
                state.is_inconsistent(),
                "({local:?}, {distributed:?}) should be Inconsistent, got {state:?}"
            );
            if let EffectiveState::Inconsistent {
                local: l,
                distributed: d,
            } = state
            {
                assert_eq!(l, *local, "local state not preserved");
                assert_eq!(d, *distributed, "distributed state not preserved");
            }
        }
    }

    /// Invariant: Hybrid mode bridge with no distributed record reports
    /// sync as NotNeeded, even though mode.is_replicated() is true.
    #[test]
    fn hybrid_mode_sync_not_needed_without_distributed_record() {
        let mut bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::hybrid(3),
        );
        bridge.distributed = None;
        assert!(bridge.mode().is_replicated());
        let sync = bridge.sync(Time::from_secs(70)).unwrap();
        assert!(
            matches!(sync, SyncResult::NotNeeded),
            "hybrid mode without distributed record must report NotNeeded"
        );
    }

    /// Regression: Hybrid mode sync stays NotNeeded when sync_pending is
    /// set but there is no distributed record to sync to. Without the
    /// distributed record, creating a snapshot is wasteful. With the one
    /// that a hybrid bridge starts with, the same pending ops are synced.
    #[test]
    fn hybrid_mode_sync_not_needed_with_pending_ops() {
        let mut bridge = RegionBridge::with_mode(
            RegionId::new_for_test(1, 0),
            None,
            Budget::default(),
            RegionMode::hybrid(3),
        );
        // Simulate pending ops without going through the full close path.
        bridge.sync_state.sync_pending = true;
        bridge.sync_state.pending_ops = 3;

        let sync = bridge.sync(Time::from_secs(71)).unwrap();
        assert!(matches!(sync, SyncResult::Synced { sequence: 1 }));
        assert!(!bridge.sync_state.sync_pending);
        assert_eq!(bridge.sync_state.pending_ops, 0);

        bridge.distributed = None;
        bridge.sync_state.sync_pending = true;
        bridge.sync_state.pending_ops = 3;

        let sync = bridge.sync(Time::from_secs(72)).unwrap();
        assert!(
            matches!(sync, SyncResult::NotNeeded),
            "hybrid mode without distributed record must report NotNeeded even with pending ops"
        );
        assert_eq!(bridge.sequence, 1, "no snapshot was made");
    }

    // =====================================================================
    // br-asupersync-nyp2ts: inbound vs outbound dedup namespaces
    // =====================================================================

    /// Builds an `Open`-state RegionSnapshot for `bridge.id()` at the
    /// requested sequence number. Used by the nyp2ts regression
    /// tests below.
    fn nyp2ts_snapshot_at(bridge: &RegionBridge, sequence: u64) -> RegionSnapshot {
        RegionSnapshot {
            region_id: bridge.id(),
            state: RegionState::Open,
            timestamp: Time::from_secs(sequence),
            sequence,
            vector_clock: crate::trace::distributed::vclock::VectorClock::new(),
            origin_id: 1,
            epoch: 1,
            tasks: vec![],
            children: vec![],
            finalizer_count: 0,
            budget: BudgetSnapshot {
                deadline_nanos: None,
                polls_remaining: None,
                cost_remaining: None,
            },
            cancel_reason: None,
            parent: None,
            metadata: vec![],
            auth_tag: crate::security::AuthenticationTag::zero(),
        }
    }

    fn oepbl8_snapshot_at(
        bridge: &RegionBridge,
        origin_id: u64,
        epoch: u64,
        sequence: u64,
    ) -> RegionSnapshot {
        let mut snapshot = nyp2ts_snapshot_at(bridge, sequence);
        snapshot.origin_id = origin_id;
        snapshot.epoch = epoch;
        snapshot
    }

    #[test]
    fn nyp2ts_outbound_create_does_not_gate_inbound_apply() {
        // Pre-fix the dedup gate compared snapshot.sequence against
        // self.sequence (outbound counter), so generating outbound
        // snapshots locally caused valid inbound snapshots with a
        // smaller sequence to be silently dropped. Post-fix the gate
        // is keyed only on last_applied_inbound_sequence — outbound
        // generation is irrelevant to inbound application.
        let mut bridge = create_local_bridge();

        // Generate 5 outbound snapshots: self.sequence advances to 5,
        // last_applied_inbound_sequence stays at 0.
        for _ in 0..5 {
            let _ = bridge.create_snapshot(Time::from_secs(0));
        }
        assert_eq!(bridge.sequence, 5, "outbound counter must have advanced");
        assert_eq!(
            bridge.sync_state.last_applied_inbound_sequence, 0,
            "no inbound snapshots have been applied yet"
        );

        // Inbound snapshot from a peer with its OWN sequence=3. Pre-
        // fix this would silently drop because 3 <= max(self.sequence=5,
        // last_synced_sequence=0) = 5. Post-fix it applies cleanly
        // because 3 > last_applied_inbound_sequence=0.
        let inbound = nyp2ts_snapshot_at(&bridge, 3);
        bridge.apply_snapshot(&inbound).unwrap();

        assert_eq!(
            bridge.sync_state.last_applied_inbound_sequence, 3,
            "inbound snapshot must have been applied (was silently dropped pre-fix)"
        );
    }

    #[test]
    fn nyp2ts_outbound_sync_does_not_gate_inbound_apply() {
        // Same shape as above but with the outbound counter promoted
        // by sync() (which also advances last_synced_sequence). The
        // inbound apply must still go through.
        let mut bridge = create_distributed_bridge();
        bridge.sync_state.sync_pending = true;
        let _ = bridge.sync(Time::from_secs(10)).unwrap();
        assert!(
            bridge.sync_state.last_synced_sequence > 0,
            "outbound sync must have advanced last_synced_sequence"
        );

        let inbound_seq = bridge.sync_state.last_synced_sequence.saturating_sub(1);
        // Edge case: if outbound sync only emitted seq=1, fall back
        // to seq=1 since 0 is not > last_applied_inbound_sequence=0.
        let inbound_seq = inbound_seq.max(1);
        let inbound = nyp2ts_snapshot_at(&bridge, inbound_seq);
        bridge.apply_snapshot(&inbound).unwrap();

        assert_eq!(
            bridge.sync_state.last_applied_inbound_sequence, inbound_seq,
            "inbound apply must succeed even when outbound sync ran first"
        );
    }

    #[test]
    fn nyp2ts_inbound_dedup_still_drops_duplicates_and_older() {
        // The dedup gate must still drop duplicate or older inbound
        // snapshots — that's the legitimate behaviour the gate
        // exists for. After applying seq=10, applying seq=10 again
        // (duplicate) and seq=5 (older) must both be silent no-ops.
        let mut bridge = create_local_bridge();

        let first = nyp2ts_snapshot_at(&bridge, 10);
        bridge.apply_snapshot(&first).unwrap();
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, 10);

        // Duplicate.
        let dup = nyp2ts_snapshot_at(&bridge, 10);
        bridge.apply_snapshot(&dup).unwrap();
        assert_eq!(
            bridge.sync_state.last_applied_inbound_sequence, 10,
            "duplicate inbound must not advance the counter"
        );

        // Older.
        let older = nyp2ts_snapshot_at(&bridge, 5);
        bridge.apply_snapshot(&older).unwrap();
        assert_eq!(
            bridge.sync_state.last_applied_inbound_sequence, 10,
            "older inbound must not rewind the counter"
        );

        // Strictly newer must apply.
        let newer = nyp2ts_snapshot_at(&bridge, 11);
        bridge.apply_snapshot(&newer).unwrap();
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, 11);
    }

    #[test]
    fn oepbl8_rejects_stale_epoch_replay_after_newer_branch_applied() {
        let mut bridge = create_local_bridge();

        let current = oepbl8_snapshot_at(&bridge, 41, 7, 1);
        bridge.apply_snapshot(&current).unwrap();
        assert_eq!(bridge.sync_state.last_applied_inbound_origin_id, 41);
        assert_eq!(bridge.sync_state.last_applied_inbound_epoch, 7);
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, 1);

        let replay = oepbl8_snapshot_at(&bridge, 41, 6, 1);
        let err = bridge.apply_snapshot(&replay).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("stale snapshot provenance replay rejected"),
            "expected stale provenance rejection, got {msg}"
        );

        let next = oepbl8_snapshot_at(&bridge, 41, 7, 2);
        bridge.apply_snapshot(&next).unwrap();
        assert_eq!(bridge.sync_state.last_applied_inbound_epoch, 7);
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, 2);
    }

    // =====================================================================
    // br-asupersync-c2m5w7: apply_snapshot also realigns self.distributed
    // =====================================================================

    #[test]
    fn c2m5w7_apply_snapshot_aligns_distributed_state() {
        // Build a distributed bridge in Active state, then apply a
        // snapshot whose local state is Closing. Pre-fix only
        // self.local was updated, leaving distributed=Active and
        // effective_state()=Inconsistent. Post-fix self.distributed
        // is realigned and effective_state() returns Closing.
        let mut bridge = create_active_bridge();
        assert_eq!(
            bridge.distributed_state(),
            Some(DistributedRegionState::Active)
        );

        let mut snap = nyp2ts_snapshot_at(&bridge, 1);
        snap.state = RegionState::Closing;

        bridge.apply_snapshot(&snap).unwrap();

        assert_eq!(bridge.local_state(), RegionState::Closing);
        assert_eq!(
            bridge.distributed_state(),
            Some(DistributedRegionState::Closing),
            "apply_snapshot must align self.distributed (was stuck at Active pre-fix)"
        );
        assert_eq!(
            bridge.effective_state(),
            EffectiveState::Closing,
            "effective_state must be Closing — pre-fix it was Inconsistent"
        );
    }

    #[test]
    fn c2m5w7_apply_snapshot_no_op_when_distributed_already_aligned() {
        // If the inbound snapshot's translated distributed state
        // already matches self.distributed, we must not redundantly
        // poke last_replicated or rebuild state.
        let mut bridge = create_active_bridge();
        bridge.distributed.as_mut().unwrap().last_replicated = None;

        // Snapshot with state=Open → translates to
        // DistributedRegionState::Active, which matches the bridge.
        let snap = nyp2ts_snapshot_at(&bridge, 1);
        bridge.apply_snapshot(&snap).unwrap();

        assert_eq!(
            bridge.distributed_state(),
            Some(DistributedRegionState::Active)
        );
        assert!(
            bridge
                .distributed()
                .and_then(|d| d.last_replicated)
                .is_none(),
            "no-change apply_snapshot must not mutate last_replicated"
        );
    }

    #[test]
    fn c2m5w7_apply_snapshot_skips_distributed_update_when_local_only() {
        // Local-only bridges have no self.distributed to align —
        // apply_snapshot must remain a local-only op there.
        let mut bridge = create_local_bridge();
        let snap = nyp2ts_snapshot_at(&bridge, 1);
        bridge.apply_snapshot(&snap).unwrap();

        assert!(
            bridge.distributed().is_none(),
            "local bridge must not gain a distributed record from apply_snapshot"
        );
        assert_eq!(bridge.local_state(), RegionState::Open);
    }
}
