//! Practical Byzantine Fault Tolerance (PBFT) consensus algorithm.
//!
//! This implements the PBFT protocol as described in "Practical Byzantine
//! Fault Tolerance" by Castro and Liskov. The protocol provides safety
//! and liveness guarantees in partially synchronous networks with up to
//! f Byzantine faults in a system of 3f+1 replicas.
//!
//! # Protocol Overview
//!
//! PBFT operates in views, where each view has a designated primary replica
//! that orders client requests. The protocol consists of three phases:
//!
//! 1. **Pre-prepare**: Primary proposes ordering for a batch of requests
//! 2. **Prepare**: Replicas agree on the ordering proposed by the primary
//! 3. **Commit**: Replicas commit to executing the ordered requests
//!
//! View changes occur when the primary is suspected of being faulty.
//!
//! # Experimental — not certified for production Byzantine fault tolerance
//!
//! This implementation is **experimental**. It implements the normal-case
//! three-phase protocol (pre-prepare/prepare/commit), checkpoint stability,
//! watermark bounds, log pruning, and certificate-validated view-change /
//! new-view reconciliation under the declared `3f + 1` replica and `2f + 1`
//! quorum assumptions.
//!
//! **Experimental limitations remain**:
//! - Core [`PbftNode`] and [`PbftExecution`] message APIs are unsigned
//!   (certificates validate structural `2f + 1` distinct canonical replica
//!   witnesses, not cryptographic signatures); the opt-in `authenticated`
//!   adapter signs and verifies normal-case view-0 traffic only.
//! - State is process-local: there is no durable crash-recovery persistence
//!   and no built-in state-transfer snapshot shipping for replicas that fall
//!   behind a pruned stable checkpoint.
//! - Progress/liveness requires synchrony assumptions (eventually bounded
//!   message delivery, at least `2f + 1` responsive replicas, and a non-faulty
//!   primary for the installed view).
//! - Nothing starts a view change by itself. When the primary is silent, the
//!   caller has to notice it and call [`PbftExecution::initiate_view_change`].
//!
//! Do not rely on it as certified production Byzantine fault tolerance until
//! live replicated execution, authenticated view changes, durable recovery,
//! and state transfer establish progress and safety end to end. Tracked by
//! `asupersync-v8mszr`.
//!
//! For application execution, use [`PbftExecution`] with an explicit
//! [`PbftStateMachine`]. The legacy [`PbftConsensus::submit`] remains a
//! deprecated compatibility scaffold.

use crate::cx::Cx;
use crate::error::{Error, ErrorKind, Result};
use crate::time::timeout;
use crate::types::{Outcome, Time};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::types::{
    ConsensusBatch, ConsensusRequest, ConsensusResponse, MessageCertificate, MessageDigest,
    PhaseKind, ReplicaId, SequenceNumber, ViewNumber,
};

/// Configuration for PBFT consensus.
#[derive(Debug, Clone)]
pub struct PbftConfig {
    /// Total number of replicas in the system.
    pub replica_count: usize,
    /// Maximum number of Byzantine faults tolerated.
    pub fault_tolerance: usize,
    /// Timeout for pre-prepare phase.
    pub preprepare_timeout: Duration,
    /// Timeout for prepare phase.
    pub prepare_timeout: Duration,
    /// Timeout for commit phase.
    pub commit_timeout: Duration,
    /// Timeout for view change.
    pub view_change_timeout: Duration,
    /// Maximum batch size for requests.
    pub max_batch_size: usize,
    /// Batch timeout - max time to wait for full batch.
    pub batch_timeout: Duration,
}

impl PbftConfig {
    /// Create configuration for n replicas with f Byzantine faults.
    pub fn new(replica_count: usize, fault_tolerance: usize) -> Result<Self> {
        if fault_tolerance
            .checked_mul(3)
            .is_none_or(|minimum| replica_count <= minimum)
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }

        Ok(Self {
            replica_count,
            fault_tolerance,
            preprepare_timeout: Duration::from_secs(5),
            prepare_timeout: Duration::from_secs(5),
            commit_timeout: Duration::from_secs(5),
            view_change_timeout: Duration::from_secs(10),
            max_batch_size: 100,
            batch_timeout: Duration::from_millis(10),
        })
    }

    /// Check if we have enough replicas for given fault tolerance.
    pub fn is_valid(&self) -> bool {
        self.fault_tolerance
            .checked_mul(3)
            .is_some_and(|minimum| self.replica_count > minimum)
    }

    /// Get the minimum number of signatures needed for a quorum.
    pub fn quorum_size(&self) -> usize {
        self.fault_tolerance.saturating_mul(2).saturating_add(1)
    }
}

/// Checkpoint and sequence-watermark configuration for PBFT log bounding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbftWatermarkConfig {
    /// Automatically broadcast a [`PbftMessage::Checkpoint`] every
    /// `checkpoint_interval` executed sequences. `0` disables automatic
    /// emission while still honoring explicit [`PbftNode::emit_checkpoint`]
    /// calls and incoming checkpoint messages.
    pub checkpoint_interval: u64,
    /// Active sequence window `L = high_watermark - low_watermark`.
    pub watermark_window: u64,
}

impl Default for PbftWatermarkConfig {
    fn default() -> Self {
        Self {
            checkpoint_interval: 0,
            watermark_window: 1024,
        }
    }
}

impl PbftWatermarkConfig {
    /// Construct a validated watermark policy.
    pub fn new(checkpoint_interval: u64, watermark_window: u64) -> Result<Self> {
        if watermark_window == 0 {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT watermark window must be nonzero"));
        }
        if checkpoint_interval > 0 && watermark_window < checkpoint_interval {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(
                "PBFT watermark window must be at least checkpoint_interval",
            ));
        }
        Ok(Self {
            checkpoint_interval,
            watermark_window,
        })
    }
}

/// Active `(low, high]` sequence-number watermark window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbftWatermarks {
    /// Highest sequence covered by a stable checkpoint (0 initially).
    pub low: SequenceNumber,
    /// Inclusive upper bound on sequence numbers accepted in the active window.
    pub high: SequenceNumber,
}

/// Stable checkpoint backed by a validated `2f + 1` [`MessageCertificate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableCheckpoint {
    /// Highest sequence number included in this stable checkpoint.
    pub sequence: SequenceNumber,
    /// Cumulative prefix digest of committed batches through `sequence`.
    pub state_digest: MessageDigest,
    /// Validated `2f + 1` checkpoint certificate.
    pub certificate: MessageCertificate,
}

/// Structured witness encoded inside [`MessageCertificate::signatures`] for
/// PBFT checkpoint and prepared certificates exchanged during view changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbftCertificateWitness {
    /// Attestation that `replica_id` executed through `sequence` with
    /// cumulative prefix digest `state_digest`.
    Checkpoint {
        sequence: SequenceNumber,
        state_digest: MessageDigest,
        replica_id: ReplicaId,
    },
    /// Attestation that `replica_id` prepared `(view, sequence, digest)`.
    /// At least one witness in a prepared certificate carries `batch` whose
    /// digest MUST match `digest` so the new primary and peers can reconcile
    /// the exact batch deterministically.
    Prepared {
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        replica_id: ReplicaId,
        batch: Option<ConsensusBatch>,
    },
}

impl PbftCertificateWitness {
    /// Encode a certificate witness as canonical JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| {
            Error::new(ErrorKind::InvalidInput)
                .with_message("failed to serialize PBFT certificate witness")
        })
    }

    /// Decode a certificate witness from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| {
            Error::new(ErrorKind::InvalidInput)
                .with_message("invalid PBFT certificate witness encoding")
        })
    }
}

/// PBFT protocol message types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbftMessage {
    /// Client request for consensus.
    Request(ConsensusRequest),
    /// Primary proposes ordering (pre-prepare phase).
    PrePrepare {
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        batch: ConsensusBatch,
        replica_id: ReplicaId,
    },
    /// Replica agrees with ordering (prepare phase).
    Prepare {
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        replica_id: ReplicaId,
    },
    /// Replica commits to execution (commit phase).
    Commit {
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        replica_id: ReplicaId,
    },
    /// View change request.
    ViewChange {
        new_view: ViewNumber,
        replica_id: ReplicaId,
        certificates: Vec<MessageCertificate>,
    },
    /// New view establishment.
    NewView {
        view: ViewNumber,
        view_change_msgs: Vec<PbftMessage>,
        preprepare_msgs: Vec<PbftMessage>,
    },
    /// Checkpoint attestation for a committed prefix digest at `sequence`.
    Checkpoint {
        sequence: SequenceNumber,
        state_digest: MessageDigest,
        replica_id: ReplicaId,
    },
}

impl PbftMessage {
    /// Compute cryptographic digest of this message.
    pub fn digest(&self) -> Result<MessageDigest> {
        MessageDigest::of(self)
    }

    /// Get the phase kind of this message.
    pub fn phase(&self) -> PhaseKind {
        match self {
            PbftMessage::PrePrepare { .. } => PhaseKind::PrePrepare,
            PbftMessage::Prepare { .. } => PhaseKind::Prepare,
            PbftMessage::Commit { .. } => PhaseKind::Commit,
            PbftMessage::ViewChange { .. } => PhaseKind::ViewChange,
            PbftMessage::NewView { .. } => PhaseKind::NewView,
            PbftMessage::Checkpoint { .. } => PhaseKind::Checkpoint,
            PbftMessage::Request(_) => PhaseKind::PrePrepare, // Requests trigger pre-prepare
        }
    }
}

/// Current state of a PBFT replica.
#[derive(Debug, Clone)]
pub struct PbftState {
    /// Current view number.
    pub view: ViewNumber,
    /// Next sequence number to assign.
    pub sequence: SequenceNumber,
    /// Request batches in various phases.
    pub log: HashMap<SequenceNumber, LogEntry>,
    /// Pending client requests.
    pub pending_requests: VecDeque<ConsensusRequest>,
    /// Last executed sequence number.
    pub last_executed: SequenceNumber,
    /// View change state.
    pub view_change_state: Option<ViewChangeState>,
}

/// Entry in the consensus log for tracking message phases.
#[derive(Debug, Clone)]
pub struct LogEntry {
    /// The batch of requests.
    pub batch: ConsensusBatch,
    /// Digest of the batch.
    pub digest: MessageDigest,
    /// View number when created.
    pub view: ViewNumber,
    /// Pre-prepare received.
    pub preprepared: bool,
    /// Prepare messages received.
    pub prepare_msgs: HashMap<ReplicaId, PbftMessage>,
    /// Commit messages received.
    pub commit_msgs: HashMap<ReplicaId, PbftMessage>,
    /// Execution result if completed.
    pub result: Option<Outcome<Vec<u8>, String>>,
}

/// State during view change protocol.
#[derive(Debug, Clone)]
pub struct ViewChangeState {
    /// Target view number.
    pub target_view: ViewNumber,
    /// View change messages received.
    pub view_change_msgs: HashMap<ReplicaId, PbftMessage>,
    /// Whether this replica sent view change.
    pub sent_view_change: bool,
    /// Timestamp when view change started.
    pub started_at: Time,
}

/// Transport interface for PBFT message delivery.
pub trait PbftTransport: Send + Sync {
    /// Send message to a specific replica.
    fn send_to_replica(
        &self,
        replica_id: &ReplicaId,
        message: PbftMessage,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Broadcast message to all replicas.
    fn broadcast(
        &self,
        message: PbftMessage,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Receive next message (blocking).
    fn receive(&self) -> impl std::future::Future<Output = Result<PbftMessage>> + Send;

    /// Receive the next message, and tell a refused message from a finished
    /// transport.
    ///
    /// The outer error ends [`PbftExecution::run`] and [`PbftConsensus::run`].
    /// The inner one belongs to a single message, which they skip. A transport
    /// that checks what it receives overrides this method, because otherwise
    /// one bad packet of a faulty peer ends the replica. The default knows no
    /// difference: every error of [`Self::receive`] is an outer one.
    fn receive_checked(
        &self,
    ) -> impl std::future::Future<Output = Result<Result<PbftMessage>>> + Send {
        async move { self.receive().await.map(Ok) }
    }
}

#[derive(Debug, Clone)]
struct ValidatedCheckpoint {
    sequence: SequenceNumber,
    state_digest: MessageDigest,
    certificate: MessageCertificate,
}

#[derive(Debug, Clone)]
struct ValidatedPrepared {
    view: ViewNumber,
    sequence: SequenceNumber,
    digest: MessageDigest,
    batch: ConsensusBatch,
}

#[derive(Debug, Clone)]
struct ValidatedViewChange {
    replica_id: ReplicaId,
    raw_message: PbftMessage,
    checkpoint: Option<ValidatedCheckpoint>,
    prepared: BTreeMap<SequenceNumber, ValidatedPrepared>,
}

#[derive(Debug, Clone)]
struct PbftProtocolMeta {
    watermarks: PbftWatermarkConfig,
    low_watermark: SequenceNumber,
    stable_checkpoint: Option<StableCheckpoint>,
    /// Verified `2f + 1` checkpoint proof observed ahead of `last_executed`
    /// (for example during an interrupted checkpoint recovery); promoted to
    /// `stable_checkpoint` as soon as local execution catches up and verifies
    /// digest parity.
    pending_stable_checkpoint: Option<StableCheckpoint>,
    /// Cumulative prefix digest at `last_executed`.
    last_prefix_digest: MessageDigest,
    /// Cumulative prefix digests by sequence (retained from `low_watermark`
    /// upward so delayed checkpoints can verify local state).
    prefix_digests: BTreeMap<SequenceNumber, MessageDigest>,
    /// Recently executed batch digests kept across up to two watermark windows
    /// so delayed duplicates and asymmetric view-change reconciliations can
    /// verify zero conflicting commits even after log pruning.
    recent_executed_digests: BTreeMap<SequenceNumber, MessageDigest>,
    /// Local checkpoints emitted by this replica (`sequence -> state_digest`).
    local_checkpoints: BTreeMap<SequenceNumber, MessageDigest>,
    /// Remote checkpoint votes grouped by `(sequence, state_digest)` and keyed
    /// by canonical `ReplicaId`.
    checkpoint_votes: BTreeMap<(SequenceNumber, MessageDigest), HashMap<ReplicaId, PbftMessage>>,
    /// Validated `ViewChange` messages indexed by `(target_view, canonical_replica_id)`.
    pending_view_changes: BTreeMap<ViewNumber, BTreeMap<usize, ValidatedViewChange>>,
    /// Watermark-bounded early `Prepare` votes received before `PrePrepare`.
    early_prepares: BTreeMap<(ViewNumber, SequenceNumber, MessageDigest), HashMap<ReplicaId, PbftMessage>>,
    /// Watermark-bounded early `Commit` votes received before `PrePrepare`.
    early_commits: BTreeMap<(ViewNumber, SequenceNumber, MessageDigest), HashMap<ReplicaId, PbftMessage>>,
    /// When `true` (used by [`PbftExecution`]), log pruning waits until both
    /// `low_watermark` AND `prunable_applied_watermark` pass a sequence so
    /// committed batches are never pruned before `PbftStateMachine::apply`.
    defer_log_pruning: bool,
    prunable_applied_watermark: SequenceNumber,
    /// When `true` (used by `AuthenticatedPbftNode`'s `PrimaryVotingTransport`),
    /// the transport already emits the primary's `Prepare` alongside `PrePrepare`.
    transport_emits_primary_prepare: bool,
    /// The checkpoint of `2f + 1` replicas that this replica's own executed
    /// history contradicts. Such a replica must not go on.
    contradicted_checkpoint: Option<SequenceNumber>,
}

impl PbftProtocolMeta {
    fn new(watermarks: PbftWatermarkConfig) -> Self {
        let genesis = genesis_checkpoint_digest();
        let mut prefix_digests = BTreeMap::new();
        prefix_digests.insert(SequenceNumber::new(0), genesis.clone());
        Self {
            watermarks,
            low_watermark: SequenceNumber::new(0),
            stable_checkpoint: None,
            pending_stable_checkpoint: None,
            last_prefix_digest: genesis,
            prefix_digests,
            recent_executed_digests: BTreeMap::new(),
            local_checkpoints: BTreeMap::new(),
            checkpoint_votes: BTreeMap::new(),
            pending_view_changes: BTreeMap::new(),
            early_prepares: BTreeMap::new(),
            early_commits: BTreeMap::new(),
            defer_log_pruning: false,
            prunable_applied_watermark: SequenceNumber::new(0),
            transport_emits_primary_prepare: false,
            contradicted_checkpoint: None,
        }
    }

    fn high_watermark(&self) -> SequenceNumber {
        SequenceNumber::new(
            self.low_watermark
                .0
                .saturating_add(self.watermarks.watermark_window),
        )
    }

    fn watermarks_snapshot(&self) -> PbftWatermarks {
        PbftWatermarks {
            low: self.low_watermark,
            high: self.high_watermark(),
        }
    }
}

fn genesis_checkpoint_digest() -> MessageDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"asupersync::pbft::checkpoint::genesis::v1\0");
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result[..]);
    MessageDigest::from_bytes(bytes)
}

fn step_checkpoint_digest(
    previous: &MessageDigest,
    sequence: SequenceNumber,
    batch_digest: &MessageDigest,
) -> MessageDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"asupersync::pbft::checkpoint::step::v1\0");
    hasher.update(previous.as_bytes());
    hasher.update(sequence.0.to_be_bytes());
    hasher.update(batch_digest.as_bytes());
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result[..]);
    MessageDigest::from_bytes(bytes)
}

fn null_reconciliation_batch() -> ConsensusBatch {
    ConsensusBatch::new(Vec::new())
}

/// State machine for PBFT consensus node.
pub struct PbftNode<T: PbftTransport> {
    /// Replica identifier for this node.
    replica_id: ReplicaId,
    /// Canonical numeric index for this replica in the configured replica set.
    replica_index: usize,
    /// Configuration parameters.
    config: PbftConfig,
    /// Current state.
    state: Arc<Mutex<PbftState>>,
    /// Checkpoint, watermark, and view-change coordination metadata.
    ///
    /// Lock ordering invariant: ALWAYS acquire `state` before `meta`
    /// (enforced via [`Self::lock_both`]).
    meta: Mutex<PbftProtocolMeta>,
    /// Messages that a message pump skipped.
    rejected: AtomicU64,
    /// Transport for message delivery.
    transport: T,
}

impl<T: PbftTransport> PbftNode<T> {
    /// Create a new PBFT node with default watermark configuration.
    pub fn new(replica_id: ReplicaId, config: PbftConfig, transport: T) -> Result<Self> {
        Self::new_with_watermarks(
            replica_id,
            config,
            transport,
            PbftWatermarkConfig::default(),
        )
    }

    /// Create a new PBFT node with an explicit checkpoint and watermark policy.
    pub fn new_with_watermarks(
        replica_id: ReplicaId,
        config: PbftConfig,
        transport: T,
        watermarks: PbftWatermarkConfig,
    ) -> Result<Self> {
        if !config.is_valid() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let watermarks =
            PbftWatermarkConfig::new(watermarks.checkpoint_interval, watermarks.watermark_window)?;
        let replica_index = parse_replica_index(&replica_id, config.replica_count)?;

        let state = PbftState {
            view: ViewNumber::new(0),
            // Sequence numbers are assigned starting at 1. `last_executed` is the
            // watermark of the highest sequence already executed, and starts at 0
            // to mean "nothing executed yet". Execution is gap-free and gated on
            // `sequence == last_executed.next()` (see `handle_commit`), so the
            // first batch MUST be sequence 1 — otherwise `0 == 0.next() == 1` is
            // never satisfied and the first batch (and thus the whole pipeline)
            // can never execute.
            sequence: SequenceNumber::new(1),
            log: HashMap::new(),
            pending_requests: VecDeque::new(),
            last_executed: SequenceNumber::new(0),
            view_change_state: None,
        };

        Ok(Self {
            replica_id,
            replica_index,
            config,
            state: Arc::new(Mutex::new(state)),
            meta: Mutex::new(PbftProtocolMeta::new(watermarks)),
            rejected: AtomicU64::new(0),
            transport,
        })
    }

    fn lock_both(&self) -> (MutexGuard<'_, PbftState>, MutexGuard<'_, PbftProtocolMeta>) {
        let state = self.state.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        (state, meta)
    }

    fn canonical_self_id(&self) -> ReplicaId {
        ReplicaId::new(self.replica_index.to_string())
    }

    /// Update the checkpoint and watermark policy at runtime.
    pub fn configure_watermarks(&self, watermarks: PbftWatermarkConfig) -> Result<()> {
        let watermarks =
            PbftWatermarkConfig::new(watermarks.checkpoint_interval, watermarks.watermark_window)?;
        let (_state, mut meta) = self.lock_both();
        meta.watermarks = watermarks;
        Ok(())
    }

    /// Current installed view number.
    pub fn view(&self) -> ViewNumber {
        self.state.lock().unwrap().view
    }

    /// Current `(low, high]` sequence watermarks.
    pub fn watermarks(&self) -> PbftWatermarks {
        let (_state, meta) = self.lock_both();
        meta.watermarks_snapshot()
    }

    /// Most recent stable checkpoint (`2f + 1` verified witnesses), if any.
    pub fn stable_checkpoint(&self) -> Option<StableCheckpoint> {
        let (_state, meta) = self.lock_both();
        meta.stable_checkpoint.clone()
    }

    /// Whether this replica has initiated a view change and is awaiting a
    /// validated `NewView` for a higher view.
    pub fn is_in_view_change(&self) -> bool {
        let state = self.state.lock().unwrap();
        is_state_in_view_change(&state)
    }

    /// Target view of the active view change, if any.
    pub fn target_view(&self) -> Option<ViewNumber> {
        let state = self.state.lock().unwrap();
        state
            .view_change_state
            .as_ref()
            .filter(|vc| vc.sent_view_change && vc.target_view > state.view)
            .map(|vc| vc.target_view)
    }

    /// Number of consensus log entries currently retained in memory.
    pub fn log_len(&self) -> usize {
        self.state.lock().unwrap().log.len()
    }

    /// Committed batch digest recorded for `sequence`, if within retention.
    pub fn committed_digest(&self, sequence: SequenceNumber) -> Option<MessageDigest> {
        let (_state, meta) = self.lock_both();
        meta.recent_executed_digests.get(&sequence).cloned()
    }

    /// Number of messages that a message pump skipped, because the transport or
    /// the protocol refused them or because the answer did not reach every peer.
    ///
    /// A number that keeps growing is a sign of a faulty peer, or of a replica
    /// that has fallen behind the others by more than the watermark window.
    pub fn rejected_messages(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// The next message that the transport does not refuse.
    async fn receive(&self, cx: &Cx) -> Result<PbftMessage> {
        loop {
            match self.transport.receive_checked().await? {
                Ok(message) => return Ok(message),
                Err(refused) => self.skip_message(cx, &refused)?,
            }
            pause(cx).await?;
        }
    }

    /// Go on behind a message that failed with `error`.
    ///
    /// The kind of an error cannot tell a bad message from a broken replica,
    /// both use the same ones. So this looks at the replica itself. An error
    /// here ends the pump: the executed history contradicts a checkpoint of
    /// `2f + 1` replicas.
    fn skip_message(&self, cx: &Cx, error: &Error) -> Result<()> {
        let rejected = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        // The text can quote a name that the peer chose.
        let reason: String = error.to_string().chars().take(160).collect();
        cx.trace_with_fields(
            "PBFT message skipped",
            &[
                ("replica", self.replica_id.as_str()),
                ("view", &self.view().to_string()),
                ("reason", &reason),
                ("rejected_messages", &rejected.to_string()),
            ],
        );
        self.check_history()
    }

    /// Refuse to go on with a history that `2f + 1` replicas contradict.
    fn check_history(&self) -> Result<()> {
        let (_state, meta) = self.lock_both();
        meta.contradicted_checkpoint.map_or(Ok(()), |sequence| {
            Err(
                Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT replica stopped: its history contradicts the checkpoint at {sequence}"
                )),
            )
        })
    }

    /// Broadcast `messages` in order.
    ///
    /// A broadcast that failed does not hold back what is behind it: it may
    /// have reached every replica but one, and those wait for the next vote.
    /// The first error is returned at the end.
    async fn broadcast_all(&self, cx: &Cx, messages: Vec<PbftMessage>) -> Result<()> {
        let mut outcome = Ok(());
        for message in messages {
            let limit = match message {
                PbftMessage::PrePrepare { .. } => self.config.preprepare_timeout,
                PbftMessage::Prepare { .. } => self.config.prepare_timeout,
                PbftMessage::Commit { .. } => self.config.commit_timeout,
                _ => self.config.view_change_timeout,
            };
            let sent = timeout(cx.now(), limit, self.transport.broadcast(message))
                .await
                .unwrap_or_else(|_| Err(Error::new(ErrorKind::DeadlineExceeded)));
            outcome = outcome.and(sent);
        }
        outcome
    }

    /// Broadcast `votes`, then execute whatever is ready, even if a vote did
    /// not reach every peer.
    async fn vote_and_drain(&self, cx: &Cx, votes: Vec<PbftMessage>) -> Result<()> {
        let sent = self.broadcast_all(cx, votes).await;
        sent.and(self.drain_committed(cx).await)
    }

    fn set_defer_log_pruning(&self, enabled: bool) {
        let (_state, mut meta) = self.lock_both();
        meta.defer_log_pruning = enabled;
    }

    pub(crate) fn set_transport_emits_primary_prepare(&self, enabled: bool) {
        let (_state, mut meta) = self.lock_both();
        meta.transport_emits_primary_prepare = enabled;
    }

    fn advance_applied_watermark(&self, applied: SequenceNumber) {
        let (mut state, mut meta) = self.lock_both();
        if applied > meta.prunable_applied_watermark {
            meta.prunable_applied_watermark = applied;
        }
        prune_stable_entries(&mut state, &mut meta);
    }

    /// Check if this replica is the primary for the current view.
    pub fn is_primary(&self) -> bool {
        let state = self.state.lock().unwrap();
        let primary_idx = state.view.primary(self.config.replica_count);
        self.replica_index == primary_idx
    }

    /// The highest sequence number this replica has executed. Execution is
    /// gap-free, so every sequence in `1..=last_executed` has been applied.
    pub fn last_executed(&self) -> SequenceNumber {
        self.state.lock().unwrap().last_executed
    }

    /// Explicitly emit a [`PbftMessage::Checkpoint`] for `last_executed` when
    /// it exceeds the current `low_watermark`.
    pub async fn emit_checkpoint(&self, cx: &Cx) -> Result<Option<PbftMessage>> {
        let outbound = {
            let (mut state, mut meta) = self.lock_both();
            let seq = state.last_executed;
            if seq <= meta.low_watermark {
                return Ok(None);
            }
            let digest = meta
                .prefix_digests
                .get(&seq)
                .cloned()
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                        "PBFT missing prefix digest for executed sequence {seq}"
                    ))
                })?;
            meta.local_checkpoints.insert(seq, digest.clone());
            self.try_stabilize_checkpoint_locked(&mut state, &mut meta, seq, &digest)?;
            Some(PbftMessage::Checkpoint {
                sequence: seq,
                state_digest: digest,
                replica_id: self.replica_id.clone(),
            })
        };

        if let Some(ref msg) = outbound {
            timeout(
                cx.now(),
                self.config.commit_timeout,
                self.transport.broadcast(msg.clone()),
            )
            .await
            .map_err(|_| Error::new(ErrorKind::DeadlineExceeded))??;
        }
        Ok(outbound)
    }

    /// Initiate a view change to the next view after the current (or currently
    /// targeted) view.
    pub async fn initiate_view_change(&self, cx: &Cx) -> Result<ViewNumber> {
        let target_view = {
            let state = self.state.lock().unwrap();
            let base = state
                .view_change_state
                .as_ref()
                .filter(|vc| vc.sent_view_change && vc.target_view > state.view)
                .map_or(state.view, |vc| vc.target_view);
            let next = base.0.checked_add(1).ok_or_else(|| {
                Error::new(ErrorKind::InvalidStateTransition)
                    .with_message("PBFT view number space is exhausted")
            })?;
            ViewNumber::new(next)
        };
        self.initiate_view_change_to(cx, target_view).await
    }

    /// Initiate a view change targeting a specific strictly higher view.
    pub async fn initiate_view_change_to(
        &self,
        cx: &Cx,
        target_view: ViewNumber,
    ) -> Result<ViewNumber> {
        let (outbound_vc, outbound_new_view) = {
            let (mut state, mut meta) = self.lock_both();
            let current_floor = state
                .view_change_state
                .as_ref()
                .filter(|vc| vc.sent_view_change && vc.target_view > state.view)
                .map_or(state.view, |vc| vc.target_view);
            if target_view <= current_floor {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                    format!(
                        "PBFT view-change target {target_view} must exceed current view floor {current_floor}"
                    ),
                ));
            }

            let vc_msg = self.record_own_view_change_locked(&mut state, &mut meta, target_view, cx.now())?;
            let maybe_new_view = self.try_form_new_view_locked(&mut state, &mut meta, target_view)?;
            (vc_msg, maybe_new_view)
        };

        self.send_view_change(cx, Some(outbound_vc), outbound_new_view)
            .await?;
        Ok(target_view)
    }

    /// Submit a client request for consensus.
    ///
    /// On the primary, a request already proposed in a batch that has not
    /// executed is not batched again: that exact proposal is broadcast again,
    /// since its first broadcast may have failed, timed out or been cancelled
    /// before reaching every replica.
    pub async fn submit_request(&self, cx: &Cx, request: ConsensusRequest) -> Result<()> {
        if self.is_in_view_change() {
            let mut state = self.state.lock().unwrap();
            state.pending_requests.push_back(request);
            return Ok(());
        }
        if self.is_primary()
            && let Some(message) = self.retained_proposal(&request)
        {
            return self.broadcast_preprepare(cx, message).await;
        }
        {
            let mut state = self.state.lock().unwrap();
            state.pending_requests.push_back(request);
        }

        // If we're the primary, try to create a batch
        if self.is_primary() {
            self.try_create_batch(cx).await?;
        }

        Ok(())
    }

    /// The lowest unexecuted proposal whose batch carries `request`.
    fn retained_proposal(&self, request: &ConsensusRequest) -> Option<PbftMessage> {
        let state = self.state.lock().unwrap();
        let (sequence, entry) = state
            .log
            .iter()
            .filter(|(sequence, entry)| {
                **sequence > state.last_executed
                    && entry.view == state.view
                    && entry.batch.requests.iter().any(|existing| {
                        existing.client_id == request.client_id
                            && existing.timestamp == request.timestamp
                            && existing.operation == request.operation
                    })
            })
            .min_by_key(|(sequence, _)| **sequence)?;
        Some(PbftMessage::PrePrepare {
            view: entry.view,
            sequence: *sequence,
            digest: entry.digest.clone(),
            batch: entry.batch.clone(),
            replica_id: self.replica_id.clone(),
        })
    }

    /// Try to create a batch of pending requests.
    ///
    /// The sequence is reserved, logged and advanced in one critical section,
    /// and never rolled back: a broadcast that failed, timed out or was
    /// cancelled may already have reached some replicas, so giving its
    /// sequence to another batch would equivocate, and a rollback racing a
    /// concurrent proposal left every later proposal colliding with a logged
    /// sequence. The batch stays logged; retrying one of its requests
    /// broadcasts it again (see [`Self::submit_request`]).
    async fn try_create_batch(&self, cx: &Cx) -> Result<()> {
        match self.reserve_proposal()? {
            Some(message) => self.broadcast_preprepare(cx, message).await,
            None => Ok(()), // No requests to batch
        }
    }

    /// Batch the pending requests under the next sequence, log the batch and
    /// advance the sequence, all under one lock.
    fn reserve_proposal(&self) -> Result<Option<PbftMessage>> {
        let (mut state, meta) = self.lock_both();
        if is_state_in_view_change(&state) {
            return Ok(None);
        }
        if state.pending_requests.is_empty() {
            return Ok(None);
        }
        let sequence = state.sequence;
        let high = meta.high_watermark();
        if sequence > high {
            return Err(
                Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT proposal sequence {sequence} exceeds high watermark {high}"
                )),
            );
        }
        if state.log.contains_key(&sequence) {
            return Err(
                Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT pre-prepare sequence {sequence} already has a log entry"
                )),
            );
        }
        let next = sequence.0.checked_add(1).ok_or_else(|| {
            Error::new(ErrorKind::InvalidStateTransition)
                .with_message("PBFT proposal sequence space is exhausted")
        })?;

        // Collect requests for batch
        let take = self.config.max_batch_size.min(state.pending_requests.len());
        let batch = ConsensusBatch::new(state.pending_requests.drain(..take).collect());
        let digest = match MessageDigest::of(&batch) {
            Ok(digest) => digest,
            Err(err) => {
                // Nothing was reserved: the requests stay pending.
                for request in batch.requests.into_iter().rev() {
                    state.pending_requests.push_front(request);
                }
                return Err(err);
            }
        };
        let view = state.view;
        state.log.insert(
            sequence,
            LogEntry {
                batch: batch.clone(),
                digest: digest.clone(),
                view,
                preprepared: true,
                prepare_msgs: HashMap::new(),
                commit_msgs: HashMap::new(),
                result: None,
            },
        );
        state.sequence = SequenceNumber::new(next);
        Ok(Some(PbftMessage::PrePrepare {
            view,
            sequence,
            digest,
            batch,
            replica_id: self.replica_id.clone(),
        }))
    }

    /// Broadcast a logged proposal as primary, then execute whatever is ready.
    async fn broadcast_preprepare(&self, cx: &Cx, message: PbftMessage) -> Result<()> {
        let primary_prepare = {
            let (_state, meta) = self.lock_both();
            if meta.transport_emits_primary_prepare || self.config.replica_count <= 1 {
                None
            } else if let PbftMessage::PrePrepare {
                view,
                sequence,
                ref digest,
                ref replica_id,
                ..
            } = message
            {
                Some(PbftMessage::Prepare {
                    view,
                    sequence,
                    digest: digest.clone(),
                    replica_id: replica_id.clone(),
                })
            } else {
                None
            }
        };

        // With one silent replica the others need the vote of the primary, so
        // it follows the proposal even when that did not reach every peer.
        let mut messages = vec![message];
        messages.extend(primary_prepare);
        self.broadcast_all(cx, messages).await?;

        // A one-replica configuration already has both local quorums. There
        // will be no remote prepare/commit packet to trigger execution.
        self.drain_committed(cx).await
    }

    /// Process an incoming PBFT message.
    pub async fn process_message(&self, cx: &Cx, message: PbftMessage) -> Result<()> {
        match message {
            PbftMessage::Request(request) => self.submit_request(cx, request).await,
            PbftMessage::PrePrepare {
                view,
                sequence,
                digest,
                batch,
                replica_id,
            } => {
                self.handle_preprepare(cx, view, sequence, digest, batch, replica_id)
                    .await
            }
            PbftMessage::Prepare {
                view,
                sequence,
                digest,
                replica_id,
            } => {
                self.handle_prepare(cx, view, sequence, digest, replica_id)
                    .await
            }
            PbftMessage::Commit {
                view,
                sequence,
                digest,
                replica_id,
            } => {
                self.handle_commit(cx, view, sequence, digest, replica_id)
                    .await
            }
            PbftMessage::ViewChange {
                new_view,
                replica_id,
                certificates,
            } => {
                self.handle_view_change(cx, new_view, replica_id, certificates)
                    .await
            }
            PbftMessage::NewView {
                view,
                view_change_msgs,
                preprepare_msgs,
            } => {
                self.handle_new_view(cx, view, view_change_msgs, preprepare_msgs)
                    .await
            }
            PbftMessage::Checkpoint {
                sequence,
                state_digest,
                replica_id,
            } => self.handle_checkpoint(sequence, state_digest, replica_id),
        }
    }

    /// Handle pre-prepare message from primary.
    async fn handle_preprepare(
        &self,
        cx: &Cx,
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        batch: ConsensusBatch,
        replica_id: ReplicaId,
    ) -> Result<()> {
        self.validate_preprepare_primary(view, &replica_id)?;
        // Validate the payload even on the duplicate path, before any state
        // mutation. Install it under the same lock as the equivocation check.
        if digest != MessageDigest::of(&batch)? {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let should_commit = {
            let (mut state, mut meta) = self.lock_both();
            if is_state_in_view_change(&state) {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT rejected pre-prepare for {view} while view change is in progress"
                )));
            }
            if view != state.view {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            if sequence > meta.high_watermark() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT pre-prepare sequence {sequence} exceeds high watermark {}",
                    meta.high_watermark()
                )));
            }
            if sequence <= state.last_executed {
                // A delayed or retried copy of a proposal this replica already
                // executed must not stop the message pump; only a different
                // proposal for an executed sequence is an error.
                if state
                    .log
                    .get(&sequence)
                    .is_some_and(|entry| entry.view == view && entry.digest == digest)
                    || (sequence <= meta.low_watermark
                        && meta
                            .recent_executed_digests
                            .get(&sequence)
                            .is_some_and(|existing| existing == &digest))
                {
                    return Ok(());
                }
                return Err(
                    Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                        "PBFT pre-prepare sequence {sequence} is at or below executed watermark {}",
                        state.last_executed
                    )),
                );
            }

            let key = (view, sequence, digest.clone());
            let buffered_prepares = meta.early_prepares.remove(&key).unwrap_or_default();
            let buffered_commits = meta.early_commits.remove(&key).unwrap_or_default();

            let entry = if let Some(entry) = state.log.get_mut(&sequence) {
                if entry.view != view || entry.digest != digest {
                    return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                        format!("PBFT pre-prepare equivocation for {sequence} in {view}"),
                    ));
                }
                if entry.preprepared {
                    return Ok(());
                }
                entry.batch = batch;
                entry.preprepared = true;
                entry
            } else {
                let entry = LogEntry {
                    batch,
                    digest: digest.clone(),
                    view,
                    preprepared: true,
                    prepare_msgs: HashMap::new(),
                    commit_msgs: HashMap::new(),
                    result: None,
                };
                state.log.insert(sequence, entry);
                state.log.get_mut(&sequence).expect("just inserted")
            };
            for (rid, msg) in buffered_prepares {
                entry.prepare_msgs.entry(rid).or_insert(msg);
            }
            for (rid, msg) in buffered_commits {
                entry.commit_msgs.entry(rid).or_insert(msg);
            }
            entry.prepare_msgs.len() + 1 >= self.config.quorum_size()
        };

        let mut votes = vec![PbftMessage::Prepare {
            view,
            sequence,
            digest: digest.clone(),
            replica_id: self.replica_id.clone(),
        }];
        if should_commit {
            votes.push(PbftMessage::Commit {
                view,
                sequence,
                digest,
                replica_id: self.replica_id.clone(),
            });
        }
        self.vote_and_drain(cx, votes).await
    }

    /// Handle prepare message from replica.
    async fn handle_prepare(
        &self,
        cx: &Cx,
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        replica_id: ReplicaId,
    ) -> Result<()> {
        let replica_id = self.validate_remote_replica(&replica_id)?;
        let should_commit = {
            let (mut state, mut meta) = self.lock_both();
            if sequence > meta.high_watermark() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT prepare sequence {sequence} exceeds high watermark {}",
                    meta.high_watermark()
                )));
            }
            if is_state_in_view_change(&state) || view != state.view || sequence <= meta.low_watermark
            {
                return Ok(());
            }

            let msg = PbftMessage::Prepare {
                view,
                sequence,
                digest: digest.clone(),
                replica_id: replica_id.clone(),
            };

            // Find log entry, or buffer early vote bounded by watermarks until PrePrepare arrives.
            let Some(entry) = state
                .log
                .get_mut(&sequence)
                .filter(|entry| entry.view == view && entry.digest == digest)
            else {
                if !state.log.contains_key(&sequence) && sequence > state.last_executed {
                    let max_keys = (self.config.replica_count as u64)
                        .saturating_mul(meta.watermarks.watermark_window)
                        .max(64) as usize;
                    let key = (view, sequence, digest);
                    if meta.early_prepares.contains_key(&key)
                        || meta.early_prepares.len() < max_keys
                    {
                        meta.early_prepares
                            .entry(key)
                            .or_default()
                            .entry(replica_id)
                            .or_insert(msg);
                    }
                }
                return Ok(());
            };

            // Add prepare message
            entry.prepare_msgs.insert(replica_id, msg);

            // Check if we have enough prepares (2f+1 including our own).
            entry.preprepared && entry.prepare_msgs.len() + 1 >= self.config.quorum_size()
        };

        // Send commit message if we have quorum
        if should_commit {
            let commit_msg = PbftMessage::Commit {
                view,
                sequence,
                digest,
                replica_id: self.replica_id.clone(),
            };

            // Commit votes may arrive before the last prepare vote. Recheck
            // execution here as well: a completed certificate must not need
            // an extra duplicate commit packet to make progress.
            self.vote_and_drain(cx, vec![commit_msg]).await?;
        }

        Ok(())
    }

    /// Handle commit message from replica.
    async fn handle_commit(
        &self,
        cx: &Cx,
        view: ViewNumber,
        sequence: SequenceNumber,
        digest: MessageDigest,
        replica_id: ReplicaId,
    ) -> Result<()> {
        let replica_id = self.validate_remote_replica(&replica_id)?;
        let should_execute = {
            let (mut state, mut meta) = self.lock_both();
            if sequence > meta.high_watermark() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT commit sequence {sequence} exceeds high watermark {}",
                    meta.high_watermark()
                )));
            }
            if is_state_in_view_change(&state) || view != state.view || sequence <= meta.low_watermark
            {
                return Ok(());
            }
            let next_to_execute = state.last_executed.next();

            let msg = PbftMessage::Commit {
                view,
                sequence,
                digest: digest.clone(),
                replica_id: replica_id.clone(),
            };

            // Find log entry, or buffer early vote bounded by watermarks until PrePrepare arrives.
            let Some(entry) = state
                .log
                .get_mut(&sequence)
                .filter(|entry| entry.view == view && entry.digest == digest)
            else {
                if !state.log.contains_key(&sequence) && sequence > state.last_executed {
                    let max_keys = (self.config.replica_count as u64)
                        .saturating_mul(meta.watermarks.watermark_window)
                        .max(64) as usize;
                    let key = (view, sequence, digest);
                    if meta.early_commits.contains_key(&key)
                        || meta.early_commits.len() < max_keys
                    {
                        meta.early_commits
                            .entry(key)
                            .or_default()
                            .entry(replica_id)
                            .or_insert(msg);
                    }
                }
                return Ok(());
            };

            // Add commit message
            entry.commit_msgs.insert(replica_id, msg);

            let prepared =
                entry.preprepared && entry.prepare_msgs.len() + 1 >= self.config.quorum_size();
            let committed = entry.commit_msgs.len() + 1 >= self.config.quorum_size();

            prepared && committed && sequence == next_to_execute && entry.result.is_none()
        };

        // Execute the batch if we have quorum and it's the next in sequence,
        // then drain any successors whose commit-quorum completed out of order.
        // Execution is otherwise only re-triggered by the arrival of a NEW
        // commit for the exact `last_executed.next()`, so a higher sequence that
        // already holds a full commit certificate would stall permanently behind
        // a lower one — ordinary under network reordering, not just adversarial.
        if should_execute {
            self.drain_committed(cx).await?;
        }

        Ok(())
    }

    /// Execute the entire contiguous prefix whose prepare and commit
    /// certificates are complete, regardless of which phase completed last.
    ///
    /// A checkpoint that did not reach every peer does not hold back the
    /// batches behind it. The first error is returned at the end.
    async fn drain_committed(&self, cx: &Cx) -> Result<()> {
        let mut outcome = Ok(());
        while let Some(next) = self.next_executable_sequence() {
            let executed = self.execute_batch(cx, next).await;
            let stopped =
                executed.is_err() && (self.last_executed() < next || self.check_history().is_err());
            outcome = outcome.and(executed);
            if stopped {
                break;
            }
        }
        outcome
    }

    /// The next sequence that is prepared, committed, and not yet executed.
    fn next_executable_sequence(&self) -> Option<SequenceNumber> {
        let state = self.state.lock().unwrap();
        let next = state.last_executed.next();
        let entry = state.log.get(&next)?;
        let prepared =
            entry.preprepared && entry.prepare_msgs.len() + 1 >= self.config.quorum_size();
        let committed = entry.commit_msgs.len() + 1 >= self.config.quorum_size();
        (prepared && committed && entry.result.is_none()).then_some(next)
    }

    /// Execute a batch of requests.
    async fn execute_batch(&self, cx: &Cx, sequence: SequenceNumber) -> Result<()> {
        let (batch, outbound_checkpoint) = {
            let (mut state, mut meta) = self.lock_both();

            if sequence != state.last_executed.next() {
                return Ok(());
            }

            let (batch, entry_digest) = {
                let entry = state.log.get_mut(&sequence).ok_or_else(|| {
                    Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                        "PBFT cannot execute missing log entry for {sequence}"
                    ))
                })?;
                if entry.result.is_some() {
                    return Ok(());
                }
                let batch = entry.batch.clone();
                let entry_digest = entry.digest.clone();

                // For simplicity, just simulate execution
                let result = Outcome::Ok(b"executed".to_vec());
                entry.result = Some(result);
                (batch, entry_digest)
            };

            let new_prefix_digest =
                step_checkpoint_digest(&meta.last_prefix_digest, sequence, &entry_digest);
            meta.last_prefix_digest = new_prefix_digest.clone();
            meta.prefix_digests
                .insert(sequence, new_prefix_digest.clone());
            meta.recent_executed_digests.insert(sequence, entry_digest);
            state.last_executed = sequence;

            // If we previously validated a 2f+1 peer checkpoint at `sequence`
            // while catching up (interrupted checkpoint recovery), verify our
            // locally executed prefix matches it before promoting to stable.
            if let Some(pending) = meta.pending_stable_checkpoint.clone()
                && pending.sequence == sequence
            {
                if pending.state_digest != new_prefix_digest {
                    meta.contradicted_checkpoint = Some(sequence);
                    return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                        format!(
                            "PBFT executed prefix digest at {sequence} conflicts with verified checkpoint"
                        ),
                    ));
                }
                meta.pending_stable_checkpoint = None;
                promote_stable_checkpoint_locked(&mut state, &mut meta, pending);
            }

            let outbound_checkpoint = if meta.watermarks.checkpoint_interval > 0
                && sequence.0 % meta.watermarks.checkpoint_interval == 0
            {
                meta.local_checkpoints
                    .insert(sequence, new_prefix_digest.clone());
                self.try_stabilize_checkpoint_locked(
                    &mut state,
                    &mut meta,
                    sequence,
                    &new_prefix_digest,
                )?;
                Some(PbftMessage::Checkpoint {
                    sequence,
                    state_digest: new_prefix_digest,
                    replica_id: self.replica_id.clone(),
                })
            } else {
                None
            };

            (batch, outbound_checkpoint)
        };

        if let Some(checkpoint_msg) = outbound_checkpoint {
            timeout(
                cx.now(),
                self.config.commit_timeout,
                self.transport.broadcast(checkpoint_msg),
            )
            .await
            .map_err(|_| Error::new(ErrorKind::DeadlineExceeded))??;
        }

        let batch_size = batch.len();

        // In a real implementation, this would execute the actual state machine.
        // With tracing disabled, keep the execution path side-effect free.
        #[cfg(feature = "tracing-integration")]
        tracing::info!(
            replica_id = %self.replica_id,
            sequence = %sequence,
            batch_size,
            "Executed consensus batch"
        );
        #[cfg(not(feature = "tracing-integration"))]
        let _ = batch_size;

        Ok(())
    }

    fn handle_checkpoint(
        &self,
        sequence: SequenceNumber,
        state_digest: MessageDigest,
        replica_id: ReplicaId,
    ) -> Result<()> {
        let canonical_sender = self.validate_remote_replica(&replica_id)?;
        if sequence == SequenceNumber::new(0) {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT checkpoint sequence must be nonzero"));
        }

        let (mut state, mut meta) = self.lock_both();
        if sequence < meta.low_watermark {
            // Delayed or repeated checkpoint below the stable watermark.
            return Ok(());
        }
        if sequence == meta.low_watermark {
            if let Some(ref stable) = meta.stable_checkpoint
                && stable.state_digest != state_digest
            {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT conflicting checkpoint digest at stable watermark {sequence}"
                )));
            }
            return Ok(());
        }

        let msg = PbftMessage::Checkpoint {
            sequence,
            state_digest: state_digest.clone(),
            replica_id: canonical_sender.clone(),
        };
        meta.checkpoint_votes
            .entry((sequence, state_digest.clone()))
            .or_default()
            .insert(canonical_sender, msg);

        self.try_stabilize_checkpoint_locked(&mut state, &mut meta, sequence, &state_digest)
    }

    fn try_stabilize_checkpoint_locked(
        &self,
        state: &mut PbftState,
        meta: &mut PbftProtocolMeta,
        sequence: SequenceNumber,
        state_digest: &MessageDigest,
    ) -> Result<()> {
        if sequence <= meta.low_watermark {
            return Ok(());
        }

        let local_matches = meta
            .local_checkpoints
            .get(&sequence)
            .is_some_and(|d| d == state_digest)
            || meta
                .prefix_digests
                .get(&sequence)
                .is_some_and(|d| d == state_digest);

        let remote_senders: Vec<ReplicaId> = meta
            .checkpoint_votes
            .get(&(sequence, state_digest.clone()))
            .map(|votes| votes.keys().cloned().collect())
            .unwrap_or_default();

        let total_witnesses = remote_senders.len() + usize::from(local_matches);
        if total_witnesses < self.config.quorum_size() {
            return Ok(());
        }

        let mut cert = MessageCertificate::new(state_digest.clone(), ViewNumber::new(0));
        if local_matches {
            let self_id = self.canonical_self_id();
            let witness = PbftCertificateWitness::Checkpoint {
                sequence,
                state_digest: state_digest.clone(),
                replica_id: self_id.clone(),
            };
            cert.add_signature(self_id, witness.to_bytes()?);
        }
        for sender in remote_senders {
            let witness = PbftCertificateWitness::Checkpoint {
                sequence,
                state_digest: state_digest.clone(),
                replica_id: sender.clone(),
            };
            cert.add_signature(sender, witness.to_bytes()?);
        }

        let candidate = StableCheckpoint {
            sequence,
            state_digest: state_digest.clone(),
            certificate: cert,
        };

        if sequence <= state.last_executed {
            if let Some(local_prefix) = meta.prefix_digests.get(&sequence)
                && local_prefix != state_digest
            {
                meta.contradicted_checkpoint = Some(sequence);
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT checkpoint certificate at {sequence} conflicts with locally executed prefix"
                )));
            }
            promote_stable_checkpoint_locked(state, meta, candidate);
        } else {
            // We have 2f+1 remote checkpoint votes ahead of `last_executed`.
            // Do not fabricate execution; retain the verified checkpoint until
            // local execution reaches `sequence` and verifies digest parity.
            let should_replace = meta
                .pending_stable_checkpoint
                .as_ref()
                .is_none_or(|existing| candidate.sequence > existing.sequence);
            if should_replace {
                meta.pending_stable_checkpoint = Some(candidate);
            }
        }
        Ok(())
    }

    fn build_own_view_change_certificates_locked(
        &self,
        state: &PbftState,
        meta: &PbftProtocolMeta,
        target_view: ViewNumber,
    ) -> Result<Vec<MessageCertificate>> {
        let mut certificates = Vec::new();
        let stable_seq = if let Some(ref stable) = meta.stable_checkpoint {
            certificates.push(stable.certificate.clone());
            stable.sequence
        } else {
            SequenceNumber::new(0)
        };

        let mut prepared_sequences: Vec<SequenceNumber> = state
            .log
            .iter()
            .filter_map(|(&seq, entry)| {
                let prepared = entry.preprepared
                    && entry.view < target_view
                    && entry.prepare_msgs.len() + 1 >= self.config.quorum_size();
                (seq > stable_seq && prepared).then_some(seq)
            })
            .collect();
        prepared_sequences.sort();

        let self_id = self.canonical_self_id();
        for seq in prepared_sequences {
            let entry = &state.log[&seq];
            let mut cert = MessageCertificate::new(entry.digest.clone(), entry.view);
            let self_witness = PbftCertificateWitness::Prepared {
                view: entry.view,
                sequence: seq,
                digest: entry.digest.clone(),
                replica_id: self_id.clone(),
                batch: Some(entry.batch.clone()),
            };
            cert.add_signature(self_id.clone(), self_witness.to_bytes()?);

            let mut remote_ids: Vec<ReplicaId> = entry.prepare_msgs.keys().cloned().collect();
            remote_ids.sort_by_key(|id| parse_replica_index(id, self.config.replica_count).unwrap_or(usize::MAX));
            for remote_id in remote_ids {
                let witness = PbftCertificateWitness::Prepared {
                    view: entry.view,
                    sequence: seq,
                    digest: entry.digest.clone(),
                    replica_id: remote_id.clone(),
                    batch: None,
                };
                cert.add_signature(remote_id, witness.to_bytes()?);
            }
            certificates.push(cert);
        }

        Ok(certificates)
    }

    fn record_own_view_change_locked(
        &self,
        state: &mut PbftState,
        meta: &mut PbftProtocolMeta,
        target_view: ViewNumber,
        now: Time,
    ) -> Result<PbftMessage> {
        let certificates =
            self.build_own_view_change_certificates_locked(state, meta, target_view)?;
        let self_id = self.canonical_self_id();
        let validated = validate_view_change_certificates(
            target_view,
            self_id,
            &certificates,
            &self.config,
            meta.watermarks.watermark_window,
        )?;
        let raw_msg = validated.raw_message.clone();

        meta.pending_view_changes
            .entry(target_view)
            .or_default()
            .insert(self.replica_index, validated);

        let mut view_change_msgs = HashMap::new();
        if let Some(bucket) = meta.pending_view_changes.get(&target_view) {
            for vc in bucket.values() {
                view_change_msgs.insert(vc.replica_id.clone(), vc.raw_message.clone());
            }
        }
        state.view_change_state = Some(ViewChangeState {
            target_view,
            view_change_msgs,
            sent_view_change: true,
            started_at: now,
        });

        Ok(raw_msg)
    }

    fn try_form_new_view_locked(
        &self,
        state: &mut PbftState,
        meta: &mut PbftProtocolMeta,
        target_view: ViewNumber,
    ) -> Result<Option<(PbftMessage, Vec<PbftMessage>)>> {
        if target_view <= state.view {
            return Ok(None);
        }
        if target_view.primary(self.config.replica_count) != self.replica_index {
            return Ok(None);
        }

        let quorum_vcs: Vec<ValidatedViewChange> = {
            let Some(bucket) = meta.pending_view_changes.get(&target_view) else {
                return Ok(None);
            };
            if bucket.len() < self.config.quorum_size() {
                return Ok(None);
            }
            bucket.values().cloned().collect()
        };

        let (selected_checkpoint, preprepare_msgs) = reconcile_view_changes(
            target_view,
            self.canonical_self_id(),
            &quorum_vcs,
            meta.watermarks.watermark_window,
        )?;
        let view_change_msgs: Vec<PbftMessage> = quorum_vcs
            .iter()
            .map(|vc| vc.raw_message.clone())
            .collect();

        let new_view_msg = PbftMessage::NewView {
            view: target_view,
            view_change_msgs,
            preprepare_msgs: preprepare_msgs.clone(),
        };

        let follow_up_msgs = self.install_new_view_locked(
            state,
            meta,
            target_view,
            selected_checkpoint,
            &preprepare_msgs,
        )?;

        Ok(Some((new_view_msg, follow_up_msgs)))
    }

    fn install_new_view_locked(
        &self,
        state: &mut PbftState,
        meta: &mut PbftProtocolMeta,
        new_view: ViewNumber,
        selected_checkpoint: Option<ValidatedCheckpoint>,
        preprepare_msgs: &[PbftMessage],
    ) -> Result<Vec<PbftMessage>> {
        // Verify checkpoint and reconciled pre-prepares against our already
        // executed state BEFORE mutating anything (fail-closed!).
        if let Some(ref cp) = selected_checkpoint
            && let Some(local_prefix) = meta.prefix_digests.get(&cp.sequence)
            && local_prefix != &cp.state_digest
        {
            return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                "PBFT new-view checkpoint at {} conflicts with locally executed state",
                cp.sequence
            )));
        }

        let mut max_reconciled = selected_checkpoint
            .as_ref()
            .map_or(SequenceNumber::new(0), |cp| cp.sequence);
        let mut parsed_slots: Vec<(SequenceNumber, MessageDigest, ConsensusBatch)> =
            Vec::with_capacity(preprepare_msgs.len());
        for msg in preprepare_msgs {
            let PbftMessage::PrePrepare {
                sequence,
                digest,
                batch,
                ..
            } = msg
            else {
                return Err(Error::new(ErrorKind::InvalidInput)
                    .with_message("PBFT new-view contains non-PrePrepare entry"));
            };
            if *sequence <= state.last_executed {
                if let Some(existing_digest) = meta.recent_executed_digests.get(sequence)
                    && existing_digest != digest
                {
                    return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                        format!(
                            "PBFT new-view pre-prepare at {sequence} conflicts with committed digest"
                        ),
                    ));
                }
                if let Some(entry) = state.log.get(sequence)
                    && entry.result.is_some()
                    && &entry.digest != digest
                {
                    return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                        format!(
                            "PBFT new-view pre-prepare at {sequence} conflicts with executed log entry"
                        ),
                    ));
                }
            }
            if *sequence > max_reconciled {
                max_reconciled = *sequence;
            }
            parsed_slots.push((*sequence, digest.clone(), batch.clone()));
        }

        // All checks passed: commit the view transition atomically.
        state.view = new_view;
        state.view_change_state = None;
        meta.pending_view_changes.retain(|&v, _| v > new_view);

        if let Some(cp) = selected_checkpoint {
            let stable = StableCheckpoint {
                sequence: cp.sequence,
                state_digest: cp.state_digest,
                certificate: cp.certificate,
            };
            if cp.sequence > meta.low_watermark {
                if cp.sequence <= state.last_executed {
                    promote_stable_checkpoint_locked(state, meta, stable);
                } else {
                    let should_replace = meta
                        .pending_stable_checkpoint
                        .as_ref()
                        .is_none_or(|existing| stable.sequence > existing.sequence);
                    if should_replace {
                        meta.pending_stable_checkpoint = Some(stable);
                    }
                }
            }
        }

        // Drop stale uncommitted entries from older views above `max_reconciled`
        // so the new primary can assign fresh sequences cleanly from max_s + 1.
        state.log.retain(|&seq, entry| {
            seq <= state.last_executed
                || entry.result.is_some()
                || (seq <= max_reconciled && entry.view == new_view)
        });
        let low_wm = meta.low_watermark;
        meta.early_prepares
            .retain(|(v, seq, _), _| *v >= new_view && *seq > low_wm);
        meta.early_commits
            .retain(|(v, seq, _), _| *v >= new_view && *seq > low_wm);

        let mut follow_up_msgs = Vec::new();
        for (sequence, digest, batch) in parsed_slots {
            if sequence <= state.last_executed {
                // Already executed with verified identical digest. Broadcast
                // Prepare + Commit in the new view so lagging peers can still
                // complete their quorum for this reconciled sequence without
                // re-executing it locally.
                follow_up_msgs.push(PbftMessage::Prepare {
                    view: new_view,
                    sequence,
                    digest: digest.clone(),
                    replica_id: self.replica_id.clone(),
                });
                follow_up_msgs.push(PbftMessage::Commit {
                    view: new_view,
                    sequence,
                    digest,
                    replica_id: self.replica_id.clone(),
                });
                continue;
            }

            state.log.insert(
                sequence,
                LogEntry {
                    batch,
                    digest: digest.clone(),
                    view: new_view,
                    preprepared: true,
                    prepare_msgs: HashMap::new(),
                    commit_msgs: HashMap::new(),
                    result: None,
                },
            );
            follow_up_msgs.push(PbftMessage::Prepare {
                view: new_view,
                sequence,
                digest,
                replica_id: self.replica_id.clone(),
            });
        }

        let highest_occupied = max_reconciled
            .0
            .max(state.last_executed.0)
            .max(meta.low_watermark.0);
        let next_sequence = highest_occupied.checked_add(1).ok_or_else(|| {
            Error::new(ErrorKind::InvalidStateTransition)
                .with_message("PBFT sequence number space exhausted during view installation")
        })?;
        state.sequence = SequenceNumber::new(next_sequence);

        Ok(follow_up_msgs)
    }

    /// Send what a view change has produced. A `NewView` is installed here
    /// already, so it goes out even when the `ViewChange` missed a peer.
    async fn send_view_change(
        &self,
        cx: &Cx,
        view_change: Option<PbftMessage>,
        new_view: Option<(PbftMessage, Vec<PbftMessage>)>,
    ) -> Result<()> {
        let sent = self
            .broadcast_all(cx, view_change.into_iter().collect())
            .await;
        let Some((new_view_msg, follow_up_msgs)) = new_view else {
            return sent;
        };
        sent.and(
            self.broadcast_new_view_and_follow_ups(cx, new_view_msg, follow_up_msgs)
                .await,
        )
    }

    async fn broadcast_new_view_and_follow_ups(
        &self,
        cx: &Cx,
        new_view_msg: PbftMessage,
        follow_up_msgs: Vec<PbftMessage>,
    ) -> Result<()> {
        let mut messages = vec![new_view_msg];
        messages.extend(follow_up_msgs);
        let mut outcome = self.vote_and_drain(cx, messages).await;
        if self.is_primary() {
            let has_pending = !self.state.lock().unwrap().pending_requests.is_empty();
            if has_pending {
                outcome = outcome.and(self.try_create_batch(cx).await);
            }
        }
        outcome
    }

    fn validate_remote_replica(&self, replica_id: &ReplicaId) -> Result<ReplicaId> {
        let index = parse_replica_index(replica_id, self.config.replica_count)?;
        if index == self.replica_index {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT rejected self-authored remote quorum message from {replica_id}"
            )));
        }
        // Count configured replicas, not alternate spellings of the same
        // numeric id (for example, "2" and "02"). Keep accepting the legacy
        // spelling at the API boundary while using a canonical quorum key.
        Ok(ReplicaId::new(index.to_string()))
    }

    fn validate_preprepare_primary(&self, view: ViewNumber, replica_id: &ReplicaId) -> Result<()> {
        let index = parse_replica_index(replica_id, self.config.replica_count)?;
        let expected = view.primary(self.config.replica_count);
        if index != expected {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT rejected pre-prepare from {replica_id}; primary for {view} is replica:{expected}"
            )));
        }
        Ok(())
    }

    /// Handle a `ViewChange` message from a remote replica.
    ///
    /// Validates the sender, strictly higher target view, and every supplied
    /// checkpoint and prepared certificate before recording the message. Once
    /// `f + 1` distinct replicas target a higher view, this replica joins the
    /// smallest such view. Once `2f + 1` validated `ViewChange` messages exist
    /// for a view where this replica is the primary, it constructs, installs,
    /// and broadcasts the corresponding `NewView`.
    async fn handle_view_change(
        &self,
        cx: &Cx,
        new_view: ViewNumber,
        replica_id: ReplicaId,
        certificates: Vec<MessageCertificate>,
    ) -> Result<()> {
        let canonical_sender = self.validate_remote_replica(&replica_id)?;
        let sender_index = parse_replica_index(&canonical_sender, self.config.replica_count)?;

        let (outbound_vc, outbound_new_view) = {
            let (mut state, mut meta) = self.lock_both();
            if new_view <= state.view {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT rejected stale view-change for {new_view}; current view is {}",
                    state.view
                )));
            }

            let validated = validate_view_change_certificates(
                new_view,
                canonical_sender.clone(),
                &certificates,
                &self.config,
                meta.watermarks.watermark_window,
            )?;

            let bucket = meta.pending_view_changes.entry(new_view).or_default();
            if let Some(existing) = bucket.get(&sender_index) {
                if existing.raw_message == validated.raw_message {
                    return Ok(());
                }
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT rejected equivocating view-change from {canonical_sender} for {new_view}"
                )));
            }
            bucket.insert(sender_index, validated.clone());

            if let Some(ref mut vc_state) = state.view_change_state
                && vc_state.target_view == new_view
            {
                vc_state
                    .view_change_msgs
                    .insert(canonical_sender, validated.raw_message);
            }

            // Castro-Liskov f+1 view-change amplification: if at least f+1
            // distinct remote replicas have sent valid ViewChange messages for
            // views strictly above our current view floor, join the smallest
            // such higher view.
            let current_floor = state
                .view_change_state
                .as_ref()
                .filter(|vc| vc.sent_view_change && vc.target_view > state.view)
                .map_or(state.view, |vc| vc.target_view);
            let mut remote_higher: HashMap<usize, ViewNumber> = HashMap::new();
            for (&candidate_view, senders) in &meta.pending_view_changes {
                if candidate_view <= current_floor {
                    continue;
                }
                for &idx in senders.keys() {
                    if idx == self.replica_index {
                        continue;
                    }
                    remote_higher
                        .entry(idx)
                        .and_modify(|v| {
                            if candidate_view < *v {
                                *v = candidate_view;
                            }
                        })
                        .or_insert(candidate_view);
                }
            }

            let mut outbound_vc = None;
            let mut candidate_views = vec![new_view];
            if remote_higher.len() > self.config.fault_tolerance
                && let Some(&amplify_view) = remote_higher.values().min()
            {
                let own_vc = self.record_own_view_change_locked(
                    &mut state,
                    &mut meta,
                    amplify_view,
                    cx.now(),
                )?;
                outbound_vc = Some(own_vc);
                if amplify_view != new_view {
                    candidate_views.push(amplify_view);
                }
            }

            // If this replica is the primary for a target view that now has a
            // 2f+1 quorum of validated ViewChange messages, install and emit
            // NewView (preferring the highest ready view).
            candidate_views.sort_by(|a, b| b.cmp(a));
            let mut outbound_new_view = None;
            for candidate in candidate_views {
                if let Some(built) = self.try_form_new_view_locked(&mut state, &mut meta, candidate)?
                {
                    outbound_new_view = Some(built);
                    break;
                }
            }

            (outbound_vc, outbound_new_view)
        };

        self.send_view_change(cx, outbound_vc, outbound_new_view)
            .await
    }

    /// Handle a `NewView` message from the primary of `view`.
    ///
    /// Rejects stale views (`view <= current_view`), insufficient or duplicate
    /// `ViewChange` sets (`< 2f + 1` distinct canonical replicas), invalid
    /// certificates, conflicting checkpoints, or reconciled `PrePrepare` sets
    /// that deviate from deterministic PBFT view-change reconciliation.
    async fn handle_new_view(
        &self,
        cx: &Cx,
        view: ViewNumber,
        view_change_msgs: Vec<PbftMessage>,
        preprepare_msgs: Vec<PbftMessage>,
    ) -> Result<()> {
        let follow_up_msgs = {
            let (mut state, mut meta) = self.lock_both();
            if view == ViewNumber::new(0) || view <= state.view {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT rejected stale new-view for {view}; current view is {}",
                    state.view
                )));
            }

            if view_change_msgs.len() < self.config.quorum_size() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT new-view for {view} requires at least {} view-change messages, got {}",
                    self.config.quorum_size(),
                    view_change_msgs.len()
                )));
            }

            let mut validated_vcs: BTreeMap<usize, ValidatedViewChange> = BTreeMap::new();
            for vc in &view_change_msgs {
                let PbftMessage::ViewChange {
                    new_view,
                    replica_id,
                    certificates,
                } = vc
                else {
                    return Err(Error::new(ErrorKind::InvalidInput)
                        .with_message("PBFT new-view contains non-ViewChange proof entry"));
                };
                if *new_view != view {
                    return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                        "PBFT new-view for {view} carries view-change for mismatched {new_view}"
                    )));
                }
                let idx = parse_replica_index(replica_id, self.config.replica_count)?;
                let canonical = ReplicaId::new(idx.to_string());
                if validated_vcs.contains_key(&idx) {
                    return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                        "PBFT new-view for {view} contains duplicate view-change for replica:{idx}"
                    )));
                }
                let parsed = validate_view_change_certificates(
                    view,
                    canonical,
                    certificates,
                    &self.config,
                    meta.watermarks.watermark_window,
                )?;
                validated_vcs.insert(idx, parsed);
            }

            if validated_vcs.len() < self.config.quorum_size() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT new-view for {view} lacks distinct quorum of {} view-change messages",
                    self.config.quorum_size()
                )));
            }

            let expected_primary_idx = view.primary(self.config.replica_count);
            let expected_primary = ReplicaId::new(expected_primary_idx.to_string());
            let ordered_vcs: Vec<ValidatedViewChange> = validated_vcs.into_values().collect();
            let (selected_checkpoint, expected_preprepares) = reconcile_view_changes(
                view,
                expected_primary,
                &ordered_vcs,
                meta.watermarks.watermark_window,
            )?;

            validate_reconciled_preprepares(
                view,
                expected_primary_idx,
                self.config.replica_count,
                &expected_preprepares,
                &preprepare_msgs,
            )?;

            self.install_new_view_locked(
                &mut state,
                &mut meta,
                view,
                selected_checkpoint,
                &preprepare_msgs,
            )?
        };

        self.vote_and_drain(cx, follow_up_msgs).await
    }
}

fn is_state_in_view_change(state: &PbftState) -> bool {
    state
        .view_change_state
        .as_ref()
        .is_some_and(|vc| vc.sent_view_change && vc.target_view > state.view)
}

fn promote_stable_checkpoint_locked(
    state: &mut PbftState,
    meta: &mut PbftProtocolMeta,
    stable: StableCheckpoint,
) {
    if stable.sequence <= meta.low_watermark {
        return;
    }
    meta.low_watermark = stable.sequence;
    meta.stable_checkpoint = Some(stable);
    if meta
        .pending_stable_checkpoint
        .as_ref()
        .is_some_and(|pending| pending.sequence <= meta.low_watermark)
    {
        meta.pending_stable_checkpoint = None;
    }
    meta.local_checkpoints
        .retain(|&seq, _| seq >= meta.low_watermark);
    meta.early_prepares
        .retain(|(_, seq, _), _| *seq > meta.low_watermark);
    meta.early_commits
        .retain(|(_, seq, _), _| *seq > meta.low_watermark);
    meta.checkpoint_votes
        .retain(|(seq, _), _| *seq >= meta.low_watermark);
    meta.prefix_digests
        .retain(|&seq, _| seq >= meta.low_watermark);
    let digest_floor = meta
        .low_watermark
        .0
        .saturating_sub(meta.watermarks.watermark_window.saturating_mul(2));
    meta.recent_executed_digests
        .retain(|&seq, _| seq.0 > digest_floor);
    prune_stable_entries(state, meta);
}

fn prune_stable_entries(state: &mut PbftState, meta: &mut PbftProtocolMeta) {
    let prune_up_to = if meta.defer_log_pruning {
        meta.low_watermark.min(meta.prunable_applied_watermark)
    } else {
        meta.low_watermark
    };
    if prune_up_to > SequenceNumber::new(0) {
        state.log.retain(|&seq, _| seq > prune_up_to);
    }
}

fn validate_view_change_certificates(
    target_view: ViewNumber,
    canonical_sender: ReplicaId,
    certificates: &[MessageCertificate],
    config: &PbftConfig,
    watermark_window: u64,
) -> Result<ValidatedViewChange> {
    let max_certs = usize::try_from(watermark_window)
        .unwrap_or(usize::MAX)
        .saturating_add(2);
    if certificates.len() > max_certs {
        return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
            "PBFT view-change for {target_view} carries {} certificates, exceeding window bound {max_certs}",
            certificates.len()
        )));
    }

    let quorum = config.quorum_size();
    let mut checkpoint: Option<ValidatedCheckpoint> = None;
    let mut prepared: BTreeMap<SequenceNumber, ValidatedPrepared> = BTreeMap::new();

    for cert in certificates {
        if cert.signatures.len() < quorum {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT certificate has {} witnesses, fewer than quorum {quorum}",
                cert.signatures.len()
            )));
        }

        let mut seen_indices = HashSet::with_capacity(cert.signatures.len());
        let mut checkpoint_key: Option<(SequenceNumber, MessageDigest)> = None;
        let mut prepared_key: Option<(ViewNumber, SequenceNumber, MessageDigest)> = None;
        let mut prepared_batch: Option<ConsensusBatch> = None;

        for (key_replica, raw_witness) in &cert.signatures {
            let idx = parse_replica_index(key_replica, config.replica_count)?;
            if !seen_indices.insert(idx) {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT certificate contains duplicate canonical replica index {idx}"
                )));
            }
            let witness = PbftCertificateWitness::from_bytes(raw_witness)?;
            match witness {
                PbftCertificateWitness::Checkpoint {
                    sequence,
                    state_digest,
                    replica_id,
                } => {
                    if prepared_key.is_some() {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT certificate mixes checkpoint and prepared witnesses",
                        ));
                    }
                    if parse_replica_index(&replica_id, config.replica_count)? != idx {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT checkpoint witness replica id does not match map key",
                        ));
                    }
                    if sequence == SequenceNumber::new(0) {
                        return Err(Error::new(ErrorKind::InvalidInput)
                            .with_message("PBFT checkpoint certificate sequence must be nonzero"));
                    }
                    if state_digest != cert.digest {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT checkpoint witness digest does not match certificate digest",
                        ));
                    }
                    if let Some((expected_seq, ref expected_digest)) = checkpoint_key {
                        if sequence != expected_seq || &state_digest != expected_digest {
                            return Err(Error::new(ErrorKind::InvalidInput).with_message(
                                "PBFT checkpoint certificate witnesses disagree on sequence or digest",
                            ));
                        }
                    } else {
                        checkpoint_key = Some((sequence, state_digest));
                    }
                }
                PbftCertificateWitness::Prepared {
                    view,
                    sequence,
                    digest,
                    replica_id,
                    batch,
                } => {
                    if checkpoint_key.is_some() {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT certificate mixes prepared and checkpoint witnesses",
                        ));
                    }
                    if parse_replica_index(&replica_id, config.replica_count)? != idx {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT prepared witness replica id does not match map key",
                        ));
                    }
                    if sequence == SequenceNumber::new(0) {
                        return Err(Error::new(ErrorKind::InvalidInput)
                            .with_message("PBFT prepared certificate sequence must be nonzero"));
                    }
                    if view != cert.view || view >= target_view {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                            "PBFT prepared certificate {view} is invalid for target {target_view}"
                        )));
                    }
                    if digest != cert.digest {
                        return Err(Error::new(ErrorKind::InvalidInput).with_message(
                            "PBFT prepared witness digest does not match certificate digest",
                        ));
                    }
                    if let Some(candidate_batch) = batch {
                        let computed = MessageDigest::of(&candidate_batch)?;
                        if computed != digest {
                            return Err(Error::new(ErrorKind::InvalidInput).with_message(
                                "PBFT prepared certificate batch does not match declared digest",
                            ));
                        }
                        if prepared_batch.is_none() {
                            prepared_batch = Some(candidate_batch);
                        }
                    }
                    if let Some((expected_view, expected_seq, ref expected_digest)) = prepared_key {
                        if view != expected_view
                            || sequence != expected_seq
                            || &digest != expected_digest
                        {
                            return Err(Error::new(ErrorKind::InvalidInput).with_message(
                                "PBFT prepared certificate witnesses disagree on view, sequence, or digest",
                            ));
                        }
                    } else {
                        prepared_key = Some((view, sequence, digest));
                    }
                }
            }
        }

        if seen_indices.len() < quorum {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT certificate has only {} distinct witnesses; need {quorum}",
                seen_indices.len()
            )));
        }

        if let Some((sequence, state_digest)) = checkpoint_key {
            if checkpoint.is_some() {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(
                    "PBFT view-change carries multiple checkpoint certificates",
                ));
            }
            checkpoint = Some(ValidatedCheckpoint {
                sequence,
                state_digest,
                certificate: cert.clone(),
            });
        } else if let Some((view, sequence, digest)) = prepared_key {
            let batch = prepared_batch.ok_or_else(|| {
                Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT prepared certificate for {sequence} omits verifiable batch payload"
                ))
            })?;
            if prepared.contains_key(&sequence) {
                return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                    "PBFT view-change contains duplicate prepared certificate for {sequence}"
                )));
            }
            prepared.insert(
                sequence,
                ValidatedPrepared {
                    view,
                    sequence,
                    digest,
                    batch,
                },
            );
        } else {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT certificate contained no valid witnesses"));
        }
    }

    let checkpoint_seq = checkpoint
        .as_ref()
        .map_or(SequenceNumber::new(0), |cp| cp.sequence);
    let max_allowed = checkpoint_seq.0.saturating_add(watermark_window);
    for (&seq, entry) in &prepared {
        if seq <= checkpoint_seq || seq.0 > max_allowed {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT prepared certificate for {} lies outside watermark window ({checkpoint_seq}, seq:{max_allowed}]",
                entry.sequence
            )));
        }
    }

    Ok(ValidatedViewChange {
        replica_id: canonical_sender.clone(),
        raw_message: PbftMessage::ViewChange {
            new_view: target_view,
            replica_id: canonical_sender,
            certificates: certificates.to_vec(),
        },
        checkpoint,
        prepared,
    })
}

fn reconcile_view_changes(
    new_view: ViewNumber,
    new_primary: ReplicaId,
    view_changes: &[ValidatedViewChange],
    watermark_window: u64,
) -> Result<(Option<ValidatedCheckpoint>, Vec<PbftMessage>)> {
    let mut selected_checkpoint: Option<ValidatedCheckpoint> = None;
    for vc in view_changes {
        if let Some(ref cp) = vc.checkpoint {
            match selected_checkpoint {
                None => selected_checkpoint = Some(cp.clone()),
                Some(ref current) if cp.sequence > current.sequence => {
                    selected_checkpoint = Some(cp.clone());
                }
                Some(ref current)
                    if cp.sequence == current.sequence && cp.state_digest != current.state_digest =>
                {
                    return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                        format!(
                            "PBFT view-change quorum contains conflicting checkpoint digests at {}",
                            cp.sequence
                        ),
                    ));
                }
                _ => {}
            }
        }
    }

    let min_s = selected_checkpoint
        .as_ref()
        .map_or(SequenceNumber::new(0), |cp| cp.sequence);

    let mut max_s = min_s;
    for vc in view_changes {
        for &seq in vc.prepared.keys() {
            if seq > max_s {
                max_s = seq;
            }
        }
    }

    if max_s.0 > min_s.0.saturating_add(watermark_window) {
        return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
            "PBFT new-view reconciliation range ({min_s}, {max_s}] exceeds watermark window {watermark_window}"
        )));
    }

    let mut preprepares = Vec::new();
    for seq_num in min_s.0.saturating_add(1)..=max_s.0 {
        let seq = SequenceNumber::new(seq_num);
        let mut best: Option<&ValidatedPrepared> = None;
        for vc in view_changes {
            if let Some(candidate) = vc.prepared.get(&seq) {
                match best {
                    None => best = Some(candidate),
                    Some(current) if candidate.view > current.view => best = Some(candidate),
                    Some(current)
                        if candidate.view == current.view && candidate.digest != current.digest =>
                    {
                        return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(
                            format!(
                                "PBFT conflicting prepared certificates for {seq} in {}",
                                candidate.view
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }

        let (digest, batch) = if let Some(chosen) = best {
            (chosen.digest.clone(), chosen.batch.clone())
        } else {
            let null_batch = null_reconciliation_batch();
            let null_digest = MessageDigest::of(&null_batch)?;
            (null_digest, null_batch)
        };

        preprepares.push(PbftMessage::PrePrepare {
            view: new_view,
            sequence: seq,
            digest,
            batch,
            replica_id: new_primary.clone(),
        });
    }

    Ok((selected_checkpoint, preprepares))
}

fn validate_reconciled_preprepares(
    view: ViewNumber,
    expected_primary_idx: usize,
    replica_count: usize,
    expected: &[PbftMessage],
    actual: &[PbftMessage],
) -> Result<()> {
    if expected.len() != actual.len() {
        return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
            "PBFT new-view for {view} expected {} reconciled pre-prepares, got {}",
            expected.len(),
            actual.len()
        )));
    }

    let mut expected_by_seq: BTreeMap<SequenceNumber, &MessageDigest> = BTreeMap::new();
    for msg in expected {
        if let PbftMessage::PrePrepare {
            sequence, digest, ..
        } = msg
        {
            expected_by_seq.insert(*sequence, digest);
        }
    }

    let mut seen_seqs = HashSet::with_capacity(actual.len());
    for msg in actual {
        let PbftMessage::PrePrepare {
            view: pp_view,
            sequence,
            digest,
            batch,
            replica_id,
        } = msg
        else {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT new-view preprepare list contains non-PrePrepare message"));
        };
        if *pp_view != view {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT new-view pre-prepare has {pp_view}, expected {view}"
            )));
        }
        let sender_idx = parse_replica_index(replica_id, replica_count)?;
        if sender_idx != expected_primary_idx {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT new-view pre-prepare authored by replica:{sender_idx}; primary for {view} is replica:{expected_primary_idx}"
            )));
        }
        if !seen_seqs.insert(*sequence) {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT new-view contains duplicate pre-prepare for {sequence}"
            )));
        }
        let computed = MessageDigest::of(batch)?;
        if &computed != digest {
            return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
                "PBFT new-view pre-prepare batch digest mismatch at {sequence}"
            )));
        }
        match expected_by_seq.get(sequence) {
            Some(expected_digest) if *expected_digest == digest => {}
            _ => {
                return Err(Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT new-view pre-prepare at {sequence} does not match deterministic view-change reconciliation"
                )));
            }
        }
    }

    Ok(())
}

/// The step between a message that a pump skipped and the next one. An endless
/// row of bad messages must neither keep the worker for itself nor hide a
/// cancellation.
async fn pause(cx: &Cx) -> Result<()> {
    crate::runtime::yield_now().await;
    cx.checkpoint()
}

fn parse_replica_index(replica_id: &ReplicaId, replica_count: usize) -> Result<usize> {
    let index = replica_id.as_str().parse::<usize>().map_err(|_| {
        Error::new(ErrorKind::InvalidInput).with_message(format!(
            "PBFT replica id {replica_id} must be a numeric index"
        ))
    })?;
    if index >= replica_count {
        return Err(Error::new(ErrorKind::InvalidInput).with_message(format!(
            "PBFT replica id {replica_id} is outside configured replica set size {replica_count}"
        )));
    }
    Ok(index)
}

/// High-level PBFT consensus interface.
pub struct PbftConsensus<T: PbftTransport> {
    node: PbftNode<T>,
}

impl<T: PbftTransport> PbftConsensus<T> {
    /// Create a new PBFT consensus instance.
    pub fn new(replica_id: ReplicaId, config: PbftConfig, transport: T) -> Result<Self> {
        let node = PbftNode::new(replica_id, config, transport)?;
        Ok(Self { node })
    }

    /// Submit a request for consensus.
    ///
    /// # Experimental stub
    ///
    /// This forwards the request to the local node and then returns a
    /// **placeholder** response (`view 0`, `sequence 0`, the fixed bytes
    /// `b"consensus result"`, timestamp `0`). It does not wait for the
    /// three-phase protocol to execute the request and does not return the
    /// replicated result. Treat it as a scaffold for the message loop, not
    /// as a working consensus API; the deprecation attribute exists so that
    /// callers cannot pick it up by accident. The item stays exported and
    /// functional under the 0.4.x compatibility rule.
    #[deprecated(
        since = "0.4.11",
        note = "experimental PBFT scaffold: returns a fixed placeholder response, not a replicated \
                consensus result"
    )]
    pub async fn submit(&self, cx: &Cx, request: ConsensusRequest) -> Result<ConsensusResponse> {
        self.node.submit_request(cx, request.clone()).await?;

        // For simplicity, return a dummy response
        // A real implementation would wait for execution and return the result
        Ok(ConsensusResponse {
            view: ViewNumber::new(0),
            sequence: SequenceNumber::new(0),
            result: Outcome::Ok(b"consensus result".to_vec()),
            replica_id: self.node.replica_id.clone(),
            timestamp: Time::from_millis(0),
        })
    }

    /// Run the consensus protocol message loop.
    ///
    /// A message that is refused does not end the loop, see
    /// [`PbftExecution::run`]. This returns when the transport is finished, when
    /// `cx` is cancelled, or when the history of this replica contradicts a
    /// checkpoint of `2f + 1` replicas.
    pub async fn run(&self, cx: &Cx) -> Result<()> {
        self.node.check_history()?;
        loop {
            let message = self.node.receive(cx).await?;
            if let Err(error) = self.node.process_message(cx, message).await {
                self.node.skip_message(cx, &error)?;
                pause(cx).await?;
            }
        }
    }

    /// Number of messages that [`Self::run`] skipped.
    pub fn rejected_messages(&self) -> u64 {
        self.node.rejected_messages()
    }
}

/// Deterministic application state applied to committed PBFT requests.
///
/// Implementations must be bounded, synchronous, and deterministic from the
/// request and their owned state. They must not perform I/O or re-enter the
/// execution driver. Return an application error as an [`Outcome::Err`]; a
/// panic poisons the driver so a possibly applied operation is never retried.
pub trait PbftStateMachine: Send {
    /// Apply one request, in the order established by the committed log.
    fn apply(&mut self, request: &ConsensusRequest) -> Outcome<Vec<u8>, String>;
}

impl<F> PbftStateMachine for F
where
    F: FnMut(&ConsensusRequest) -> Outcome<Vec<u8>, String> + Send,
{
    fn apply(&mut self, request: &ConsensusRequest) -> Outcome<Vec<u8>, String> {
        self(request)
    }
}

struct ApplicationState<S> {
    machine: S,
    last_applied: SequenceNumber,
    responses: HashMap<MessageDigest, ConsensusResponse>,
    identities: HashSet<MessageDigest>,
}

/// Application execution and real result retrieval for the experimental PBFT
/// protocol (normal case plus certificate-validated view changes and checkpoints).
///
/// Unlike the deprecated [`PbftConsensus::submit`], this driver only publishes
/// responses after a request has a local commit certificate and its application
/// has run. Supply the same deterministic [`PbftStateMachine`] on every replica,
/// then drive [`Self::process_message`] or [`Self::run`] in an owned task. A
/// successful [`Self::submit_request`] means admission/forwarding, not consensus;
/// inspect [`Self::committed_response`] for the actual application outcome.
///
/// Exact request replays return the original response without applying twice.
/// Reusing a client id and timestamp for different operation bytes produces an
/// application error without invoking the state machine. Receipts and replay
/// protection are process-local and retained for the driver's lifetime: there
/// is no durable recovery, checkpoint state transfer, or message authentication
/// here. The experimental fault-tolerance limitations of this module still apply.
pub struct PbftExecution<T: PbftTransport, S: PbftStateMachine> {
    node: PbftNode<T>,
    application: Mutex<ApplicationState<S>>,
    // Serialize proposal writers without holding a blocking mutex across
    // transport awaits. The reserved proposal itself survives cancellation.
    // Shared, because only an owned guard keeps the pump's future `Send`.
    proposals: Arc<crate::sync::Mutex<()>>,
}

impl<T: PbftTransport, S: PbftStateMachine> PbftExecution<T, S> {
    /// Construct an execution driver with an explicitly supplied application.
    ///
    /// This driver requires exactly `3f + 1` replicas: the legacy protocol's
    /// `2f + 1` quorum is not sufficient for arbitrary larger sets.
    pub fn new(
        replica_id: ReplicaId,
        config: PbftConfig,
        transport: T,
        machine: S,
    ) -> Result<Self> {
        Self::new_with_watermarks(
            replica_id,
            config,
            transport,
            machine,
            PbftWatermarkConfig::default(),
        )
    }

    /// Construct an execution driver with an explicit checkpoint and watermark
    /// policy.
    pub fn new_with_watermarks(
        replica_id: ReplicaId,
        config: PbftConfig,
        transport: T,
        machine: S,
        watermarks: PbftWatermarkConfig,
    ) -> Result<Self> {
        if config.max_batch_size == 0 {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT application execution requires a nonzero batch size"));
        }
        if config
            .fault_tolerance
            .checked_mul(3)
            .and_then(|replicas| replicas.checked_add(1))
            != Some(config.replica_count)
        {
            return Err(Error::new(ErrorKind::InvalidInput)
                .with_message("PBFT application execution requires exactly 3f + 1 replicas"));
        }
        let node = PbftNode::new_with_watermarks(replica_id, config, transport, watermarks)?;
        node.set_defer_log_pruning(true);
        Ok(Self {
            node,
            application: Mutex::new(ApplicationState {
                machine,
                last_applied: SequenceNumber::new(0),
                responses: HashMap::new(),
                identities: HashSet::new(),
            }),
            proposals: Arc::new(crate::sync::Mutex::new(())),
        })
    }

    pub(crate) fn set_transport_emits_primary_prepare(&self, enabled: bool) {
        self.node.set_transport_emits_primary_prepare(enabled);
    }

    /// Current installed view number.
    pub fn view(&self) -> ViewNumber {
        self.node.view()
    }

    /// Whether this replica is the primary for the current view.
    pub fn is_primary(&self) -> bool {
        self.node.is_primary()
    }

    /// Current `(low, high]` sequence watermarks.
    pub fn watermarks(&self) -> PbftWatermarks {
        self.node.watermarks()
    }

    /// Most recent stable checkpoint (`2f + 1` verified witnesses), if any.
    pub fn stable_checkpoint(&self) -> Option<StableCheckpoint> {
        self.node.stable_checkpoint()
    }

    /// Whether a view change is currently in progress.
    pub fn is_in_view_change(&self) -> bool {
        self.node.is_in_view_change()
    }

    /// Target view of the active view change, if any.
    pub fn target_view(&self) -> Option<ViewNumber> {
        self.node.target_view()
    }

    /// Number of consensus log entries currently retained in memory.
    pub fn log_len(&self) -> usize {
        self.node.log_len()
    }

    /// Committed batch digest recorded for `sequence`, if within retention.
    pub fn committed_digest(&self, sequence: SequenceNumber) -> Option<MessageDigest> {
        self.node.committed_digest(sequence)
    }

    /// Explicitly emit a [`PbftMessage::Checkpoint`] for `last_executed`.
    pub async fn emit_checkpoint(&self, cx: &Cx) -> Result<Option<PbftMessage>> {
        self.apply_ready(cx)?;
        self.node.emit_checkpoint(cx).await
    }

    /// Initiate a view change to the next view.
    pub async fn initiate_view_change(&self, cx: &Cx) -> Result<ViewNumber> {
        self.apply_ready(cx)?;
        let target = self.node.initiate_view_change(cx).await?;
        self.apply_ready(cx)?;
        Ok(target)
    }

    /// Initiate a view change targeting a specific strictly higher view.
    pub async fn initiate_view_change_to(
        &self,
        cx: &Cx,
        target_view: ViewNumber,
    ) -> Result<ViewNumber> {
        self.apply_ready(cx)?;
        let target = self.node.initiate_view_change_to(cx, target_view).await?;
        self.apply_ready(cx)?;
        Ok(target)
    }

    /// Highest sequence fully applied to this driver's application.
    ///
    /// This is distinct from the protocol's commit watermark. A poisoned
    /// application returns an error instead of pretending execution completed.
    pub fn last_applied(&self) -> Result<SequenceNumber> {
        Ok(self.lock_application()?.last_applied)
    }

    /// Look up a terminal result for this exact client request.
    ///
    /// `None` means no application result is available, never a fabricated
    /// success. Replays retain the original sequence, view, and timestamp.
    pub fn committed_response(
        &self,
        request: &ConsensusRequest,
    ) -> Result<Option<ConsensusResponse>> {
        let digest = MessageDigest::of(request)?;
        Ok(self.lock_application()?.responses.get(&digest).cloned())
    }

    /// Admit a request on the primary, or forward it to the current primary.
    ///
    /// The caller must also drive incoming messages. Cancellation or a transport
    /// error does not prove non-delivery; do not interpret it as a rollback of
    /// committed application effects. An exact replay can recover a retained
    /// response without executing the application a second time. On the
    /// primary, retrying an unfinished request retransmits its original
    /// proposal and sequence, including after cancellation or an ambiguous send.
    pub async fn submit_request(&self, cx: &Cx, request: ConsensusRequest) -> Result<()> {
        let turn = crate::sync::OwnedMutexGuard::lock(Arc::clone(&self.proposals), cx).await;
        let _proposal = turn.map_err(|error| {
            let kind = match error {
                crate::sync::LockError::Cancelled => ErrorKind::Cancelled,
                _ => ErrorKind::InvalidStateTransition,
            };
            Error::new(kind).with_message(format!("PBFT proposal admission failed: {error}"))
        })?;
        self.apply_ready(cx)?;
        if self.committed_response(&request)?.is_some() {
            return Ok(());
        }

        if self.node.is_in_view_change() {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("PBFT view change in progress; retry after new view installation"));
        }

        if self.node.is_primary() {
            let message = self.primary_proposal(cx, request)?;
            self.node.broadcast_preprepare(cx, message).await?;
        } else {
            let primary = {
                let state = self.node.state.lock().unwrap();
                ReplicaId::new(
                    state
                        .view
                        .primary(self.node.config.replica_count)
                        .to_string(),
                )
            };
            timeout(
                cx.now(),
                self.node.config.preprepare_timeout,
                self.node
                    .transport
                    .send_to_replica(&primary, PbftMessage::Request(request)),
            )
            .await
            .map_err(|_| Error::new(ErrorKind::DeadlineExceeded))??;
        }
        self.apply_ready(cx)
    }

    fn primary_proposal(&self, cx: &Cx, request: ConsensusRequest) -> Result<PbftMessage> {
        let (mut state, meta) = self.node.lock_both();
        if is_state_in_view_change(&state) {
            return Err(Error::new(ErrorKind::InvalidStateTransition)
                .with_message("PBFT view change in progress; cannot propose in abandoned view"));
        }
        // A failed send may already have reached peers. Never roll back or
        // reassign that sequence; retransmit the exact retained proposal.
        if let Some((sequence, entry)) = state
            .log
            .iter()
            .filter(|(sequence, entry)| {
                **sequence > state.last_executed
                    && entry.view == state.view
                    && entry.batch.requests.iter().any(|existing| {
                        existing.client_id == request.client_id
                            && existing.timestamp == request.timestamp
                            && existing.operation == request.operation
                    })
            })
            .min_by_key(|(sequence, _)| **sequence)
        {
            return Ok(PbftMessage::PrePrepare {
                view: entry.view,
                sequence: *sequence,
                digest: entry.digest.clone(),
                batch: entry.batch.clone(),
                replica_id: self.node.replica_id.clone(),
            });
        }

        let sequence = state.sequence;
        let high = meta.high_watermark();
        if sequence > high {
            return Err(
                Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT proposal sequence {sequence} exceeds high watermark {high}"
                )),
            );
        }
        let next = sequence.0.checked_add(1).ok_or_else(|| {
            Error::new(ErrorKind::InvalidStateTransition)
                .with_message("PBFT proposal sequence space is exhausted")
        })?;
        let view = state.view;
        let mut batch = ConsensusBatch::new(vec![request]);
        batch.timestamp = cx.now();
        let digest = MessageDigest::of(&batch)?;
        if state.log.contains_key(&sequence) {
            return Err(
                Error::new(ErrorKind::InvalidStateTransition).with_message(format!(
                    "PBFT proposal sequence {sequence} is already reserved"
                )),
            );
        }
        state.log.insert(
            sequence,
            LogEntry {
                batch: batch.clone(),
                digest: digest.clone(),
                view,
                preprepared: true,
                prepare_msgs: HashMap::new(),
                commit_msgs: HashMap::new(),
                result: None,
            },
        );
        state.sequence = SequenceNumber::new(next);
        Ok(PbftMessage::PrePrepare {
            view,
            sequence,
            digest,
            batch,
            replica_id: self.node.replica_id.clone(),
        })
    }

    /// Advance the protocol and apply every newly committed batch in order.
    pub async fn process_message(&self, cx: &Cx, message: PbftMessage) -> Result<()> {
        if let PbftMessage::Request(request) = message {
            return self.submit_request(cx, request).await;
        }
        self.node.process_message(cx, message).await?;
        self.apply_ready(cx)
    }

    /// Run the message pump in a caller-owned task.
    ///
    /// This does not spawn or detach any work. The transport is responsible for
    /// terminating its receive operation when its owning task is shutting down.
    ///
    /// A message that the transport or the protocol refuses is skipped, counted
    /// in [`Self::rejected_messages`] and traced: a group that is built to
    /// survive a faulty replica must not stop because that replica sends one bad
    /// message. The same holds for a broadcast that failed; it is not repeated.
    /// A request that a peer forwarded and that was refused is lost, and its
    /// client has to send it again. This returns when the transport is
    /// finished, `cx` is cancelled, the application has panicked, the committed
    /// log is damaged, or the history of this replica contradicts a checkpoint
    /// of `2f + 1` replicas.
    ///
    /// It never starts a view change. A caller that sees no progress has to call
    /// [`Self::initiate_view_change`].
    pub async fn run(&self, cx: &Cx) -> Result<()> {
        self.node.check_history()?;
        loop {
            let message = self.node.receive(cx).await?;
            if let Err(error) = self.process_message(cx, message).await {
                self.skip_message(cx, &error)?;
                pause(cx).await?;
            }
        }
    }

    /// [`PbftNode::skip_message`], and an end for a pump whose application has
    /// panicked or whose committed log is damaged: both fail here again.
    pub(crate) fn skip_message(&self, cx: &Cx, error: &Error) -> Result<()> {
        self.node.skip_message(cx, error)?;
        self.apply_ready(cx)
    }

    /// Number of messages that [`Self::run`] skipped, see
    /// [`PbftNode::rejected_messages`].
    pub fn rejected_messages(&self) -> u64 {
        self.node.rejected_messages()
    }

    fn lock_application(&self) -> Result<std::sync::MutexGuard<'_, ApplicationState<S>>> {
        self.application.lock().map_err(|_| {
            Error::new(ErrorKind::InvalidStateTransition).with_message(
                "PBFT application panicked; refusing to retry possibly applied operations",
            )
        })
    }

    fn apply_ready(&self, cx: &Cx) -> Result<()> {
        // There are no awaits while the application is locked. Serializing
        // application access also makes concurrent message deliveries apply a
        // committed prefix exactly once, rather than racing on a cloned batch.
        let mut application = self.lock_application()?;
        let mut highest_applied = application.last_applied;
        loop {
            let sequence = application.last_applied.next();
            let (view, batch) = {
                let state = self.node.state.lock().unwrap();
                if sequence > state.last_executed {
                    break;
                }
                let entry = state.log.get(&sequence).ok_or_else(|| {
                    Error::new(ErrorKind::InvalidStateTransition)
                        .with_message(format!("PBFT committed log is missing {sequence}"))
                })?;
                if entry.result.is_none() {
                    return Err(Error::new(ErrorKind::InvalidStateTransition)
                        .with_message(format!("PBFT committed log is incomplete at {sequence}")));
                }
                (entry.view, entry.batch.clone())
            };

            for request in &batch.requests {
                let digest = MessageDigest::of(request)?;
                let identity = MessageDigest::of(&(&request.client_id, request.timestamp))?;
                let ApplicationState {
                    machine,
                    responses,
                    identities,
                    ..
                } = &mut *application;
                let std::collections::hash_map::Entry::Vacant(slot) = responses.entry(digest)
                else {
                    continue;
                };
                let result = if identities.insert(identity) {
                    machine.apply(request)
                } else {
                    Outcome::Err(
                        "PBFT client id and timestamp were reused for a different operation"
                            .to_owned(),
                    )
                };
                slot.insert(ConsensusResponse {
                    view,
                    sequence,
                    result,
                    replica_id: self.node.replica_id.clone(),
                    timestamp: cx.now(),
                });
            }
            application.last_applied = sequence;
            highest_applied = sequence;
        }
        drop(application);
        if highest_applied > SequenceNumber::new(0) {
            self.node.advance_applied_watermark(highest_applied);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "pbft_progress_tests_inline_tests.rs"]
mod progress_tests;
