//! Permanent admission fences for explicit application continuations.
//!
//! Reuses the authenticated remote journal and its drained execution owner. This
//! is a local authority, not a remote envelope, lease, consensus protocol, or
//! proof that the source execution stopped. Bead: asupersync-bi2462.49.

use super::{
    ContinuationError, PreparedContinuation, RestorableWorkload, SnapshotIdentity, descriptor,
};
use crate::cx::{ChildRegionSpec, Cx};
use crate::distributed::membership::durable::PersistentMembershipController;
use crate::distributed::membership::owned::{
    MembershipWorkError, MembershipWorkReport, OwnedMembershipController,
};
use crate::distributed::{HasSchema, SchemaDescriptor};
use crate::remote::durable::{
    DurableRemoteComputation, DurableRemoteError, DurableRemoteJournal, DurableRemoteJournalStatus,
    DurableRemoteLimits, DurableRemotePendingCursor, DurableRemotePendingPage,
    DurableRemoteRecoveryReport,
};
use crate::remote::{IdempotencyKey, NodeId, RemoteOutcome};
use crate::security::AuthKey;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

const COMPUTATION: &str = "asupersync.continuation-fence.v1";
const LOCAL_PEER: &str = "continuation-local-authority";
const WORKLOAD_DOMAIN: &[u8] = b"asupersync.continuation-fence.workload.v1";
const CLAIM_DOMAIN: &[u8] = b"asupersync.continuation-fence.claim.v1";
const RECEIPT: &[u8; 8] = b"ASUPCFN\x01";
const INPUT_BYTES: usize = 64;
const OUTCOME_BYTES: usize = 128;

struct ClaimSchema;
struct ReceiptSchema;

impl HasSchema for ClaimSchema {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("asupersync.continuation-fence.claim.v1")
    }
}

impl HasSchema for ReceiptSchema {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("asupersync.continuation-fence.receipt.v1")
    }
}

/// Finite lifetime storage and concurrent work for one continuation authority.
///
/// Completed claims consume capacity permanently, including after restart.
/// Saturation refuses new identities before executing a workload. Exact saved
/// receipts remain replayable. Changing storage bounds on reopen is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FencedContinuationLimits {
    /// Total distinct source snapshots, both pending and terminal; must be positive.
    pub max_claims: usize,
    /// Complete existing journal including its authenticated header and records.
    pub max_journal_bytes: u64,
    /// Active calls, mutation waiters and queued/running jobs together; positive.
    /// This runtime limit may change on reopen without changing journal identity.
    pub max_in_flight: usize,
}

impl FencedContinuationLimits {
    fn journal(self) -> Result<DurableRemoteLimits, DurableRemoteError> {
        if self.max_claims == 0 || self.max_in_flight == 0 {
            return Err(DurableRemoteError::Configuration);
        }
        let max_retained_bytes = self
            .max_claims
            .checked_mul(OUTCOME_BYTES)
            .ok_or(DurableRemoteError::Limit)?;
        Ok(DurableRemoteLimits {
            max_entries: self.max_claims,
            max_peer_entries: self.max_claims,
            max_input_bytes: INPUT_BYTES,
            max_outcome_bytes: OUTCOME_BYTES,
            max_retained_bytes,
            max_journal_bytes: self.max_journal_bytes,
            // All operations use the private logical time 0. Positive expiry 1
            // is therefore NEVER reached. No wall clock, TTL or membership
            // deadline is read or changed by this retention policy.
            retention_ms: 1,
        })
    }
}

/// Durable admission or receipt failure, separate from the actual work report.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FencedContinuationError {
    /// The explicitly provisioned workload descriptor was refused.
    #[error(transparent)]
    Workload(#[from] ContinuationError),
    /// Storage, identity, capacity, cancellation, or an uncertain claim refused.
    /// `InDoubt` never permits automatic execution of the original factory.
    #[error(transparent)]
    Durable(#[from] DurableRemoteError),
    /// The work report did not establish that its admitted child reached Closed.
    /// The synced claim remains in doubt, even if its body returned a value.
    #[error("continuation child drain was not established; claim remains in doubt")]
    DrainUnproven,
    /// A terminal record is not a receipt produced by this authority version.
    #[error("invalid fenced continuation receipt")]
    Receipt,
}

/// Structural result retained without application output or runtime capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencedContinuationCompletion {
    /// Body returned, child/cleanup succeeded and checked membership commit won.
    /// Application errors encoded in the body's output are not interpreted.
    Committed,
    /// The child reached Closed, but its body, cleanup or membership commit failed.
    /// Effects may have occurred; this is not a rollback receipt.
    NotCommitted,
    /// The membership runner refused before obtaining its child region.
    /// No factory ran, but this identity is still permanently consumed.
    AdmissionRefused,
}

/// A synced receipt bound to the exact prepared source and canonical state digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FencedContinuationReceipt {
    /// Generation-safe source provenance; never a destination runtime identity.
    pub source: SnapshotIdentity,
    /// Exact canonical state digest admitted with this source.
    pub state_digest: [u8; 32],
    /// Structural completion, separately interpreted from application output.
    pub completion: FencedContinuationCompletion,
}

/// Preserve executed work even if its terminal receipt could not be persisted.
///
/// `attempt` is absent for an exact replay or a refusal before the membership
/// runner. Replays return only the saved receipt and never manufacture the
/// original typed output. A present attempt with an erroneous `receipt` may have
/// performed effects; the durable reservation fences repetition. A receipt is
/// not proof that another authority or the original source is quiescent.
pub struct FencedContinuationReport<T> {
    /// The exact membership runner result, including independent task/close/lease
    /// evidence. Application errors inside `T` remain application-level outcomes.
    pub attempt: Option<Result<MembershipWorkReport<T>, MembershipWorkError>>,
    /// Success only after the terminal record has synced, or exact durable replay.
    pub receipt: Result<FencedContinuationReceipt, FencedContinuationError>,
}

impl<T> fmt::Debug for FencedContinuationReport<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FencedContinuationReport")
            .field("attempt", &self.attempt)
            .field("receipt", &self.receipt)
            .finish()
    }
}

impl<T> FencedContinuationReport<T> {
    /// An existing saved terminal was returned without invoking the workload.
    #[must_use]
    pub fn is_replay(&self) -> bool {
        self.attempt.is_none() && self.receipt.is_ok()
    }
}

/// One explicitly provisioned, restart-persistent continuation admission authority.
///
/// All clones share the same exclusively locked authenticated journal. A synced
/// reservation precedes the membership runner and workload factory. Repeated or
/// concurrent preparation of the same snapshot cannot run a second factory
/// through this authority. A crashed, abandoned or ambiguously completed attempt
/// remains `InDoubt` after reopen. It is never retried automatically.
/// [`Self::reconcile`] can persist only an independently established structural
/// completion; [`Self::recover_tail`] repairs an incomplete authenticated journal
/// without resolving any uncertain work or releasing its admission fence.
///
/// Terminal tombstones NEVER expire. The journal uses its existing format and a
/// private fixed logical clock; callers cannot advance that clock, release a
/// claim or rotate away its evidence through this API. Claim count, retained
/// receipt bytes, file size and in-flight work are finite; exhaustion refuses new
/// work. The fixed journal clock does not affect real membership lease deadlines.
///
/// The caller MUST independently stop or fence the original source before
/// externally effectful resumption. This authority only prevents duplicate
/// admission through this same journal; a second independently provisioned
/// journal does not share its fence. It provides no distributed election,
/// external rollback, exactly-once effect transaction or original-process kill.
/// The caller owns the file's access policy and durable directory linkage.
/// Replacing it with an older authenticated copy requires an independently
/// retained head to detect, as with the underlying journal.
pub struct FencedContinuationAuthority<W: RestorableWorkload> {
    journal: Arc<DurableRemoteComputation>,
    _workload: PhantomData<fn() -> W>,
}

impl<W: RestorableWorkload> Clone for FencedContinuationAuthority<W> {
    fn clone(&self) -> Self {
        Self {
            journal: Arc::clone(&self.journal),
            _workload: PhantomData,
        }
    }
}

impl<W: RestorableWorkload> fmt::Debug for FencedContinuationAuthority<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FencedContinuationAuthority")
            .field("workload", &W::NAME)
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

fn version<W: RestorableWorkload>() -> Result<[u8; 32], ContinuationError> {
    descriptor::<W>()?;
    let mut digest = Sha256::new();
    digest.update(WORKLOAD_DOMAIN);
    let name_bytes = u32::try_from(W::NAME.len()).map_err(|_| ContinuationError::Workload)?;
    digest.update(name_bytes.to_le_bytes());
    digest.update(W::NAME.as_bytes());
    digest.update(W::REVISION.to_le_bytes());
    digest.update(W::STATE_SCHEMA);
    Ok(digest.finalize().into())
}

fn request(source: SnapshotIdentity, state_digest: [u8; 32]) -> (IdempotencyKey, Vec<u8>) {
    let mut input = Vec::with_capacity(INPUT_BYTES);
    input.extend_from_slice(&source.region_id.as_u64().to_le_bytes());
    input.extend_from_slice(&source.origin_id.to_le_bytes());
    input.extend_from_slice(&source.epoch.to_le_bytes());
    input.extend_from_slice(&source.sequence.to_le_bytes());
    let mut digest = Sha256::new();
    digest.update(CLAIM_DOMAIN);
    digest.update(&input);
    let digest: [u8; 32] = digest.finalize().into();
    let key = IdempotencyKey::from_raw(u128::from_le_bytes(
        digest[..16].try_into().expect("fixed SHA-256 prefix"),
    ));
    // The key deliberately excludes state bytes. A second digest under one
    // source identity conflicts instead of acquiring another permission.
    input.extend_from_slice(&state_digest);
    (key, input)
}

fn encode(completion: FencedContinuationCompletion) -> RemoteOutcome {
    let mut bytes = RECEIPT.to_vec();
    bytes.push(match completion {
        FencedContinuationCompletion::Committed => 0,
        FencedContinuationCompletion::NotCommitted => 1,
        FencedContinuationCompletion::AdmissionRefused => 2,
    });
    RemoteOutcome::Success(bytes)
}

fn decode(outcome: RemoteOutcome) -> Result<FencedContinuationCompletion, FencedContinuationError> {
    let RemoteOutcome::Success(bytes) = outcome else {
        return Err(FencedContinuationError::Receipt);
    };
    if bytes.len() != RECEIPT.len() + 1 || !bytes.starts_with(RECEIPT) {
        return Err(FencedContinuationError::Receipt);
    }
    match bytes[RECEIPT.len()] {
        0 => Ok(FencedContinuationCompletion::Committed),
        1 => Ok(FencedContinuationCompletion::NotCommitted),
        2 => Ok(FencedContinuationCompletion::AdmissionRefused),
        _ => Err(FencedContinuationError::Receipt),
    }
}

impl<W: RestorableWorkload> FencedContinuationAuthority<W> {
    /// Create and sync the existing journal format in an empty supplied file.
    ///
    /// This performs synchronous I/O. Provision before serving work or on an
    /// explicitly owned blocking worker. Durably publish the file's directory
    /// entry before exposing this authority; no path is opened or deleted here.
    pub fn create(
        file: File,
        journal_key: AuthKey,
        limits: FencedContinuationLimits,
    ) -> Result<Self, FencedContinuationError> {
        let journal = DurableRemoteJournal::create::<ClaimSchema, ReceiptSchema>(
            file,
            COMPUTATION,
            version::<W>()?,
            journal_key,
            limits.journal()?,
        )?;
        Ok(Self::from_journal(journal, limits.max_in_flight))
    }

    /// Authenticate and reopen exactly this workload's permanent claims.
    ///
    /// No factory or application decoder runs. Pending reservations remain in
    /// doubt, including an interrupted first execution. Existing file-lock,
    /// tampering, incomplete-tail and byte-limit rules are unchanged. A partial
    /// tail may replay prior terminals but cannot admit new work.
    pub fn open(
        file: File,
        journal_key: AuthKey,
        limits: FencedContinuationLimits,
    ) -> Result<Self, FencedContinuationError> {
        let journal = DurableRemoteJournal::open::<ClaimSchema, ReceiptSchema>(
            file,
            COMPUTATION,
            version::<W>()?,
            journal_key,
            limits.journal()?,
        )?;
        Ok(Self::from_journal(journal, limits.max_in_flight))
    }

    fn from_journal(journal: DurableRemoteJournal, max_in_flight: usize) -> Self {
        let owner = DurableRemoteComputation::new(journal, || 0).with_concurrency_limit(
            NonZeroUsize::new(max_in_flight).expect("validated positive invocation limit"),
        );
        Self {
            journal: Arc::new(owner),
            _workload: PhantomData,
        }
    }

    /// A workload, mutation waiter or queued/running journal job still owns a slot.
    #[must_use]
    pub fn in_flight(&self) -> bool {
        self.journal.in_flight()
    }

    /// Nonblocking append posture; `None` while any call or job owns the journal.
    #[must_use]
    pub fn journal_status(&self) -> Option<DurableRemoteJournalStatus> {
        self.journal.journal_status()
    }

    /// Bounded discovery of unresolved claims without executing or expiring any.
    ///
    /// The existing journal cursor and scan limits apply. `Busy` means an active
    /// call or job owns this authority. Metadata never proves an external effect
    /// stopped and grants no permission to retry. Claims remain fenced.
    pub fn pending_page(
        &self,
        cursor: Option<&DurableRemotePendingCursor>,
        scan_limit: usize,
    ) -> Result<DurableRemotePendingPage, DurableRemoteError> {
        self.journal.pending_page(cursor, scan_limit)
    }

    /// Persist an independently established completion of an existing claim.
    ///
    /// This is an explicit local operator capability, never automatic recovery
    /// or permission to rerun a workload. The source identity and exact canonical
    /// state digest must match an authenticated reservation in this workload's
    /// journal BEFORE `resolve` runs. Obtain them from trusted application
    /// records; a pending scan exposes only a digest of the whole claim input.
    /// Missing, conflicting or actively owned claims refuse without a callback.
    /// A saved terminal replays its original receipt without calling `resolve`.
    /// No application state decoder, membership admission or factory is invoked.
    ///
    /// Before returning `Some(completion)`, independently fence or drain the
    /// original continuation and establish ALL conditions of that exact
    /// [`FencedContinuationCompletion`] variant. For example, retain the actual
    /// membership report when the attempt completed but its terminal write
    /// failed. `Committed` requires its original checked membership commit and
    /// successful child/cleanup; `NotCommitted` still requires established child
    /// closure. `AdmissionRefused` requires refusal before child admission.
    /// Process death, lease expiry, a known external effect or a rollback alone
    /// does not establish these structural outcomes. Return `None` when the
    /// original completion remains unknown; the permanent claim stays in doubt.
    /// The caller-supplied resolver is trusted evidence, not verification by
    /// this adapter or proof that the source process has stopped.
    ///
    /// Reconciliation exclusively owns all invocation slots and the journal,
    /// including while awaiting the resolver. It starts no detached task. The
    /// resolver must bound its own work, cooperate with the supplied context,
    /// and release any resources on drop. Panic, abandonment, unknown evidence
    /// or cancellation observed before terminal-job admission leaves the fence
    /// intact. After the blocking pool claims a terminal write, persistence is
    /// a drained commit boundary that may succeed despite later cancellation.
    /// Success means the receipt synced; it never recreates an application output.
    /// Reconciliation does not free capacity, expire a tombstone, advance the
    /// private journal clock, or grant authority in another journal.
    pub async fn reconcile<F, Fut>(
        &self,
        cx: &Cx,
        source: SnapshotIdentity,
        state_digest: [u8; 32],
        resolve: F,
    ) -> Result<FencedContinuationReceipt, FencedContinuationError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Option<FencedContinuationCompletion>> + Send + 'static,
    {
        let (key, input) = request(source, state_digest);
        let outcome = self
            .journal
            .reconcile_local(cx, NodeId::new(LOCAL_PEER), key, input, move |cx| async move {
                let completion = resolve(cx.clone()).await;
                // A resolver may observe cancellation and still return a
                // value. It is not an established terminal publication yet.
                if cx.checkpoint().is_err() {
                    return Err(DurableRemoteError::Unavailable);
                }
                Ok(completion.map(encode))
            })
            .await?;
        Ok(FencedContinuationReceipt {
            source,
            state_digest,
            completion: decode(outcome)?,
        })
    }

    /// Restore append access after reopening an authenticated incomplete tail.
    ///
    /// Reuses [`DurableRemoteJournal::recover_tail`] and its bounded copy,
    /// re-authentication, exclusive file locks and drained blocking worker. The
    /// authority must be `ReadOnlyTail`; a poisoned owner must first be dropped
    /// and reopened, and a complete corrupt record is never repaired this way.
    /// All pending claims and permanent terminal tombstones survive unchanged.
    /// No resolver, workload, journal clock sample, expiry or new claim is executed.
    ///
    /// Supply a distinct empty regular read/write file. After it is completely
    /// authenticated and synced, `publish` must atomically replace the journal's
    /// authoritative path and sync the directory linkage before returning.
    /// Both files stay exclusively locked through publication. The adapter
    /// acquires no path authority and never truncates or deletes a file itself.
    /// Preparation failure leaves the source untouched. Publication failure or
    /// panic poisons the owner because the path may already have changed;
    /// reopen the authoritative path before further recovery.
    ///
    /// Active invocations, resolvers or queued/running disk jobs refuse `Busy`.
    /// Cancellation before the worker claims recovery leaves both files
    /// unchanged. Once claimed, dropping or cancelling the waiter cannot release
    /// its journal/file ownership until the actual publication worker retires.
    /// A successful publication survives late cancellation. This repairs only
    /// storage: unresolved effects still require independent evidence through
    /// [`Self::reconcile`], and recovery grants no execution permission for them.
    pub async fn recover_tail<P>(
        &self,
        cx: &Cx,
        replacement: File,
        publish: P,
    ) -> Result<DurableRemoteRecoveryReport, FencedContinuationError>
    where
        P: FnOnce() -> io::Result<()> + Send + 'static,
    {
        Ok(self.journal.recover_tail(cx, replacement, publish).await?)
    }

    async fn run<F, Fut>(
        &self,
        cx: &Cx,
        prepared: PreparedContinuation<W>,
        execute: F,
    ) -> FencedContinuationReport<W::Output>
    where
        F: FnOnce(Cx, PreparedContinuation<W>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<MembershipWorkReport<W::Output>, MembershipWorkError>>
            + Send
            + 'static,
    {
        let source = prepared.source();
        let state_digest = prepared.state_digest();
        let (key, input) = request(source, state_digest);
        let observed = Arc::new(Mutex::new(None));
        let retained = Arc::clone(&observed);
        let result = self
            .journal
            .call_local(cx, NodeId::new(LOCAL_PEER), key, input, move |cx| async move {
                let attempt = execute(cx, prepared).await;
                let completion = match &attempt {
                    Ok(report) if report.close.is_err() => None,
                    Ok(report) if report.is_success() => {
                        Some(FencedContinuationCompletion::Committed)
                    }
                    Ok(_) => Some(FencedContinuationCompletion::NotCommitted),
                    Err(_) => Some(FencedContinuationCompletion::AdmissionRefused),
                };
                *retained.lock() = Some(attempt);
                completion
                    .map(encode)
                    .ok_or(DurableRemoteError::Unavailable)
            })
            .await;
        let attempt = observed.lock().take();
        let receipt = if attempt
            .as_ref()
            .is_some_and(|attempt| matches!(attempt, Ok(report) if report.close.is_err()))
        {
            Err(FencedContinuationError::DrainUnproven)
        } else {
            result
                .map_err(FencedContinuationError::Durable)
                .and_then(decode)
                .map(|completion| FencedContinuationReceipt {
                    source,
                    state_digest,
                    completion,
                })
        };
        FencedContinuationReport { attempt, receipt }
    }
}

impl<W: RestorableWorkload> PreparedContinuation<W> {
    /// Resume through a permanent shared claim and ordinary membership ownership.
    ///
    /// The source must already be independently stopped or fenced. The durable
    /// authority reserves this source identity before obtaining the destination
    /// child or calling `resume`. A different state digest under the same source
    /// conflicts; an exact terminal replays without a factory. Failure to obtain
    /// destination membership consumes the claim with an `AdmissionRefused`
    /// receipt if that terminal can be synced. No implicit retry occurs.
    ///
    /// Membership duration begins at its normal admission boundary; journal I/O
    /// does not change or extend a previously started lease. Caller cancellation
    /// is checked by the existing journal and membership owners. Drop after a
    /// synced reservation leaves it in doubt unless a terminal already synced.
    /// Continue polling to drain the child and disk jobs and retain their result.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_fenced(
        self,
        authority: &FencedContinuationAuthority<W>,
        owner: &OwnedMembershipController,
        cx: &Cx,
        node: &NodeId,
        incarnation: u64,
        duration: Duration,
        spec: ChildRegionSpec,
    ) -> FencedContinuationReport<W::Output> {
        let owner = owner.clone();
        let node = node.clone();
        authority
            .run(cx, self, move |cx, prepared| async move {
                prepared
                    .run(&owner, &cx, &node, incarnation, duration, spec)
                    .await
            })
            .await
    }

    /// The same permanent claim with restart-persistent membership authorization.
    ///
    /// The membership controller is explicitly shared so admitted work retains
    /// it through drain. Persistent membership alone does not fence continuation
    /// effects; the separate authority owns that claim. All original-source,
    /// replay, cancellation and uncertain-result rules are those of `run_fenced`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_persistent_fenced(
        self,
        authority: &FencedContinuationAuthority<W>,
        owner: &Arc<PersistentMembershipController>,
        cx: &Cx,
        node: &NodeId,
        incarnation: u64,
        duration: Duration,
        spec: ChildRegionSpec,
    ) -> FencedContinuationReport<W::Output> {
        let owner = Arc::clone(owner);
        let node = node.clone();
        authority
            .run(cx, self, move |cx, prepared| async move {
                prepared
                    .run_persistent(&owner, &cx, &node, incarnation, duration, spec)
                    .await
            })
            .await
    }
}

#[cfg(test)]
mod tests;
