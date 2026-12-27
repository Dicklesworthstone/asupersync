//! Explicit, caller-owned execution over a durable idempotency journal.

use super::{
    DurableRemoteAdmission, DurableRemoteCompactionReport, DurableRemoteError,
    DurableRemoteJournal, DurableRemoteJournalStatus, DurableRemoteLimits,
    DurableRemotePendingCursor, DurableRemotePendingPage, DurableRemoteReconciliation,
    DurableRemoteRecoveryReport,
};
use crate::cx::Cx;
use crate::distributed::{ComputationRegistryFingerprint, ComputationSchemaRegistry, HasSchema};
use crate::remote::{
    IdempotencyKey, NodeId, RemoteComputationInvocation, RemoteComputationRegistry, RemoteError,
    RemoteOutcome,
};
use crate::runtime::JoinError;
use crate::runtime::spawn_blocking::DrainedBlockingHandle;
use crate::sync::semaphore::OwnedAcquireFuture;
use crate::sync::{OwnedSemaphorePermit, Semaphore};
use parking_lot::Mutex;
use std::fmt;
use std::fs::File;
use std::future::{Future, poll_fn};
use std::io;
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

/// Opt-in restart-durable execution for one named computation and application version.
///
/// Construct this from an authenticated, exclusively owned journal before
/// exposing the service. The caller supplies a trusted clock in milliseconds
/// from a consistent epoch across restarts; never use a peer timestamp or a new
/// runtime's relative clock. A backward clock refuses work. Wall-clock jumps
/// forward can expire completed results, so the clock's trust and continuity
/// are part of the application's retention policy.
///
/// By default, exactly one invocation owns this journal at a time, across all
/// registrations and clones. Additional calls refuse `Busy` without a hidden
/// waiter queue. [`Self::with_concurrency_limit`] explicitly permits independent
/// handlers to overlap while serializing journal mutations on blocking workers.
/// In the default mode, the owner retains the journal through the reservation
/// write, application future, terminal write, and queued/running job retirement.
/// All disk work uses the context's drained blocking pool, outside the slot
/// mutex. A non-preemptible filesystem operation can delay region drain.
///
/// A synced reservation precedes application execution. A synced terminal
/// result precedes a successful return, and retries replay that result during
/// its retention window. Dropping, panicking, or failing to persist after a
/// reservation leaves an **in-doubt fence**, including after restart. Such a
/// fence never expires automatically: arbitrary application side effects cannot
/// be committed atomically with this journal. Reconcile them at the application
/// boundary; do not change the key to turn uncertainty into an automatic retry.
/// [`Self::reconcile`] can persist a result independently established by an
/// application after fencing the original external operation. It never executes
/// the original handler or treats an unknown effect as a successful rollback.
/// This adapter does not restore futures or promise cross-system exactly-once
/// effects. Existing remote clients retain their conservative retry policy.
pub struct DurableRemoteComputation {
    journal: Mutex<Option<DurableRemoteJournal>>,
    computation: String,
    schema: ComputationRegistryFingerprint,
    limits: DurableRemoteLimits,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    concurrency: Option<ConcurrentCalls>,
}

struct ConcurrentCalls {
    capacity: Arc<Semaphore>,
    mutation: Arc<Semaphore>,
    limit: usize,
}

// The durable runner owns request bytes without copying them. Network callers
// retain their authenticated invocation; trusted local compositions supply an
// explicitly separate identity without manufacturing an authenticated session.
trait JournalRequest: Send + 'static {
    fn computation(&self) -> Option<&str>;
    fn peer(&self) -> &NodeId;
    fn key(&self) -> IdempotencyKey;
    fn input(&self) -> &[u8];
}

impl JournalRequest for RemoteComputationInvocation {
    fn computation(&self) -> Option<&str> {
        Some(self.request().computation.as_str())
    }

    fn peer(&self) -> &NodeId {
        self.peer_node()
    }

    fn key(&self) -> IdempotencyKey {
        self.request().idempotency_key
    }

    fn input(&self) -> &[u8] {
        self.request().input.data()
    }
}

#[cfg(feature = "tls")]
struct LocalJournalRequest {
    peer: NodeId,
    key: IdempotencyKey,
    input: Vec<u8>,
}

#[cfg(feature = "tls")]
impl JournalRequest for LocalJournalRequest {
    fn computation(&self) -> Option<&str> {
        None
    }

    fn peer(&self) -> &NodeId {
        &self.peer
    }

    fn key(&self) -> IdempotencyKey {
        self.key
    }

    fn input(&self) -> &[u8] {
        &self.input
    }
}

impl fmt::Debug for DurableRemoteComputation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableRemoteComputation")
            .field("computation", &self.computation)
            .field("in_flight", &self.in_flight())
            .finish_non_exhaustive()
    }
}

impl DurableRemoteComputation {
    /// Own an already created or reopened journal and an explicit trusted clock.
    ///
    /// This performs no I/O, spawns no task, and acquires no ambient authority.
    /// The journal's application version and schemas must describe the handler
    /// that will be registered, including changes in effect semantics that keep
    /// the same input/output shape.
    pub fn new(
        journal: DurableRemoteJournal,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            computation: journal.computation().to_owned(),
            schema: journal.schema_fingerprint(),
            limits: journal.limits(),
            journal: Mutex::new(Some(journal)),
            clock: Arc::new(clock),
            concurrency: None,
        }
    }

    /// Permit a bounded number of concurrent invocations before sharing this owner.
    ///
    /// The default constructed by [`Self::new`] remains serialized. This opt-in
    /// limit counts handlers, replays, journal waiters and queued/running disk
    /// jobs together. Excess calls refuse `Busy` before reserving or running a
    /// handler. Admitted calls await the journal's single mutation permit without
    /// occupying a blocking worker, so a one-thread blocking pool remains usable.
    ///
    /// Only application futures overlap: reservation, completion and clock
    /// sampling remain serialized, with the same sync-before-execute and
    /// sync-before-return boundaries. A duplicate pending key remains `InDoubt`;
    /// it never starts a second handler. Cancellation while waiting to persist a
    /// completed handler can leave its reservation in doubt.
    ///
    /// Reconciliation, compaction and tail recovery still require exclusive
    /// ownership of every invocation slot and refuse `Busy` while any call or
    /// disk job remains live. This allocates two semaphores but performs no I/O.
    #[must_use]
    pub fn with_concurrency_limit(mut self, max_in_flight: NonZeroUsize) -> Self {
        let limit = max_in_flight.get();
        self.concurrency = Some(ConcurrentCalls {
            capacity: Arc::new(Semaphore::new(limit)),
            mutation: Arc::new(Semaphore::new(1)),
            limit,
        });
        self
    }

    /// Whether an invocation or a queued/running disk job owns the journal.
    #[must_use]
    pub fn in_flight(&self) -> bool {
        self.concurrent_calls_in_flight()
            || self.journal.try_lock().is_none_or(|slot| slot.is_none())
    }

    fn concurrent_calls_in_flight(&self) -> bool {
        self.concurrency
            .as_ref()
            .is_some_and(|calls| calls.capacity.available_permits() != calls.limit)
    }

    /// Append posture without waiting behind an invocation or doing disk I/O.
    /// `None` means the journal currently has an invocation owner.
    #[must_use]
    pub fn journal_status(&self) -> Option<DurableRemoteJournalStatus> {
        if self.concurrent_calls_in_flight() {
            return None;
        }
        self.journal
            .try_lock()
            .and_then(|slot| slot.as_ref().map(DurableRemoteJournal::status))
    }

    /// Discover unresolved requests through a bounded, nonblocking recovery scan.
    ///
    /// Uses [`DurableRemoteJournal::pending_page`] and its snapshot cursor and
    /// scan-limit rules. It reserves the same exclusive ownership as maintenance,
    /// including every invocation slot in concurrent mode. Active handlers,
    /// mutation waiters, queued/running disk jobs, and a contended slot return
    /// `Busy`; this method never waits on them or occupies a blocking worker.
    ///
    /// No file I/O, clock callback, handler, expiry or reconciliation occurs.
    /// Returned metadata is not proof that an external effect stopped. Retrieve
    /// the original input from trusted application state, fence the effect and
    /// establish its outcome before [`Self::reconcile`]. After reconciliation,
    /// restart discovery without a cursor because the snapshot has changed.
    pub fn pending_page(
        self: &Arc<Self>,
        cursor: Option<&DurableRemotePendingCursor>,
        scan_limit: usize,
    ) -> Result<DurableRemotePendingPage, DurableRemoteError> {
        let mut owner = self.take_journal()?;
        owner.journal_mut().pending_page(cursor, scan_limit)
    }

    // Check the independently provisioned name as well as the wrapped schemas
    // before a composing registration can mutate its registry.
    pub(crate) fn validate_registration<I: HasSchema, O: HasSchema>(
        &self,
        computation: &str,
    ) -> Result<(), DurableRemoteError> {
        if computation != self.computation {
            return Err(DurableRemoteError::Configuration);
        }
        let mut schemas = ComputationSchemaRegistry::new();
        schemas
            .register_typed::<I, O>(computation)
            .map_err(|_| DurableRemoteError::Configuration)?;
        if schemas.fingerprint() != self.schema {
            return Err(DurableRemoteError::Configuration);
        }
        Ok(())
    }

    /// Register this computation through the existing schema and peer-admission APIs.
    ///
    /// Input/output schemas must match the journal's independently provisioned
    /// identity. The handler explicitly returns a terminal [`RemoteOutcome`].
    /// Any persistence/admission error becomes the existing remote execution
    /// failure; it is not a successful outcome or evidence of rollback. V1--V3
    /// wire formats and framework idempotency remain unchanged. A wire response
    /// does not attest which storage backend the operator configured.
    pub fn register<I, O, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        handler: F,
    ) -> Result<(), DurableRemoteError>
    where
        I: HasSchema,
        O: HasSchema,
        F: Fn(Cx, RemoteComputationInvocation) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RemoteOutcome> + Send + 'static,
    {
        self.validate_registration::<I, O>(&self.computation)?;
        let owner = Arc::clone(self);
        let handler = Arc::new(handler);
        registry
            .register::<I, O, _, _>(self.computation.clone(), move |cx, invocation| {
                let owner = Arc::clone(&owner);
                let handler = Arc::clone(&handler);
                async move {
                    owner
                        .call(&cx, invocation, move |cx, invocation| {
                            handler(cx, invocation)
                        })
                        .await
                        .map_err(|error| RemoteError::TransportError(error.to_string()))
                }
            })
            .map_err(|_| DurableRemoteError::Configuration)
    }

    /// Execute or replay one invocation already admitted by the remote registry.
    ///
    /// This is the same path used by [`Self::register`], exposed for applications
    /// that compose their own registered handler. The invocation's authenticated
    /// peer, key, and input determine replay; caller-supplied origin metadata,
    /// task IDs, budgets and leases cannot change the durable identity.
    ///
    /// The application future is awaited inline, never detached. Cancellation
    /// before a queued reservation starts performs no journal write. Once its
    /// reservation is synced, cancellation or handler drop can leave an in-doubt
    /// fence even if the handler had not yet performed an effect. Failure to
    /// admit or finish a terminal write likewise does not authorize re-execution.
    pub async fn call<F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: RemoteComputationInvocation,
        handler: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        F: FnOnce(Cx, RemoteComputationInvocation) -> Fut + Send + 'static,
        Fut: Future<Output = RemoteOutcome> + Send + 'static,
    {
        self.call_request(cx, invocation, move |cx, invocation| async move {
            Ok(handler(cx, invocation).await)
        })
        .await
    }

    /// Share the journal's execution boundary with trusted in-crate owners.
    /// This acquires no network authority and creates no remote invocation.
    /// A handler refusal retains its synced reservation in doubt.
    #[cfg(feature = "tls")]
    pub(crate) async fn call_local<F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        peer: NodeId,
        key: IdempotencyKey,
        input: Vec<u8>,
        handler: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<RemoteOutcome, DurableRemoteError>> + Send + 'static,
    {
        self.call_request(cx, LocalJournalRequest { peer, key, input }, move |cx, _| {
            handler(cx)
        })
        .await
    }

    async fn call_request<R, F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: R,
        handler: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        R: JournalRequest,
        F: FnOnce(Cx, R) -> Fut + Send + 'static,
        Fut: Future<Output = Result<RemoteOutcome, DurableRemoteError>> + Send + 'static,
    {
        if cx.checkpoint().is_err() || cx.blocking_pool_handle().is_none() {
            return Err(DurableRemoteError::Unavailable);
        }
        if invocation
            .computation()
            .is_some_and(|name| name != self.computation)
        {
            return Err(DurableRemoteError::Configuration);
        }
        if invocation.input().len() > self.limits.max_input_bytes {
            return Err(DurableRemoteError::Limit);
        }
        if self.concurrency.is_some() {
            return self.call_concurrent(cx, invocation, handler).await;
        }
        let mut job = self.take_journal()?;
        // Move the existing invocation into the worker: admission creates no
        // second input buffer, and the job already owns the single service slot.
        let mut admission = cx
            .spawn_blocking_drained(move |worker| {
                if worker.checkpoint().is_err() {
                    return Err(DurableRemoteError::Unavailable);
                }
                let now = (job.owner.clock)();
                let decision = job.journal_mut().admit(
                    invocation.peer(),
                    invocation.key(),
                    invocation.input(),
                    now,
                )?;
                Ok((job, invocation, decision))
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let (mut job, invocation, decision) = admission
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)??;
        let reservation = match decision {
            DurableRemoteAdmission::Replay(outcome) => {
                // Preserve the durable receipt through an enclosing native
                // task's completion policy as well as this independent join.
                // Observing late cancellation acknowledges it without making
                // an already committed result disappear.
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                }
                return Ok(outcome);
            }
            DurableRemoteAdmission::Execute(reservation) => reservation,
        };
        if cx.checkpoint().is_err() {
            return Err(DurableRemoteError::Unavailable);
        }
        let outcome = handler(cx.clone(), invocation).await?;
        // A started terminal append is a commit boundary. Do not add a worker
        // checkpoint or discard its result because cancellation arrived later.
        // If the runtime cannot admit this job, the persisted reservation fences
        // the ambiguous effect instead of fabricating a replayable result.
        let mut completion = cx
            .spawn_blocking_drained(move |_worker| {
                let now = (job.owner.clock)();
                job.journal_mut().complete(reservation, outcome, now)
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let result = completion
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
        result
    }

    async fn call_concurrent<R, F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: R,
        handler: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        R: JournalRequest,
        F: FnOnce(Cx, R) -> Fut + Send + 'static,
        Fut: Future<Output = Result<RemoteOutcome, DurableRemoteError>> + Send + 'static,
    {
        let calls = self
            .concurrency
            .as_ref()
            .expect("concurrent execution mode");
        // Both gates of this owner move into its disk jobs. The region of `cx`
        // owns and awaits those jobs; the calling task may drop this call and
        // end while one is still queued, so neither gate is its obligation.
        let permit = OwnedSemaphorePermit::try_acquire_gate(&calls.capacity, 1)
            .map_err(|_| DurableRemoteError::Busy)?;
        let mut job = self.take_concurrent_journal(cx, permit).await?;
        let mut admission = cx
            .spawn_blocking_drained(move |worker| {
                let result = (|| {
                    if worker.checkpoint().is_err() {
                        return Err(DurableRemoteError::Unavailable);
                    }
                    let now = (job.owner.clock)();
                    let decision = job.journal_mut().admit(
                        invocation.peer(),
                        invocation.key(),
                        invocation.input(),
                        now,
                    )?;
                    Ok((invocation, decision))
                })();
                ConcurrentJournalResult { result, owner: job }
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let ConcurrentJournalResult { result, mut owner } = admission
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let (invocation, decision) = result?;
        let reservation = match decision {
            DurableRemoteAdmission::Replay(outcome) => {
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                }
                return Ok(outcome);
            }
            DurableRemoteAdmission::Execute(reservation) => reservation,
        };
        let permit = owner
            .invocation_permit
            .take()
            .expect("one retained concurrent invocation slot");
        // Return the journal before releasing its mutation permit. The capacity
        // permit stays with this call, excluding maintenance through the handler.
        drop(owner);
        if cx.checkpoint().is_err() {
            return Err(DurableRemoteError::Unavailable);
        }
        let outcome = handler(cx.clone(), invocation).await?;
        // Contention waits asynchronously. It must never turn an otherwise
        // valid completed effect into an InDoubt fence merely because another
        // key currently owns the journal. Cancellation can still refuse before
        // a terminal job is claimed, as on the serialized path.
        let mut job = self.take_concurrent_journal(cx, permit).await?;
        let mut completion = cx
            .spawn_blocking_drained(move |_worker| {
                let now = (job.owner.clock)();
                let result = job.journal_mut().complete(reservation, outcome, now);
                ConcurrentJournalResult { result, owner: job }
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let completed = completion
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
        completed.result
    }

    async fn take_concurrent_journal(
        self: &Arc<Self>,
        cx: &Cx,
        invocation_permit: OwnedSemaphorePermit,
    ) -> Result<InvocationOwner, DurableRemoteError> {
        let calls = self
            .concurrency
            .as_ref()
            .expect("concurrent execution mode");
        // `cx` need not be the polling task's context, so its cancellation has
        // to wake this wait by itself. The checkpoint respects masking.
        let mut cancelled = pin!(cx.cancelled());
        let mut acquiring = pin!(OwnedAcquireFuture::new_uncancelable(
            Arc::clone(&calls.mutation),
            1,
        ));
        let mutation_permit = poll_fn(|task| {
            let _ = cancelled.as_mut().poll(task);
            if cx.checkpoint().is_err() {
                return Poll::Ready(Err(DurableRemoteError::Unavailable));
            }
            acquiring
                .as_mut()
                .poll(task)
                .map_err(|_| DurableRemoteError::Unavailable)
        })
        .await?;
        // The mutation permit excludes all other journal operations. The slot
        // mutex protects only this short transfer, never disk or clock callbacks.
        // Unlike an admission refusal, a simultaneous status read must not make
        // a completed handler lose its chance to persist.
        let journal = self.journal.lock().take().ok_or(DurableRemoteError::Busy)?;
        Ok(InvocationOwner {
            owner: Arc::clone(self),
            journal: Some(journal),
            mutation_permit: Some(mutation_permit),
            invocation_permit: Some(invocation_permit),
        })
    }

    /// Resolve an uncertain request from authoritative application state.
    ///
    /// This is an explicit local recovery operation, not part of automatic
    /// execution or the remote retry protocol. The invocation must have passed
    /// the same authenticated registry boundary as [`Self::call`]. A matching
    /// saved outcome replays without calling `resolve`. Missing, expired,
    /// conflicting or actively owned reservations refuse before that callback.
    ///
    /// Before returning `Some(outcome)`, the callback must fence or drain the
    /// original external operation and independently establish its actual
    /// terminal result. Return `None` when it cannot do so; the original durable
    /// reservation remains in doubt. This API provides neither automatic effect
    /// discovery nor permission to execute the original handler again.
    ///
    /// The resolver is awaited inline with the journal exclusively owned. Before
    /// it supplies `Some(outcome)`, cancellation, panic or abandonment leaves the
    /// pending fence unchanged. Failed terminal-job admission or cancellation
    /// before the pool claims that job also leaves the fence intact. After claim,
    /// the terminal write has no cancellation checkpoint and may persist despite
    /// later cancellation. The job retains the owner through actual retirement,
    /// and a successfully persisted result wins over late cancellation just as
    /// in [`Self::call`].
    pub async fn reconcile<F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: RemoteComputationInvocation,
        resolve: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        F: FnOnce(Cx, RemoteComputationInvocation) -> Fut + Send + 'static,
        Fut: Future<Output = Option<RemoteOutcome>> + Send + 'static,
    {
        let result = self
            .reconcile_fallible(cx, invocation, move |cx, invocation| async move {
                Ok::<_, std::convert::Infallible>(resolve(cx, invocation).await)
            })
            .await?;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(never) => match never {},
        }
    }

    // The outer error is journal/ownership failure; the inner error is a resolver
    // refusal. A resolver error never becomes a retained terminal. This lets typed
    // recovery report codec/cancellation errors without weakening the pending
    // fence or changing the public raw reconciliation contract.
    pub(crate) async fn reconcile_fallible<F, Fut, E>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: RemoteComputationInvocation,
        resolve: F,
    ) -> Result<Result<RemoteOutcome, E>, DurableRemoteError>
    where
        F: FnOnce(Cx, RemoteComputationInvocation) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Option<RemoteOutcome>, E>> + Send + 'static,
        E: Send + 'static,
    {
        self.reconcile_request(cx, invocation, resolve).await
    }

    /// Share exact-claim recovery with trusted in-crate compositions. This is
    /// not a remote invocation and cannot create an execution reservation.
    /// Resolver refusal preserves the original pending fence.
    #[cfg(feature = "tls")]
    pub(crate) async fn reconcile_local<F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        peer: NodeId,
        key: IdempotencyKey,
        input: Vec<u8>,
        resolve: F,
    ) -> Result<RemoteOutcome, DurableRemoteError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Option<RemoteOutcome>, DurableRemoteError>> + Send + 'static,
    {
        self.reconcile_request(cx, LocalJournalRequest { peer, key, input }, move |cx, _| {
            resolve(cx)
        })
        .await?
    }

    async fn reconcile_request<R, F, Fut, E>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: R,
        resolve: F,
    ) -> Result<Result<RemoteOutcome, E>, DurableRemoteError>
    where
        R: JournalRequest,
        F: FnOnce(Cx, R) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Option<RemoteOutcome>, E>> + Send + 'static,
        E: Send + 'static,
    {
        if cx.checkpoint().is_err() || cx.blocking_pool_handle().is_none() {
            return Err(DurableRemoteError::Unavailable);
        }
        if invocation
            .computation()
            .is_some_and(|name| name != self.computation)
        {
            return Err(DurableRemoteError::Configuration);
        }
        if invocation.input().len() > self.limits.max_input_bytes {
            return Err(DurableRemoteError::Limit);
        }
        let mut job = self.take_journal()?;
        let mut preparation = cx
            .spawn_blocking_drained(move |worker| {
                if worker.checkpoint().is_err() {
                    return Err(DurableRemoteError::Unavailable);
                }
                let now = (job.owner.clock)();
                let decision = job.journal_mut().prepare_reconciliation(
                    invocation.peer(),
                    invocation.key(),
                    invocation.input(),
                    now,
                )?;
                Ok((job, invocation, decision))
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let (mut job, invocation, decision) = preparation
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)??;
        let permit = match decision {
            DurableRemoteReconciliation::Replay(outcome) => {
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                }
                return Ok(Ok(outcome));
            }
            DurableRemoteReconciliation::Pending(permit) => permit,
        };
        if cx.checkpoint().is_err() {
            return Err(DurableRemoteError::Unavailable);
        }
        let outcome = match resolve(cx.clone(), invocation).await {
            Ok(Some(outcome)) => outcome,
            Ok(None) => return Err(DurableRemoteError::InDoubt),
            Err(error) => return Ok(Err(error)),
        };
        let mut completion = cx
            .spawn_blocking_drained(move |_worker| {
                let now = (job.owner.clock)();
                job.journal_mut()
                    .complete_reconciliation(permit, outcome, now)
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let result = join_recovery_job(&mut completion, cx)
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
        result.map(Ok)
    }

    /// Reclaim expired journal records on an explicitly owned blocking worker.
    ///
    /// This uses [`DurableRemoteJournal::compact`] and the same exclusive slot
    /// as execution and reconciliation. The caller supplies the empty replacement
    /// and an atomic, durable publication callback; their full contract is
    /// described on that method. Neither file I/O nor publication runs inline on
    /// an async worker, and concurrent invocations refuse `Busy`.
    ///
    /// Cancellation before the blocking job starts leaves the source unchanged.
    /// Once claimed, compaction and publication form one non-preemptible boundary.
    /// Dropping this future cannot release the journal while that job is still
    /// queued or running. Publication failure or panic returns the poisoned owner
    /// to its slot; the application must drop it and reopen the authoritative path.
    /// A successfully published replacement remains committed after late cancel.
    pub async fn compact<P>(
        self: &Arc<Self>,
        cx: &Cx,
        replacement: File,
        publish: P,
    ) -> Result<DurableRemoteCompactionReport, DurableRemoteError>
    where
        P: FnOnce() -> io::Result<()> + Send + 'static,
    {
        if cx.checkpoint().is_err() || cx.blocking_pool_handle().is_none() {
            return Err(DurableRemoteError::Unavailable);
        }
        let job = JournalReplacementJob {
            publish,
            replacement,
            owner: self.take_journal()?,
        };
        let mut compaction = cx
            .spawn_blocking_drained(move |worker| {
                job.run(worker, |owner, replacement, publish| {
                    let now = (owner.owner.clock)();
                    owner.journal_mut().compact(replacement, now, publish)
                })
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let result = compaction
            .join()
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
        result.result
    }

    /// Restore a read-only authenticated prefix on an explicitly owned blocking worker.
    ///
    /// Uses [`DurableRemoteJournal::recover_tail`] with its complete exclusive
    /// ownership, replacement-file and durable publication contract. The current
    /// journal must have been reopened into `ReadOnlyTail`; poisoned owners are
    /// never repaired in place. No clock callback, handler or resolver is run,
    /// and every unresolved request remains an in-doubt fence.
    ///
    /// Recovery occupies the same exclusive slot as execution, reconciliation
    /// and compaction. Cancellation before the worker claims the job leaves both
    /// files unchanged. After claim, verification and publication form one
    /// non-preemptible boundary. Dropping the caller cannot release the journal
    /// or replacement before the queued/running worker actually retires. A
    /// successful publication survives late cancellation; failed or panicking
    /// publication returns a poisoned owner that must be reopened.
    pub async fn recover_tail<P>(
        self: &Arc<Self>,
        cx: &Cx,
        replacement: File,
        publish: P,
    ) -> Result<DurableRemoteRecoveryReport, DurableRemoteError>
    where
        P: FnOnce() -> io::Result<()> + Send + 'static,
    {
        if cx.checkpoint().is_err() || cx.blocking_pool_handle().is_none() {
            return Err(DurableRemoteError::Unavailable);
        }
        let job = JournalReplacementJob {
            publish,
            replacement,
            owner: self.take_journal()?,
        };
        let mut recovery = cx
            .spawn_blocking_drained(move |worker| {
                job.run(worker, |owner, replacement, publish| {
                    owner.journal_mut().recover_tail(replacement, publish)
                })
            })
            .map_err(|_| DurableRemoteError::Unavailable)?;
        let result = join_recovery_job(&mut recovery, cx)
            .await
            .map_err(|_| DurableRemoteError::Unavailable)?;
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
        result.result
    }

    fn take_journal(self: &Arc<Self>) -> Result<InvocationOwner, DurableRemoteError> {
        // Legacy execution still owns the single slot directly. In concurrent
        // mode, maintenance must reserve every slot before touching the journal,
        // including slots whose queued admission has not minted a token yet.
        let invocation_permit = self
            .concurrency
            .as_ref()
            .map(|calls| {
                OwnedSemaphorePermit::try_acquire_gate(&calls.capacity, calls.limit)
                    .map_err(|_| DurableRemoteError::Busy)
            })
            .transpose()?;
        let journal = self
            .journal
            .try_lock()
            .ok_or(DurableRemoteError::Busy)?
            .take()
            .ok_or(DurableRemoteError::Busy)?;
        Ok(InvocationOwner {
            owner: Arc::clone(self),
            journal: Some(journal),
            mutation_permit: None,
            invocation_permit,
        })
    }
}

// Caller cancellation must reach a queued worker after it has been spawned.
// The cancellable wait closes that worker's claim gate; the second join still
// waits for actual retirement and preserves a claimed write's exact result.
// An already retired cancelled job may have consumed its result in the first
// wait, in which case preserve that original cancellation error.
async fn join_recovery_job<T: Send>(
    job: &mut DrainedBlockingHandle<T>,
    cx: &Cx,
) -> Result<T, JoinError> {
    match job.join_cancellable(cx).await {
        Err(error @ JoinError::Cancelled(_)) => match job.join().await {
            Err(JoinError::PolledAfterCompletion) => Err(error),
            result => result,
        },
        result => result,
    }
}

/// Drop order matters when cancellation destroys an uninvoked pool closure.
/// Retire callback captures while both file owners remain alive, then the
/// replacement, and return the source journal to its slot last. `run` consumes
/// this whole envelope so closure capture precision cannot split its fields.
struct JournalReplacementJob<P> {
    publish: P,
    replacement: File,
    owner: InvocationOwner,
}

impl<P> JournalReplacementJob<P> {
    fn run<R>(
        mut self,
        worker: Cx,
        operation: impl FnOnce(&mut InvocationOwner, File, P) -> Result<R, DurableRemoteError>,
    ) -> JournalReplacementResult<R> {
        let result = if worker.checkpoint().is_err() {
            drop(self.publish);
            drop(self.replacement);
            Err(DurableRemoteError::Unavailable)
        } else {
            // The called operation owns and retires both arguments before
            // returning or unwinding through this still-owned source journal.
            operation(&mut self.owner, self.replacement, self.publish)
        };
        JournalReplacementResult {
            result,
            _owner: self.owner,
        }
    }
}

/// Keep the exclusive slot through drained retirement, including destruction
/// of an unclaimed result. An error payload can have user-defined Drop, so it
/// also precedes the journal owner in field order.
struct JournalReplacementResult<R> {
    result: Result<R, DurableRemoteError>,
    _owner: InvocationOwner,
}

/// Keep both successful and refused journal operations owned through drained
/// worker retirement. Payloads retire before the journal and its permits.
struct ConcurrentJournalResult<T> {
    result: Result<T, DurableRemoteError>,
    owner: InvocationOwner,
}

// Also travels in the drained worker's result. Dropping an unclaimed result
// returns the journal only after the actual worker has retired its captures.
struct InvocationOwner {
    owner: Arc<DurableRemoteComputation>,
    journal: Option<DurableRemoteJournal>,
    // Drop restores the journal and releases the mutation permit before this
    // final invocation permit can admit another call or exclusive maintenance.
    mutation_permit: Option<OwnedSemaphorePermit>,
    invocation_permit: Option<OwnedSemaphorePermit>,
}

impl InvocationOwner {
    fn journal_mut(&mut self) -> &mut DurableRemoteJournal {
        self.journal.as_mut().expect("one admitted journal owner")
    }
}

impl Drop for InvocationOwner {
    fn drop(&mut self) {
        if let Some(journal) = self.journal.take() {
            let mut slot = self.owner.journal.lock();
            debug_assert!(slot.is_none(), "one invocation owns the journal");
            *slot = Some(journal);
        }
        // A woken mutation waiter must always find the restored journal.
        drop(self.mutation_permit.take());
    }
}

#[cfg(test)]
mod tests;
