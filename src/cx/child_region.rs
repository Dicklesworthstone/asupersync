//! Owned child regions derived from an ambient [`Cx`](crate::cx::Cx)
//! (bd-asupersync-ambient-child-region-0fm8l).
//!
//! Server-style callers (request handlers, connection pumps) hold only
//! `&Cx`; the legacy `Scope::region` family cannot serve them because it
//! borrows `RuntimeState` exclusively for the child's whole lifetime. This
//! module adds the missing surface: derive an owned child region from the
//! ambient context, spawn its body through the standard gateway path, and
//! request independent cancellation or quiescent close — all without ever
//! holding runtime state outside the scheduler.
//!
//! # Semantics
//!
//! - **Structured ownership:** the child region is minted under the ambient
//!   context's region, so parent cancellation propagates through the normal
//!   region-tree protocol and every spawned task stays region-owned.
//! - **Independent cancellation:** [`ChildRegion::cancel`] drives the same
//!   request→drain→finalize protocol for this subtree only.
//! - **Owned cleanup:** [`ChildRegion::defer_sync`] and
//!   [`ChildRegion::defer_async`] admit cleanup through the same gateway.
//!   Finalizers run in reverse admission order after body work drains.
//! - **Close = quiescence:** [`ChildRegion::close`] begins the close
//!   protocol (cancel remaining children, run finalizers) and resolves only
//!   when the region reaches `Closed` — no live children, finalizers done.
//!   Dropping the handle requests the same close best-effort.
//! - **Completion evidence:** [`ChildRegion::close_with_result`] preserves
//!   the recorded runtime outcome, cleanup outcome, and retained subtree
//!   panic after observing quiescence.
//! - **Bounded close:** [`ChildRegion::close_within`] begins the same close
//!   but waits at most a bound on the runtime's clock. On timeout it reports
//!   the tasks still running instead of waiting forever for one that never
//!   observes cancellation. Those tasks stay owned by the closing region.
//! - **No ambient authority:** everything flows through the caller's `Cx`
//!   capability wiring. A detached Cx without a runtime gateway fails closed
//!   with [`ChildRegionError::NoRuntimeGateway`].
//!
//! The mint itself is command-driven: the producer enqueues a plain-data
//! region command through the spawn gateway's liveness guard, the scheduler
//! performs the authoritative record transitions at its existing dispatch
//! point, and the outcome is published into a caller-shared slot after the
//! runtime lock drops.

use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::sync::pl::Mutex;

use crate::record::region::RegionCloseState;
use crate::runtime::region_table::RegionCreateError;
use crate::runtime::resource_monitor::RegionPriority;
use crate::runtime::spawn_mailbox::{
    AdmittedRegionSlot, RegionCommand, RegionLiveTasksQuery, SpawnGateway, TeardownWake,
    wake_region_waiters,
};
use crate::types::{
    Budget, CancelReason, CapabilityBudget, CapabilityBudgetRequirements, RegionId, TaskId,
};

/// Admission envelope for [`Cx::open_child_region`](crate::cx::Cx::open_child_region).
///
/// Every field is optional; omitted dimensions inherit the ambient context's
/// values, and the effective scheduler budget is always the meet of parent
/// and request, so a child can never relax its parent's constraints.
/// Direct-member resource limits are supplied separately through
/// [`Cx::open_child_region_with_limits`](crate::cx::Cx::open_child_region_with_limits).
/// The ordinary opening method retains unlimited task, child, and obligation
/// counts; these are distinct from inherited scheduler and capability budgets.
#[derive(Debug, Clone)]
pub struct ChildRegionSpec {
    /// Requested scheduler budget (`None` inherits the ambient budget).
    pub budget: Option<Budget>,
    /// Requested capability budget (`None` inherits).
    pub capability_budget: Option<CapabilityBudget>,
    /// Required capability dimensions (admission fails closed when neither
    /// parent nor child supplies a non-exhausted envelope).
    pub requirements: CapabilityBudgetRequirements,
    /// Resource-pressure admission priority.
    pub priority: RegionPriority,
}

impl ChildRegionSpec {
    /// Inherits every dimension from the ambient context.
    #[must_use]
    pub const fn inherit() -> Self {
        Self {
            budget: None,
            capability_budget: None,
            requirements: CapabilityBudgetRequirements::NONE,
            priority: RegionPriority::Normal,
        }
    }

    /// Overrides the requested scheduler budget.
    #[must_use]
    pub const fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Overrides the resource-pressure admission priority.
    #[must_use]
    pub const fn with_priority(mut self, priority: RegionPriority) -> Self {
        self.priority = priority;
        self
    }
}

/// Failure modes of deriving an owned child region from an ambient `&Cx`.
#[derive(Debug)]
pub enum ChildRegionError {
    /// The context was built without runtime wiring (detached/ad-hoc Cx).
    /// There is no gateway to carry the mint command, so derivation fails
    /// closed instead of inventing ambient authority.
    NoRuntimeGateway,
    /// The owning runtime shut down before or while an operation was pending,
    /// or the caller's runtime capability mask forbids the requested operation.
    RuntimeUnavailable,
    /// The authoritative mint rejected the child region (parent closed,
    /// missing, at capacity, or under resource pressure).
    Create(RegionCreateError),
}

impl std::fmt::Display for ChildRegionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRuntimeGateway => {
                write!(f, "context has no runtime gateway for region derivation")
            }
            Self::RuntimeUnavailable => write!(f, "owning runtime is no longer available"),
            Self::Create(error) => write!(f, "child region mint failed: {error}"),
        }
    }
}

impl std::error::Error for ChildRegionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Create(error) => Some(error),
            _ => None,
        }
    }
}

/// How a [`ChildRegion::close_within`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildRegionCloseOutcome {
    /// The region reached `Closed` within the bound: its tasks and child
    /// regions finished and its finalizers ran.
    Quiescent,
    /// The bound elapsed first. The region keeps closing. Its unfinished
    /// tasks stay owned by it, and an ancestor's close or the root drain
    /// finishes them. Nothing is force-dropped.
    TimedOut,
}

/// What a [`ChildRegion::close_within`] observed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChildRegionCloseReport {
    /// Whether the region closed within the bound.
    pub outcome: ChildRegionCloseOutcome,
    /// Time from the close request until the region closed or the bound
    /// elapsed, on the runtime's clock (virtual time under the lab runtime).
    pub elapsed: Duration,
    /// Tasks of the region and its descendant regions that had not finished
    /// when the bound elapsed, in depth-first region order. Empty when
    /// quiescent. A straggler that finishes between the timeout and this
    /// snapshot is not listed.
    pub stragglers: Vec<TaskId>,
}

/// Runtime completion evidence retained after an owned region reaches quiescence.
///
/// This exposes the runtime's existing outcome records. Typed task return
/// values remain available through their task handles or a policy-region
/// report. Inspect all fields: ordinary shutdown can record cancellation,
/// and a descendant panic can be separate from the region's aggregate.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[must_use = "inspect the runtime, cleanup, and retained panic outcomes"]
pub struct ChildRegionCompletion {
    /// Identity of the region whose closure was observed.
    pub region: RegionId,
    /// The region's recorded aggregate runtime outcome.
    ///
    /// This combines directly owned terminal task outcomes under the
    /// existing runtime rules. Ordinary close may contribute cancellation;
    /// descendant-region aggregates and typed application return values
    /// are not all folded into this value.
    pub outcome: crate::record::task::TaskOutcome,
    /// Recorded finalizer/cleanup outcome, including propagated descendant
    /// cleanup, when present.
    ///
    /// Body-task cancellation is recorded independently. `None` means that
    /// no cleanup outcome was recorded. Separately handled resource
    /// destructor panics can be logged without appearing in this record.
    pub cleanup_outcome: Option<crate::record::task::TaskOutcome>,
    /// A panic retained from this region or its descendants.
    ///
    /// This region's aggregate panic takes precedence; otherwise this is
    /// the first panic propagated from a descendant. The payload preserves
    /// one runtime panic message, rather than every panic or the original
    /// type-erased unwind object.
    pub descendant_panic: Option<crate::types::PanicPayload>,
}

impl From<RegionCreateError> for ChildRegionError {
    fn from(error: RegionCreateError) -> Self {
        Self::Create(error)
    }
}

/// Future resolving to an owned [`ChildRegion`] once the scheduler mints it.
///
/// Polling registers the waker on the shared slot; publication wakes the
/// opener directly. Derivation failures — including a detached context with
/// no runtime gateway and a runtime that vanished while pending — resolve as
/// [`ChildRegionError`] instead of panicking or hanging.
///
/// Dropping an opening before it resolves (a timeout, a lost race, an aborted
/// task) closes the region it would have opened, so the region never stays
/// open without an owner and a parent's close never waits for it.
///
/// `Caps` is the opener's compile-time capability set. The child's principal
/// context carries the same set, so opening a region cannot widen a restricted
/// context back to `cap::All` (asupersync-cwxavr).
#[must_use = "an opening that is never awaited never observes its mint outcome"]
pub struct ChildRegionOpening<Caps = crate::cx::cap::All> {
    pending: Option<(Arc<AdmittedRegionSlot>, Weak<()>)>,
    failure: Option<ChildRegionError>,
    parent_mask: crate::cx::cap::CapMask,
    parent_handles: Option<crate::cx::cx::InheritedHandles>,
    caps: PhantomData<fn() -> Caps>,
}

impl<Caps> ChildRegionOpening<Caps> {
    pub(crate) fn new(
        slot: Arc<AdmittedRegionSlot>,
        liveness: Weak<()>,
        parent_mask: crate::cx::cap::CapMask,
        parent_handles: crate::cx::cx::InheritedHandles,
    ) -> Self {
        Self {
            pending: Some((slot, liveness)),
            failure: None,
            parent_mask,
            parent_handles: Some(parent_handles),
            caps: PhantomData,
        }
    }

    pub(crate) fn failed(error: ChildRegionError) -> Self {
        Self {
            pending: None,
            failure: Some(error),
            parent_mask: crate::cx::cap::CapMask::none(),
            parent_handles: None,
            caps: PhantomData,
        }
    }
}

impl<Caps> Future for ChildRegionOpening<Caps> {
    type Output = Result<ChildRegion<Caps>, ChildRegionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(error) = this.failure.take() {
            return Poll::Ready(Err(error));
        }
        let Some((slot, liveness)) = this.pending.as_ref() else {
            return Poll::Ready(Err(ChildRegionError::RuntimeUnavailable));
        };
        if let Some(outcome) = slot.take() {
            this.pending = None;
            return Poll::Ready(match outcome {
                Ok(admitted) => {
                    // Arm the close backstop before replacing any handles:
                    // a displaced capability can run arbitrary Drop code.
                    let mut child = ChildRegion::<Caps>::from_admitted(admitted);
                    // The scheduler mints the principal with runtime wiring.
                    // Publication must not restore capabilities that the
                    // opener's ambient context had already relinquished.
                    child.cx.runtime_mask = child.cx.runtime_mask.intersect(this.parent_mask);
                    // The scheduler cannot recover handles attached to this
                    // particular caller from the region record. Inherit the
                    // explicit handles without widening the mask or replacing
                    // the freshly minted identity, drivers, clocks or gateways.
                    // Intentional absence is preserved, while an absent caller
                    // pressure handle retains the runtime's sampled pressure.
                    child.cx.adopt_inherited_handles(
                        this.parent_handles
                            .take()
                            .expect("an admitted opening retains its caller handles"),
                    );
                    Ok(child)
                }
                Err(error) => Err(ChildRegionError::Create(error)),
            });
        }
        // Fail closed when the runtime vanished before publication; a live
        // runtime keeps the registration until the worker publishes. The
        // waker is registered first: teardown drops the liveness token and
        // only then wakes registered waiters, so a teardown racing this poll
        // is either seen here or wakes this registration.
        slot.register(cx.waker().clone());
        if liveness.upgrade().is_none() {
            this.pending = None;
            return Poll::Ready(Err(ChildRegionError::RuntimeUnavailable));
        }
        Poll::Pending
    }
}

impl<Caps> Drop for ChildRegionOpening<Caps> {
    fn drop(&mut self) {
        // The Create command is already queued. A region minted for an opening
        // that nobody awaits any more must still close: the slot closes one
        // minted later, and one minted already but never taken closes here
        // through the handle's drop backstop.
        if let Some((slot, _)) = self.pending.take()
            && let Some(Ok(admitted)) = slot.abandon()
        {
            drop(ChildRegion::<Caps>::from_admitted(admitted));
        }
    }
}

/// An owned child region derived from an ambient `&Cx`.
///
/// The principal context ([`ChildRegion::cx`]) carries the child region's
/// identity, effective (met) budget, and pending-spawn credits, so body work
/// spawned through it rides the standard admission path. Handlers that need
/// checkpoint-observable cancellation should run as spawned tasks — each
/// gets its own admission-built context wired to a real record. Borrowed
/// caller work can use [`ChildRegion::register_context`] to retain a real
/// child-region holder for checked primitives without a `'static` task body.
///
/// `Caps` is the opener's compile-time capability set (`cap::All` for an
/// unrestricted opener), so [`ChildRegion::cx`] never exceeds it.
pub struct ChildRegion<Caps = crate::cx::cap::All> {
    region_id: RegionId,
    parent: RegionId,
    cx: crate::cx::Cx<Caps>,
    close_notify: Arc<Mutex<RegionCloseState>>,
    close_receipt: Arc<Mutex<Option<crate::record::region::RegionCloseOutcome>>>,
    heap: crate::record::region::RegionHeapAccess,
    gateway: Option<Arc<SpawnGateway>>,
    /// Set once a structured close has been requested for this handle
    /// ([`Self::close`]); defuses the [`Drop`] backstop so a completed close
    /// never enqueues a second, redundant Close command for a region that is
    /// already closing or closed.
    closed: bool,
}

impl<Caps> std::fmt::Debug for ChildRegion<Caps> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildRegion")
            .field("region_id", &self.region_id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// Restricts user cleanup without replacing the scheduler's masked cleanup
/// context with the region's non-task spawning principal. The owned option
/// lets destruction run inside the restriction even on admission rejection
/// or when an unpolled registration future is abandoned.
struct RestrictedFinalizer<T> {
    inner: Option<T>,
    mask: crate::cx::cap::CapMask,
    fallback_cx: crate::cx::Cx,
}

impl<T> RestrictedFinalizer<T> {
    fn new(inner: T, mask: crate::cx::cap::CapMask, mut fallback_cx: crate::cx::Cx) -> Self {
        fallback_cx.runtime_mask = mask;
        Self {
            inner: Some(inner),
            mask,
            fallback_cx,
        }
    }

    fn restrict(&self) -> crate::cx::cx::CurrentCxGuard {
        if crate::cx::Cx::current().is_some() {
            crate::cx::Cx::push_restriction(self.mask)
        } else {
            // Mailbox retirement and runtime teardown can destroy captures
            // outside a task. An absent ambient context otherwise bypasses
            // the I/O gate, so retain the explicit region authority there.
            self.fallback_cx.clone().set_current_restricted()
        }
    }
}

impl<F: FnOnce()> RestrictedFinalizer<F> {
    fn run(mut self) {
        let _restriction = self.restrict();
        self.inner.take().expect("uninvoked region finalizer")();
    }
}

impl<F: Future> Future for RestrictedFinalizer<Pin<Box<F>>> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _restriction = this.restrict();
        this.inner
            .as_mut()
            .expect("undropped region finalizer")
            .as_mut()
            .poll(task)
    }
}

impl<T> Drop for RestrictedFinalizer<T> {
    fn drop(&mut self) {
        if self.inner.is_none() {
            return;
        }
        let _restriction = self.restrict();
        drop(self.inner.take());
    }
}

impl<Caps> ChildRegion<Caps> {
    pub(crate) fn from_admitted(admitted: crate::runtime::spawn_mailbox::AdmittedRegion) -> Self {
        let handles = admitted.cx.spawn_gateway_handle();
        Self {
            region_id: admitted.region_id,
            parent: admitted.parent,
            // The scheduler mints a Cx<All>. Re-type it to the opener's
            // compile-time set. ChildRegionOpening::poll meets the runtime
            // mask with the opener's before exposing this owned handle.
            cx: admitted.cx.retype(),
            close_notify: admitted.close_notify,
            close_receipt: admitted.close_receipt,
            heap: admitted.heap,
            gateway: handles,
            closed: false,
        }
    }

    /// The child region's identity.
    #[must_use]
    pub fn region_id(&self) -> RegionId {
        self.region_id
    }

    /// Authoritative parent selected at region admission.
    pub(crate) fn parent_region_id(&self) -> RegionId {
        self.parent
    }

    /// Principal capability context for spawning body work into this region.
    ///
    /// This principal has no task record and cannot hold checked obligations.
    /// Use a spawned task's context, or [`Self::register_context`] for borrowed
    /// caller work that needs checked channels, permits, pools, or leases.
    #[must_use]
    pub fn cx(&self) -> &crate::cx::Cx<Caps> {
        &self.cx
    }

    /// Access to data owned by this region, without borrowing runtime state.
    ///
    /// Clone this weak capability into child tasks or region finalizers and
    /// use [`crate::types::RRefAccess`] to read allocated values. A retained
    /// clone never delays region close or keeps the heap alive after close.
    #[must_use]
    pub fn heap(&self) -> &crate::record::region::RegionHeapAccess {
        &self.heap
    }

    /// Allocates data reclaimed by this region's structured close.
    ///
    /// Admission uses the region's `max_heap_bytes` limit and accepts values
    /// only while the region is open. On refusal the error returns the exact
    /// submitted value. Allocation charges `size_of::<T>()`; separate backing
    /// allocations of containers are not included. This is region-owned data,
    /// not placement of a task future in the region heap.
    ///
    /// Values are destroyed before close is published. The existing close
    /// path may hold runtime state/table locks while destroying values, so
    /// destructors must not synchronously reacquire those locks through a
    /// runtime API. Reentering [`Self::heap`]'s weak capability is supported
    /// and refuses after close; see [`crate::cx::RegionHeapAccess`].
    pub fn heap_alloc<T: Send + Sync + 'static>(
        &self,
        value: T,
    ) -> Result<crate::types::RRef<T>, crate::record::region::RegionHeapAllocError<T>> {
        self.heap.try_alloc(value)
    }

    /// Registers synchronous cleanup owned by this region.
    ///
    /// `Ok(())` acknowledges admission, not execution. During orderly close,
    /// the runtime drains body tasks and child regions before invoking each
    /// admitted finalizer once, in reverse admission order. Synchronous and
    /// asynchronous finalizers share that order; the next finalizer waits for
    /// the previous one to finish. Forced runtime teardown can destroy
    /// accepted cleanup without invoking it. A synchronous callback must not
    /// block the runtime worker.
    ///
    /// Admission does not observe the caller's cancellation. Dropping this
    /// future before its first poll does not register cleanup. Once its
    /// request has been enqueued, dropping the admission wait does not revoke
    /// the request: the runtime still either admits the callback or rejects
    /// and destroys it without invoking it. Rejected captures are destroyed
    /// outside the runtime state lock.
    ///
    /// The callback and its captured values are invoked or destroyed with
    /// this region's capability restrictions. During execution,
    /// [`Cx::current`](crate::cx::Cx::current) identifies the runtime's masked
    /// cleanup task, not the region's spawning principal.
    ///
    /// # Errors
    ///
    /// Fails when the runtime is unavailable, the context denies spawning,
    /// or the region has already started closing when the scheduler handles
    /// the request. The callback is not invoked on rejection.
    pub fn defer_sync<F>(
        &self,
        finalizer: F,
    ) -> impl Future<Output = Result<(), ChildRegionError>> + '_
    where
        Caps: crate::cx::cap::HasSpawn + crate::cx::cap::CapSetRuntimeMask,
        F: FnOnce() + Send + 'static,
    {
        let mask = self.cx.runtime_mask.intersect(Caps::MASK);
        let finalizer = RestrictedFinalizer::new(finalizer, mask, self.cx.retype());
        async move {
            if !mask.has(crate::cx::cap::CapMask::SPAWN) {
                return Err(ChildRegionError::RuntimeUnavailable);
            }
            self.register_sync_finalizer(move || finalizer.run()).await
        }
    }

    /// Registers asynchronous cleanup owned by this region.
    ///
    /// Admission, rejection, cancellation of the admission wait, and reverse
    /// admission order follow [`Self::defer_sync`]. The runtime polls this
    /// future only after body tasks and child regions drain, and waits for
    /// it before starting the next finalizer. Successful admission does not
    /// mean that cleanup has already run or that an arbitrary future will
    /// terminate. Cleanup remains subject to the region's shutdown budget.
    ///
    /// Each poll and destruction of the future preserve this region's
    /// capability restrictions. The runtime supplies a masked cleanup task
    /// context, available through [`Cx::current`](crate::cx::Cx::current)
    /// inside the future. Use that context for cancel-aware cleanup, or an
    /// operation's uninterruptible form when appropriate. Capturing a body
    /// task's `Cx` does not clear its cancellation or turn it into a cleanup
    /// context.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::defer_sync`]. Rejected futures are destroyed without
    /// being polled, outside the runtime state lock.
    pub fn defer_async<F>(
        &self,
        finalizer: F,
    ) -> impl Future<Output = Result<(), ChildRegionError>> + '_
    where
        Caps: crate::cx::cap::HasSpawn + crate::cx::cap::CapSetRuntimeMask,
        F: Future<Output = ()> + Send + 'static,
    {
        let mask = self.cx.runtime_mask.intersect(Caps::MASK);
        let finalizer = RestrictedFinalizer::new(Box::pin(finalizer), mask, self.cx.retype());
        async move {
            if !mask.has(crate::cx::cap::CapMask::SPAWN) {
                return Err(ChildRegionError::RuntimeUnavailable);
            }
            self.finalize_async(finalizer).await
        }
    }

    /// Attach an owned value to real finalizer work before admitting a body.
    /// The acknowledgment prevents a caller from exposing the value before
    /// the runtime accepted its lifetime. Register this before user finalizers
    /// so LIFO cleanup retains it through their completion.
    pub(crate) async fn retain_until_finalized<T: Send + 'static>(
        &self,
        retained: T,
    ) -> Result<(), ChildRegionError> {
        self.register_sync_finalizer(move || drop(retained)).await
    }

    async fn register_sync_finalizer<F>(&self, finalizer: F) -> Result<(), ChildRegionError>
    where
        F: FnOnce() + Send + 'static,
    {
        let (complete, mut completed) = crate::channel::oneshot::channel();
        let request = crate::runtime::spawn_mailbox::RegisterRegionFinalizer::new(
            self.region_id,
            finalizer,
            complete,
        );
        self.enqueue(RegionCommand::RegisterFinalizer(request))?;
        completed
            .recv_uninterruptible()
            .await
            .map_err(|_| ChildRegionError::RuntimeUnavailable)?
            .map_err(ChildRegionError::Create)
    }

    /// Enroll asynchronous cleanup before exposing a region-owned body.
    /// Admission is acknowledged without observing the caller's cancellation;
    /// rejected futures remain owned by the mailbox until post-lock retirement.
    pub(crate) async fn finalize_async<F>(&self, finalizer: F) -> Result<(), ChildRegionError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (complete, mut completed) = crate::channel::oneshot::channel();
        let request = crate::runtime::spawn_mailbox::RegisterRegionFinalizer::new_async(
            self.region_id,
            finalizer,
            complete,
        );
        self.enqueue(RegionCommand::RegisterFinalizer(request))?;
        completed
            .recv_uninterruptible()
            .await
            .map_err(|_| ChildRegionError::RuntimeUnavailable)?
            .map_err(ChildRegionError::Create)
    }

    fn enqueue(&self, command: RegionCommand) -> Result<(), ChildRegionError> {
        let gateway = self
            .gateway
            .as_ref()
            .ok_or(ChildRegionError::NoRuntimeGateway)?;
        gateway
            .enqueue_region_command(command)
            .map_err(|_| ChildRegionError::RuntimeUnavailable)
    }

    /// Requests independent cancellation for this subtree.
    ///
    /// Drives the same request→drain→finalize protocol a parent would:
    /// every live task record in the region observes cancellation, finalizers
    /// run during close, and awaiting quiescence afterwards resolves. Unknown
    /// regions are tolerated so a late cancel after close never fails.
    ///
    /// # Errors
    ///
    /// Fails closed when no runtime gateway is wired or the owning runtime
    /// is gone.
    pub fn cancel(&self, reason: CancelReason) -> Result<(), ChildRegionError> {
        self.enqueue(RegionCommand::Cancel {
            region_id: self.region_id,
            reason,
        })
    }

    pub(crate) fn cancel_with_budget(
        &self,
        reason: CancelReason,
        shutdown_budget: Budget,
    ) -> Result<(), ChildRegionError> {
        self.enqueue(RegionCommand::CancelWithBudget {
            region_id: self.region_id,
            reason,
            shutdown_budget,
        })
    }

    /// Await actual quiescence and retain both child and cleanup outcomes.
    pub(crate) async fn close_with_outcome(
        mut self,
    ) -> Result<crate::record::region::RegionCloseOutcome, ChildRegionError> {
        self.closed = true;
        self.enqueue(RegionCommand::Close {
            region_id: self.region_id,
        })?;
        self.quiescence().await?;
        self.close_receipt
            .lock()
            .clone()
            .ok_or(ChildRegionError::RuntimeUnavailable)
    }

    /// Closes this region and returns its retained runtime completion evidence.
    ///
    /// Like [`Self::close`], this waits for actual quiescence: remaining
    /// body work is cancelled and drained, descendants close, finalizers
    /// finish, and registered obligations are resolved.
    ///
    /// `Ok(report)` confirms that this method observed closure and retrieved
    /// its retained evidence. Inspect all report fields to assess work and
    /// cleanup: ordinary shutdown can record task cancellation, and a
    /// descendant panic can remain separate from the region's aggregate.
    /// Typed application return values stay with their task handles.
    ///
    /// Caller cancellation does not interrupt this wait. After the close
    /// request is enqueued, dropping this future abandons observation while
    /// the runtime continues the region-owned close protocol. As with
    /// [`Self::close`], work and cleanup must make progress for closure to
    /// complete.
    ///
    /// # Errors
    ///
    /// Fails when the runtime cannot accept the close request, quiescence
    /// cannot be observed, or the retained receipt is unavailable. An error
    /// does not establish that closure completed.
    pub async fn close_with_result(self) -> Result<ChildRegionCompletion, ChildRegionError> {
        let region = self.region_id;
        let receipt = self.close_with_outcome().await?;
        Ok(ChildRegionCompletion {
            region,
            outcome: receipt.outcome,
            cleanup_outcome: receipt.cleanup_outcome,
            descendant_panic: receipt.descendant_panic,
        })
    }

    /// Begins the close protocol and awaits quiescence.
    ///
    /// Resolves only after the region reaches `Closed`: body work finished,
    /// remaining children cancelled and drained, finalizers complete.
    /// Use [`Self::close_with_result`] to also inspect the retained runtime
    /// and cleanup outcomes after that barrier.
    ///
    /// # Errors
    ///
    /// Fails closed when no runtime gateway is wired or the owning runtime
    /// is gone before the close command could be enqueued.
    pub async fn close(mut self) -> Result<(), ChildRegionError> {
        // Defuse the Drop backstop FIRST: this structured close is the close
        // the backstop exists to request, so a completed close() must never
        // enqueue a second Close for an already-closing region.
        self.closed = true;
        self.enqueue(RegionCommand::Close {
            region_id: self.region_id,
        })?;
        self.quiescence().await
    }

    /// Begins the close protocol like [`ChildRegion::close`], but waits at
    /// most `bound` on the runtime's clock (virtual time under the lab
    /// runtime) for the region to reach `Closed`.
    /// The clock and timer belong to this region's context, even when the
    /// close is polled outside its runtime or under another ambient context.
    /// A context with no timer driver uses the wall clock.
    ///
    /// Cancellation is cooperative, so `close` waits forever for a task that
    /// never reaches a checkpoint or a cancel-aware await. `close_within`
    /// instead reports [`ChildRegionCloseOutcome::TimedOut`] together with
    /// the tasks still running in the region and its descendants. Those
    /// stragglers are not dropped or detached: the region keeps closing and
    /// still owns them, so an ancestor's close or the root drain finishes
    /// them (br-asupersync-issue65-criticisms-kpmoy5.2.4).
    ///
    /// # Errors
    ///
    /// Fails closed like [`ChildRegion::close`] when no runtime gateway is
    /// wired or the owning runtime is gone before a command could be
    /// enqueued or answered. A runtime capability mask that denies time also
    /// returns [`ChildRegionError::RuntimeUnavailable`]; the drop backstop
    /// still requests the region's close.
    pub async fn close_within(
        mut self,
        bound: Duration,
    ) -> Result<ChildRegionCloseReport, ChildRegionError>
    where
        Caps: crate::cx::cap::HasTime,
    {
        // An absent driver may use the legacy wall-clock fallback; denied
        // time authority must not acquire that fallback implicitly.
        if !self.cx.runtime_mask.has(crate::cx::cap::CapMask::TIME) {
            return Err(ChildRegionError::RuntimeUnavailable);
        }
        let timer = self.cx.timer_driver();
        let started = timer.as_ref().map_or_else(
            crate::time::raw_wall_now,
            crate::time::TimerDriverHandle::now,
        );
        let deadline = started + bound;
        // As in close(): this is the close the Drop backstop exists for.
        self.closed = true;
        self.enqueue(RegionCommand::Close {
            region_id: self.region_id,
        })?;
        let quiescent = {
            let mut closing = self.quiescence();
            let mut deadline_wait = None;
            std::future::poll_fn(|task| {
                // An already-closed region remains quiescent even if this
                // poll happens after the deadline or the bound is zero.
                if let Poll::Ready(closed) = Pin::new(&mut closing).poll(task) {
                    return Poll::Ready(closed.map(|()| true));
                }
                let wait = deadline_wait.get_or_insert_with(|| {
                    timer.as_ref().map_or_else(
                        || crate::time::Sleep::with_wall_clock(deadline),
                        |timer| crate::time::Sleep::with_timer_driver(deadline, timer.clone()),
                    )
                });
                // Closing is cancellation cleanup: only actual expiry, not
                // cancellation of this or an ambient Cx, ends the bound.
                if Pin::new(wait).poll_deadline(task).is_ready() {
                    return Poll::Ready(Ok(self.close_notify.lock().closed));
                }
                Poll::Pending
            })
            .await?
        };
        // Drop the deadline registration before querying stragglers, and use
        // the same captured clock for the entire measurement.
        let finished = timer.as_ref().map_or_else(
            crate::time::raw_wall_now,
            crate::time::TimerDriverHandle::now,
        );
        let elapsed = Duration::from_nanos(finished.duration_since(started));
        let (outcome, stragglers) = if quiescent {
            (ChildRegionCloseOutcome::Quiescent, Vec::new())
        } else {
            (ChildRegionCloseOutcome::TimedOut, self.live_tasks().await?)
        };
        Ok(ChildRegionCloseReport {
            outcome,
            elapsed,
            stragglers,
        })
    }

    /// Waits for this region to reach `Closed`. Runtime teardown wakes the
    /// wait, which then fails closed instead of pending forever when it is
    /// awaited outside the runtime (the werypv shape for monitors).
    fn quiescence(&self) -> RegionQuiescence {
        if let Some(gateway) = &self.gateway {
            let watch = Arc::downgrade(&self.close_notify);
            gateway.mailbox().register_teardown_wake(watch);
        }
        RegionQuiescence {
            state: Arc::clone(&self.close_notify),
            gateway: self.gateway.clone(),
        }
    }

    /// The live tasks of this region and its descendants, as the runtime
    /// sees them now.
    async fn live_tasks(&self) -> Result<Vec<TaskId>, ChildRegionError> {
        let (reply, mut replied) = crate::channel::oneshot::channel();
        self.enqueue(RegionCommand::LiveTasks(RegionLiveTasksQuery::new(
            self.region_id,
            reply,
        )))?;
        replied
            .recv_uninterruptible()
            .await
            .map_err(|_| ChildRegionError::RuntimeUnavailable)
    }
}

impl<Caps> Drop for ChildRegion<Caps> {
    fn drop(&mut self) {
        // Best-effort structured-close backstop: an abandoned handle must not
        // leak live children. Enqueue failures are swallowed because Drop can
        // neither block nor panic (same boundary as handle-cancel enqueue).
        if !self.closed {
            let _ = self.enqueue(RegionCommand::Close {
                region_id: self.region_id,
            });
        }
    }
}

/// Resolves once the observed region reaches terminal `Closed`, or fails
/// closed once the runtime that owns it is gone.
pub(crate) struct RegionQuiescence {
    state: Arc<Mutex<RegionCloseState>>,
    gateway: Option<Arc<SpawnGateway>>,
}

impl RegionQuiescence {
    /// Waits for the region whose close state is `state`, registered for the
    /// runtime teardown wake like [`ChildRegion::close`]'s wait. Used by the
    /// race engine to drain a losing branch's region
    /// (br-asupersync-issue65-criticisms-kpmoy5.2.2).
    pub(crate) fn watch(
        state: &Arc<Mutex<RegionCloseState>>,
        gateway: Option<Arc<SpawnGateway>>,
    ) -> Self {
        if let Some(gateway) = &gateway {
            let watch = Arc::downgrade(state);
            gateway.mailbox().register_teardown_wake(watch);
        }
        Self {
            state: Arc::clone(state),
            gateway,
        }
    }
}

impl Future for RegionQuiescence {
    type Output = Result<(), ChildRegionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let needs_registration = {
            let state = self.state.lock();
            if state.closed {
                return Poll::Ready(Ok(()));
            }
            !state
                .waiters
                .iter()
                .any(|waker| waker.will_wake(cx.waker()))
        };
        if needs_registration {
            // Cloning a RawWaker can reenter the runtime. Both that callback
            // and retirement of a redundant clone must run outside the lock.
            let mut candidate = Some(cx.waker().clone());
            let closed = {
                let mut state = self.state.lock();
                if !state.closed
                    && !state
                        .waiters
                        .iter()
                        .any(|waker| waker.will_wake(cx.waker()))
                {
                    state.waiters.extend(candidate.take());
                }
                state.closed
            };
            drop(candidate);
            if closed {
                return Poll::Ready(Ok(()));
            }
        }
        // Checked after registering: teardown drops the liveness token and
        // then wakes this state's waiters, so a teardown racing this poll is
        // either seen here or wakes the registration above.
        if self
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.liveness_guard().is_none())
        {
            return Poll::Ready(Err(ChildRegionError::RuntimeUnavailable));
        }
        Poll::Pending
    }
}

impl TeardownWake for Mutex<RegionCloseState> {
    fn wake_for_teardown(&self) {
        let waiters = std::mem::take(&mut self.lock().waiters);
        wake_region_waiters(waiters);
    }
}
#[cfg(test)]
#[path = "child_region_inline_tests.rs"]
mod tests;
