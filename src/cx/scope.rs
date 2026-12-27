//! Scope API for spawning work within a region.
//!
//! A `Scope` is the legacy state-threaded surface for registering movable
//! tasks, creating child regions, and registering finalizers. Runtime-wired
//! application code normally spawns through [`Cx`] instead.
//!
//! The `P` parameter is a legacy policy marker; registering a task here does
//! not install a child-completion policy. Use [`Cx::open_policy_region`] for
//! opt-in typed policy members with automatic sibling cancellation and drain.
//!
//! # Choosing a Spawn Surface
//!
//! Asupersync exposes three related paths with deliberately different bounds:
//!
//! | Path | Factory and future | Placement | Typical use |
//! |------|--------------------|-----------|-------------|
//! | [`Cx::spawn`] / [`Cx::spawn_in`] | `Send + 'static` | movable, stealable task | runtime-wired parallel work |
//! | [`Cx::spawn_local`] / [`Cx::spawn_local_in`] | `'static`, but not necessarily `Send` | pinned to the calling owner worker | `Rc`, `RefCell`, and other `!Send` state |
//! | [`Scope::spawn_registered`] | `Send + 'static` | legacy state-threaded movable task | synchronous boot and test paths |
//!
//! Local spawning is thread-local, not borrow-scoped. Its factory and future
//! do **not** require `Send`, but they still require `'static`; stack borrows
//! cannot escape into a spawned task. The call must run on the context's owner
//! runtime worker. Off-worker calls, including calls under the lab runtime and
//! blocking-pool threads, fail with
//! [`SpawnError::LocalSchedulerUnavailable`].
//! A local task is stored on that worker and scheduled through a non-stealable
//! queue, while its output remains `Send + 'static` because the join handle may
//! be awaited from another thread.
//!
//! # Soundness Rules for Movable Tasks
//!
//! [`Scope::spawn_registered`], [`Cx::spawn`], and [`Cx::spawn_in`] enforce the
//! following bounds:
//!
//! | Component | Bound | Rationale |
//! |-----------|-------|-----------|
//! | Factory | `F: Send + 'static` | Factory may be called on any worker |
//! | Future | `Fut: Send + 'static` | Task may migrate between polls |
//! | Output | `Fut::Output: Send + 'static` | Result sent to potentially different thread |
//!
//! ## What Can Be Captured
//!
//! **Allowed captures in Send tasks:**
//! - Owned `'static` data that is `Send` (e.g., `String`, `Vec<T>`, `Arc<T>`)
//! - [`RRef<T>`](crate::types::rref::RRef) handles to region-heap-allocated data
//! - Atomic types (`AtomicU64`, etc.)
//! - Clone'd `Cx` (the capability context)
//!
//! **Disallowed captures:**
//! - Borrowed references (`&T`, `&mut T`) - not `'static`
//! - `Rc<T>`, `RefCell<T>` - not `Send`
//! - Raw pointers (unless wrapped in a `Send` type)
//! - References to stack-local data
//!
//! ## RRef for Region-Owned Data
//!
//! When tasks need to share data within a region without cloning, use the region
//! heap and [`RRef<T>`](crate::types::rref::RRef):
//!
//! ```ignore
//! // Allocate in region heap
//! let index = region.heap_alloc(expensive_data);
//! let rref = RRef::<ExpensiveData>::new(region_id, index);
//!
//! // Pass RRef to task - it's Copy + Send
//! scope.spawn_registered(state, &cx, move |cx| async move {
//!     // Access via region record (requires runtime lookup)
//!     let data = rref.get_via_region(&region_record)?;
//!     process(data).await
//! });
//! ```
//!
//! # Compile-Time Enforcement
//!
//! The bounds are enforced at compile time. Attempting to capture non-Send
//! or non-static data will result in a compilation error:
//!
//! ```compile_fail
//! use std::rc::Rc;
//! use asupersync::cx::{Cx, Scope};
//! use asupersync::runtime::RuntimeState;
//!
//! fn try_capture_rc(scope: &Scope, state: &mut RuntimeState, cx: &Cx) {
//!     let rc = Rc::new(42); // Rc is !Send
//!     scope.spawn_registered(state, cx, move |_| async move {
//!         println!("{}", rc); // ERROR: Rc is not Send
//!     });
//! }
//! ```
//!
//! ```compile_fail
//! use asupersync::cx::{Cx, Scope};
//! use asupersync::runtime::RuntimeState;
//!
//! fn try_capture_borrow(scope: &Scope, state: &mut RuntimeState, cx: &Cx) {
//!     let local = 42;
//!     let reference = &local; // Borrowed, not 'static
//!     scope.spawn_registered(state, cx, move |_| async move {
//!         println!("{}", reference); // ERROR: borrowed data not 'static
//!     });
//! }
//! ```
//!
//! # Lab Runtime Compatibility
//!
//! The state-threaded movable-task path remains deterministic under the lab
//! runtime. [`Cx::spawn_local`] is different: it requires a native owner-worker
//! lane and therefore fails closed with `LocalSchedulerUnavailable` under the
//! lab runtime. Do not replace a movable spawn with `spawn_local` merely to make
//! a test accept a `!Send` future; choose a native owner-worker test when local
//! placement is part of the behavior under test.

use crate::combinator::{Either, Select};
use crate::cx::{Cx, cap};
use crate::record::AdmissionError;
use crate::record::task::TaskState;
use crate::runtime::resource_monitor::RegionPriority;
use crate::runtime::scheduler::three_lane::scheduler_drives_current_task;
use crate::runtime::task_handle::{JoinError, TaskHandle};
use crate::runtime::{RegionCreateError, RuntimeState, SpawnError, StoredTask};
use crate::types::{
    Budget, CancelReason, CapabilityBudget, CapabilityBudgetRequirements, Outcome, PanicPayload,
    Policy, RegionId, TaskId,
};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// A scope for spawning work within a region.
///
/// `P` remains a type marker on this legacy surface. A child error or panic
/// does not apply `P::on_child_outcome` automatically. The additive
/// [`Cx::open_policy_region`] surface provides that typed membership contract.
///
/// The scope provides methods for:
/// - Spawning tasks
/// - Creating child regions
/// - Registering finalizers
/// - Cancelling all children
pub struct Scope<'r, P: Policy = crate::types::policy::FailFast> {
    /// The region this scope belongs to.
    pub(crate) region: RegionId,
    /// The budget for this scope.
    pub(crate) budget: Budget,
    /// The capability/resource budget for this scope.
    pub(crate) capability_budget: CapabilityBudget,
    /// Pending-spawn counter for this scope's region, used by the v2
    /// mailbox spawn path ([`Cx::spawn_in`]) so region close cannot race
    /// ahead of not-yet-admitted spawns. `None` when the scope was built
    /// without runtime wiring (br-asupersync-hwjqyo / A2.2).
    pub(crate) pending_spawns: Option<Arc<crate::record::region::PendingSpawnCounter>>,
    /// Phantom data for the policy type.
    pub(crate) _policy: PhantomData<&'r P>,
}

#[derive(Clone, Copy)]
struct ChildRegionAdmission {
    budget: Budget,
    capability_budget: CapabilityBudget,
    requirements: CapabilityBudgetRequirements,
    priority: RegionPriority,
}

pub(crate) struct CatchUnwind<F> {
    pub(crate) inner: F,
}

impl<F: Future> Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    #[allow(unsafe_code)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `inner` is structurally pinned and never moved out.
        let mut inner = unsafe { self.map_unchecked_mut(|this| &mut this.inner) };
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.as_mut().poll(cx)));
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

pub(crate) fn payload_to_string(payload: &Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

struct RegionRunner<'a, Fut> {
    fut: Pin<&'a mut CatchUnwind<Fut>>,
    state: Option<&'a mut RuntimeState>,
    child_region: RegionId,
}

impl<'a, Fut: Future> Future for RegionRunner<'a, Fut> {
    type Output = (std::thread::Result<Fut::Output>, &'a mut RuntimeState);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this.fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                let state = this.state.take().expect("polled after ready");
                Poll::Ready((res, state))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<Fut> Drop for RegionRunner<'_, Fut> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            let reason = CancelReason::fail_fast().with_region(self.child_region);
            let effects = state.cancel_request(self.child_region, &reason, None);
            state.defer_cancel_dispatch(effects);
            let began_parent = state.region(self.child_region).and_then(|region| {
                let parent = region.parent;
                region.begin_close(None).then_some(parent)
            });
            if let Some(parent) = began_parent {
                state.record_region_close_begin(self.child_region, parent);
            }
            state.advance_region_state(self.child_region);
        }
    }
}

struct RegionCloseFuture {
    state: Arc<crate::sync::pl::Mutex<crate::record::region::RegionCloseState>>,
}

impl Future for RegionCloseFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Cloning and dropping a waker run user code, which may need this
        // region's state: both happen without its lock.
        let mut candidate = Some(cx.waker().clone());
        let mut state = self.state.lock();
        let closed = state.closed;
        if !closed && !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            state.waiters.extend(candidate.take());
        }
        drop(state);
        drop(candidate);
        if closed {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl<'scope, P: Policy> Scope<'scope, P> {
    /// Creates a new scope (internal use).
    #[must_use]
    #[allow(dead_code)]
    #[cfg_attr(feature = "test-internals", visibility::make(pub))]
    pub(crate) fn new(region: RegionId, budget: Budget) -> Self {
        Self::new_with_capability_budget(region, budget, CapabilityBudget::UNSPECIFIED)
    }

    /// Creates a new scope with an explicit capability budget (internal use).
    #[must_use]
    #[allow(dead_code)]
    #[cfg_attr(feature = "test-internals", visibility::make(pub))]
    pub(crate) fn new_with_capability_budget(
        region: RegionId,
        budget: Budget,
        capability_budget: CapabilityBudget,
    ) -> Self {
        Self {
            region,
            budget,
            capability_budget,
            pending_spawns: None,
            _policy: PhantomData,
        }
    }

    /// Attaches the pending-spawn counter for this scope's region (internal
    /// use). The counter must belong to the same region as the scope; it is
    /// cloned from the region record under the state lock at construction
    /// sites (br-asupersync-hwjqyo / A2.2).
    #[must_use]
    #[allow(dead_code)]
    #[cfg_attr(feature = "test-internals", visibility::make(pub))]
    pub(crate) fn with_pending_spawn_counter(
        mut self,
        counter: Option<Arc<crate::record::region::PendingSpawnCounter>>,
    ) -> Self {
        self.pending_spawns = counter;
        self
    }

    /// Returns the pending-spawn counter for this scope's region, if the
    /// scope was built with runtime wiring.
    #[inline]
    pub(crate) fn pending_spawn_counter_handle(
        &self,
    ) -> Option<Arc<crate::record::region::PendingSpawnCounter>> {
        self.pending_spawns.clone()
    }

    /// Returns the region ID for this scope.
    #[must_use]
    pub fn region_id(&self) -> RegionId {
        self.region
    }

    /// Returns the budget for this scope.
    #[must_use]
    pub fn budget(&self) -> Budget {
        self.budget
    }

    /// Returns the capability/resource budget for this scope.
    #[must_use]
    pub fn capability_budget(&self) -> CapabilityBudget {
        self.capability_budget
    }

    /// Execute bounded map tasks in this scope and reduce values in input order.
    ///
    /// The concurrency limit bounds active maps. The separate retained-work
    /// limit also includes completed values waiting for an earlier input, so
    /// out-of-order completion cannot create an unbounded result backlog.
    /// Reduction is a left fold and does not require a commutative reducer or
    /// cloning mapped values. Empty input produces a successful `None`.
    ///
    /// A terminal result is returned only after every admitted child finishes,
    /// including cancellation cleanup. Dropping the execution requests child
    /// cancellation; the owning region still enforces their eventual drain.
    pub async fn map_reduce<I, M, F, T, E, R>(
        &self,
        cx: &Cx,
        limits: crate::combinator::map_reduce::MapReduceLimits,
        inputs: I,
        map: M,
        reduce: R,
    ) -> crate::combinator::map_reduce::MapReduceExecution<T, E>
    where
        I: IntoIterator,
        I::Item: Send + 'static,
        M: Fn(Cx, I::Item) -> F + Send + Sync + 'static,
        F: Future<Output = Outcome<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        R: FnMut(T, T) -> T,
    {
        crate::combinator::map_reduce::execute_map_reduce(cx, self, limits, inputs, map, reduce)
            .await
    }

    /// Maps an asynchronous source with bounded concurrency and ordered reduction.
    ///
    /// This is [`Self::map_reduce`] for a [`crate::stream::Stream`]. Both work
    /// limits apply before polling the source; a pending source parks until a
    /// source, mapper, or cancellation wake. Every admitted mapper is joined
    /// before return, including asynchronous cancellation cleanup. Source and
    /// reducer state may borrow and need not be `Send`.
    ///
    /// Pass a `!Unpin` source through `std::pin::pin!` or `Box::pin`. For whole
    /// operation-subtree drainage, including mapper descendants, use
    /// [`crate::combinator::execute_map_reduce_stream_scoped`].
    pub async fn map_reduce_stream<S, M, F, T, E, R>(
        &self,
        cx: &Cx,
        limits: crate::combinator::map_reduce::MapReduceLimits,
        inputs: S,
        map: M,
        reduce: R,
    ) -> crate::combinator::map_reduce::MapReduceExecution<T, E>
    where
        S: crate::stream::Stream + Unpin,
        S::Item: Send + 'static,
        M: Fn(Cx, S::Item) -> F + Send + Sync + 'static,
        F: Future<Output = Outcome<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        R: FnMut(T, T) -> T,
    {
        crate::combinator::map_reduce::execute_map_reduce_stream(
            cx, self, limits, inputs, map, reduce,
        )
        .await
    }

    // =========================================================================
    // Task Spawning
    // =========================================================================

    /// Builds a task handle and stored future within this scope's region.
    ///
    /// This is the **Task Tier** spawn method for parallel execution. The task
    /// may migrate between worker threads, so all captured data must be thread-safe.
    ///
    /// The task will be owned by the region and will be cancelled if the
    /// region is cancelled. The returned `TaskHandle` can be used to await
    /// the task's result.
    ///
    /// # Arguments
    ///
    /// * `state` - The runtime state
    /// * `cx` - The capability context (used for tracing/authorization)
    /// * `f` - A closure that produces the future, receiving the new task's `Cx`
    ///
    /// # Returns
    ///
    /// A `TaskHandle<T>` that can be used to await the task's result.
    ///
    /// # Soundness Rules (Type Bounds)
    ///
    /// The following bounds encode the soundness rules for Send tasks:
    ///
    /// * `F: FnOnce(Cx) -> Fut + Send + 'static` - Factory called on any worker
    /// * `Fut: Future + Send + 'static` - Task may migrate between polls
    /// * `Fut::Output: Send + 'static` - Result crosses thread boundary
    ///
    /// These bounds ensure captured data can safely cross thread boundaries.
    /// Use [`RRef<T>`](crate::types::rref::RRef) for region-heap-allocated data.
    ///
    /// # Allowed Captures
    ///
    /// | Type | Allowed | Reason |
    /// |------|---------|--------|
    /// | `String`, `Vec<T>`, owned data | ✅ | Send + 'static by ownership |
    /// | `Arc<T>` where T: Send + Sync | ✅ | Thread-safe shared ownership |
    /// | `RRef<T>` | ✅ | Region-heap reference, Copy + Send |
    /// | `Cx` (cloned) | ✅ | Capability context is Send + Sync |
    /// | `Rc<T>`, `RefCell<T>` | ❌ | Not Send |
    /// | `&T`, `&mut T` | ❌ | Not 'static |
    ///
    /// # Example
    ///
    /// ```ignore
    /// let handle = scope.spawn_registered(&mut state, &cx, |cx| async move {
    ///     cx.trace("Child task running");
    ///     compute_value().await
    /// });
    ///
    /// let result = handle.join(&cx).await?;
    /// ```
    ///
    /// # Example with RRef
    ///
    /// ```ignore
    /// // Allocate expensive data in region heap
    /// let index = region_record.heap_alloc(vec![1, 2, 3, 4, 5]);
    /// let rref = RRef::<Vec<i32>>::new(region_id, index);
    ///
    /// // RRef is Copy + Send, can be captured by multiple tasks
    /// scope.spawn_registered(&mut state, &cx, move |cx| async move {
    ///     // Would access via runtime state in real code
    ///     process_data(rref).await
    /// });
    /// ```
    ///
    /// # Compile-Time Errors
    ///
    /// Attempting to capture `!Send` types fails at compile time:
    ///
    /// ```compile_fail,E0277
    /// # // This test demonstrates that Rc cannot be captured
    /// use std::rc::Rc;
    /// fn require_send<T: Send>(_: &T) {}
    /// fn test_rc_rejected<'r, P: asupersync::types::Policy>(
    ///     scope: &asupersync::cx::Scope<'r, P>,
    ///     state: &mut asupersync::runtime::RuntimeState,
    ///     cx: &asupersync::cx::Cx,
    /// ) {
    ///     let rc = Rc::new(42);
    ///     require_send(&rc);
    ///     let _ = scope.spawn_registered(state, cx, move |_| async move {
    ///         let _ = rc;  // Rc<i32> is not Send
    ///     });
    /// }
    /// ```
    ///
    /// Attempting to capture non-`'static` references fails:
    ///
    /// ```compile_fail,E0597
    /// # // This test demonstrates that borrowed data cannot be captured
    /// fn require_static<T: 'static>(_: T) {}
    /// fn test_borrow_rejected<'r, P: asupersync::types::Policy>(
    ///     scope: &asupersync::cx::Scope<'r, P>,
    ///     state: &mut asupersync::runtime::RuntimeState,
    ///     cx: &asupersync::cx::Cx,
    /// ) {
    ///     let local = 42;
    ///     let borrow = &local;
    ///     require_static(borrow);
    ///     let _ = scope.spawn_registered(state, cx, move |_| async move {
    ///         let _ = borrow;  // &i32 is not 'static
    ///     });
    /// }
    /// ```
    fn create_stored_task<F, Fut, Caps>(
        &self,
        state: &mut RuntimeState,
        cx: &Cx<Caps>,
        f: F,
    ) -> Result<(TaskHandle<Fut::Output>, StoredTask), SpawnError>
    where
        Caps: cap::HasSpawn + Send + Sync + 'static,
        F: FnOnce(Cx<Caps>) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        // Create task record
        self.verify_spawn_access(state, cx)?;
        let task_id = self.create_task_record(state)?;

        let (child_cx, child_cx_full) = self.build_child_task_cx(state, cx, task_id);

        // Create the inseparable terminal-publication capability and handle.
        let (tx, handle) = crate::runtime::task_handle::task_handle_channel::<Fut::Output>(
            task_id,
            Arc::downgrade(&child_cx.inner),
        );

        // Set the shared inner state in the TaskRecord
        // This links the user-facing Cx to the runtime's TaskRecord
        if let Some(record) = state.task_mut(task_id) {
            record.set_cx_inner(child_cx.inner.clone());
            record.set_cx(child_cx_full.clone());
        }
        let spawned_at = state
            .timer_driver()
            .map_or(state.now, crate::time::TimerDriverHandle::now);
        let spawn_effects = state.prepare_task_spawn_effects(
            task_id,
            self.region,
            self.budget,
            crate::runtime::state::TaskSpawnSource::Scope,
            spawned_at,
        );

        // br-asupersync-qg5th0: result delivery goes through the shared
        // Cx-independent terminal publisher instead of
        // `tx.send(&cx_for_send, ...)`. The wrapped future runs under the
        // task's own Cx, which gets cancelled on `handle.abort()` or region
        // cancel. Routing terminal bookkeeping through that same Cx caused
        // the send itself to fail with `SendError::Cancelled`, erasing both
        // typed cancellation results and panic attribution. This legacy path's
        // established policy lets every returned value win; only the transport
        // of that decision needed correction.

        // Factory construction is intentionally inside the first poll. By then
        // `spawn_registered` has stored this future, and no caller-owned state
        // lock is held by the task executor. CatchUnwind covers both factory
        // construction and the produced future, so a factory panic becomes the
        // task's terminal outcome instead of orphaning a Created record.
        let wrapped = async move {
            spawn_effects.dispatch();
            let result_result = CatchUnwind {
                inner: async move { f(child_cx).await },
            }
            .await;
            match result_result {
                Ok(result) => {
                    // The legacy Scope contract unconditionally preserves a
                    // value returned by user code. It therefore needs no
                    // per-poll cancellation observer; only Cx-independent
                    // terminal publication is required here.
                    crate::runtime::task_handle::publish_terminal_result(tx, Ok(result));
                    crate::types::Outcome::Ok(())
                }
                Err(payload) => {
                    let msg = payload_to_string(&payload);
                    drop(payload);
                    let panic_payload = PanicPayload::new(msg);
                    crate::runtime::task_handle::publish_terminal_result(
                        tx,
                        Err(JoinError::Panicked(panic_payload.clone())),
                    );
                    crate::types::Outcome::Panicked(panic_payload)
                }
            }
        };

        // Create stored task with task_id for poll tracing
        let stored = StoredTask::new_with_id(wrapped, task_id);

        Ok((handle, stored))
    }

    /// Spawns a task and registers it synchronously with the runtime state.
    ///
    /// This legacy state-threaded path combines `spawn()` with
    /// `RuntimeState::store_spawned_task()` and returns a canonical task id
    /// immediately. Keep it for synchronous boot/test paths that must inspect
    /// the task record before scheduler admission. Runtime-wired call sites
    /// that do not require inline start-failure observation should use
    /// [`Cx::spawn_registered_in`], which registers through the v2 spawn
    /// gateway without passing `&mut RuntimeState`.
    ///
    /// # Arguments
    ///
    /// * `state` - The runtime state (for immediate task storage)
    /// * `cx` - The capability context (for creating child context)
    /// * `f` - A closure that produces the future, receiving the new task's `Cx`
    ///
    /// # Returns
    ///
    /// A `TaskHandle<T>` for awaiting the task's result.
    ///
    /// # Cancellation result
    ///
    /// This legacy API preserves its established behavior: any value actually
    /// returned by user code wins over a cancellation request, including when
    /// the first poll begins after cancellation or the future never calls a
    /// cancellation checkpoint. New runtime-wired code should prefer
    /// [`Cx::spawn_registered_in`], whose pre-first-poll cancellation remains
    /// an outer task cancellation while preserving a returned value only after
    /// user code acknowledges cancellation.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let handle = scope.spawn_registered(&mut state, &cx, |cx| async move {
    ///     cx.trace("Child task running");
    ///     compute_value().await
    /// })?;
    ///
    /// let result = handle.join(&cx).await?;
    /// ```
    pub fn spawn_registered<F, Fut, Caps>(
        &self,
        state: &mut RuntimeState,
        cx: &Cx<Caps>,
        f: F,
    ) -> Result<TaskHandle<Fut::Output>, SpawnError>
    where
        Caps: cap::HasSpawn + Send + Sync + 'static,
        F: FnOnce(Cx<Caps>) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let (handle, stored) = self.create_stored_task(state, cx, f)?;
        state.store_spawned_task(handle.task_id(), stored);
        Ok(handle)
    }

    // =========================================================================
    // Child Regions
    // =========================================================================

    /// Creates a child region and runs the provided future within a child scope.
    ///
    /// The child region inherits the parent's budget by default. Use
    /// [`Scope::region_with_budget`] to tighten constraints for the child.
    ///
    /// The returned outcome is the result of the body future. After the body
    /// completes, the child region begins its close sequence and advances until
    /// it can close (assuming all child tasks have completed and obligations are resolved).
    ///
    /// # Errors
    ///
    /// Returns [`RegionCreateError`] if the parent is closed, missing, or at capacity.
    pub async fn region<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        cx: &Cx<Caps>,
        policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        self.region_with_budget(state, cx, self.budget, policy, f)
            .await
    }

    /// Creates a child region with an explicit budget (met with the parent budget).
    ///
    /// The effective budget is `parent.meet(child)` to ensure nested scopes can
    /// never relax constraints.
    pub async fn region_with_budget<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        _cx: &Cx<Caps>,
        budget: Budget,
        _policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        self.region_with_budget_and_priority(state, _cx, budget, RegionPriority::Normal, _policy, f)
            .await
    }

    /// Creates a child region with an explicit resource-pressure priority.
    ///
    /// The child inherits this scope's scheduler and capability budgets while
    /// classifying the admission request before pressure checks run.
    pub async fn region_with_priority<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        _cx: &Cx<Caps>,
        priority: RegionPriority,
        _policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        self.region_with_budget_and_priority(state, _cx, self.budget, priority, _policy, f)
            .await
    }

    /// Creates a child region with explicit scheduler budget and pressure priority.
    pub async fn region_with_budget_and_priority<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        _cx: &Cx<Caps>,
        budget: Budget,
        priority: RegionPriority,
        _policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        self.region_with_child_admission(
            state,
            _cx,
            ChildRegionAdmission {
                budget,
                capability_budget: CapabilityBudget::UNSPECIFIED,
                requirements: CapabilityBudgetRequirements::NONE,
                priority,
            },
            _policy,
            f,
        )
        .await
    }

    /// Build a streaming pipeline whose workers belong to this scope.
    ///
    /// Every edge has an explicit capacity. The total in-flight limit holds
    /// each input's credit until the asynchronous sink acknowledges it,
    /// including time spent queued, transforming, or awaiting consumption.
    /// Append typed stages with `then` and start execution with `run`; building
    /// the pipeline alone spawns no tasks. With no stages, inputs stream
    /// directly to the sink.
    pub fn pipeline<I, E>(
        &self,
        cx: &Cx,
        config: crate::combinator::pipeline::PipelineExecutionConfig,
        inputs: I,
    ) -> crate::combinator::pipeline::PipelineExecution<'scope, I, I::Item, E, P>
    where
        I: IntoIterator,
        I::Item: Send + 'static,
        E: Send + 'static,
    {
        crate::combinator::pipeline::PipelineExecution::new(self, cx, inputs, config)
    }

    /// Creates a child region with explicit scheduler and capability budgets.
    ///
    /// Both budgets inherit from the parent scope and can only be tightened by
    /// the child-supplied envelopes. Required capability dimensions fail closed
    /// if neither the parent nor child supplies a non-exhausted envelope.
    pub async fn region_with_budget_and_capability_budget<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        _cx: &Cx<Caps>,
        budget: Budget,
        capability_budget: CapabilityBudget,
        requirements: CapabilityBudgetRequirements,
        _policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        self.region_with_child_admission(
            state,
            _cx,
            ChildRegionAdmission {
                budget,
                capability_budget,
                requirements,
                priority: RegionPriority::Normal,
            },
            _policy,
            f,
        )
        .await
    }

    async fn region_with_child_admission<P2, F, Fut, T, Caps>(
        &self,
        state: &mut RuntimeState,
        _cx: &Cx<Caps>,
        admission: ChildRegionAdmission,
        _policy: P2,
        f: F,
    ) -> Result<Outcome<T, P2::Error>, RegionCreateError>
    where
        P2: Policy,
        F: FnOnce(Scope<'_, P2>, &mut RuntimeState) -> Fut,
        Fut: Future<Output = Outcome<T, P2::Error>>,
    {
        // A scope may be narrower than its owning region. Carry those
        // context-only constraints into admission before the runtime meets
        // the request with the parent region's authoritative envelopes.
        let child_region = state.create_child_region_with_capability_budget_and_priority(
            self.region,
            self.budget.meet(admission.budget),
            self.capability_budget.meet(admission.capability_budget),
            admission.requirements,
            admission.priority,
        )?;
        let child_budget = state
            .region(child_region)
            .map_or(self.budget, crate::record::RegionRecord::budget);
        let child_capability_budget = state.region(child_region).map_or(
            self.capability_budget,
            crate::record::RegionRecord::capability_budget,
        );
        let child_pending = state
            .region(child_region)
            .map(crate::record::RegionRecord::pending_spawn_handle);
        let child_scope = Scope::<P2>::new_with_capability_budget(
            child_region,
            child_budget,
            child_capability_budget,
        )
        .with_pending_spawn_counter(child_pending);

        let fut_result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(child_scope, &mut *state)));

        let fut = match fut_result {
            Ok(fut) => fut,
            Err(payload) => {
                let reason = CancelReason::fail_fast().with_region(child_region);
                let cancel_effects = state.cancel_request(child_region, &reason, None);

                // Factory panicked after `create_stored_task(...)` returned the
                // `(TaskHandle, StoredTask)` pair but before the StoredTask
                // was scheduled. The matching TaskRecord is orphaned in
                // `TaskState::Created` — no executor will ever poll it, so
                // `region.task_count()` stays > 0 and `advance_region_state`
                // loops forever in Closing. Rip out any such never-polled
                // records bound to this child region so the region can reach
                // Finalizing and the surrounding close future can complete.
                //
                // br-asupersync-qg5th0: the `cancel_request` call above
                // transitions every region task from `Created` into
                // `CancelRequested { .. }` before this filter runs, so
                // matching on `Created` alone misses orphans whose state
                // was just bumped by the cancel pass. An unpolled task can
                // only ever reach `Created` or `CancelRequested` — anything
                // beyond requires the task to have been polled at least
                // once (which means `cancel_request` reached the executor,
                // which means the StoredTask was scheduled, which is
                // exactly what an orphan is not). Match both variants so
                // the orphan reap is robust to the cancel pass that
                // immediately precedes it.
                let orphan_task_ids: Vec<TaskId> = state
                    .tasks_iter()
                    .filter_map(|(_, t)| {
                        if t.owner == child_region
                            && matches!(
                                t.state,
                                TaskState::Created | TaskState::CancelRequested { .. }
                            )
                        {
                            Some(t.id)
                        } else {
                            None
                        }
                    })
                    .collect();
                for task_id in orphan_task_ids {
                    state.record_forced_task_retirement(task_id, child_region);
                    if let Some(region) = state.region(child_region) {
                        region.remove_task(task_id);
                    }
                    state.recycle_task(task_id);
                }

                let began_parent = state.region(child_region).and_then(|region| {
                    let parent = region.parent;
                    region.begin_close(None).then_some(parent)
                });
                if let Some(parent) = began_parent {
                    state.record_region_close_begin(child_region, parent);
                }
                state.advance_region_state(child_region);
                let (_, cancel_wakes) = cancel_effects.into_parts();
                cancel_wakes.suppress();
                std::panic::resume_unwind(payload);
            }
        };

        let pinned_fut = std::pin::pin!(CatchUnwind { inner: fut });

        let runner = RegionRunner {
            fut: pinned_fut,
            state: Some(state),
            child_region,
        };

        let (result, state) = runner.await;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(payload) => {
                let msg = payload_to_string(&payload);
                Outcome::Panicked(PanicPayload::new(msg))
            }
        };

        let began_parent = match &outcome {
            Outcome::Ok(_) => state.region(child_region).and_then(|region| {
                let parent = region.parent;
                region.begin_close(None).then_some(parent)
            }),
            Outcome::Cancelled(reason) => {
                let effects = state.cancel_request(child_region, reason, None);
                state.defer_cancel_dispatch(effects);
                state.region(child_region).and_then(|region| {
                    let parent = region.parent;
                    region.begin_close(None).then_some(parent)
                })
            }
            Outcome::Err(_) | Outcome::Panicked(_) => {
                let reason = CancelReason::fail_fast().with_region(child_region);
                let effects = state.cancel_request(child_region, &reason, None);
                state.defer_cancel_dispatch(effects);
                state.region(child_region).and_then(|region| {
                    let parent = region.parent;
                    region.begin_close(None).then_some(parent)
                })
            }
        };
        if let Some(parent) = began_parent {
            state.record_region_close_begin(child_region, parent);
        }

        let close_notify = state.region(child_region).map(|r| r.close_notify.clone());
        state.advance_region_state(child_region);

        if let Some(notify) = close_notify {
            RegionCloseFuture { state: notify }.await;
        }

        Ok(outcome)
    }

    // =========================================================================
    // Combinators
    // =========================================================================

    /// Joins two tasks, waiting for both to complete.
    ///
    /// This method waits for both tasks to complete, regardless of their outcome.
    /// It returns a tuple of results.
    ///
    /// # Example
    /// ```ignore
    /// let h1 = scope.spawn_registered(...);
    /// let h2 = scope.spawn_registered(...);
    /// let (r1, r2) = scope.join(cx, h1, h2).await;
    /// ```
    pub async fn join<T1, T2>(
        &self,
        cx: &Cx,
        mut h1: TaskHandle<T1>,
        mut h2: TaskHandle<T2>,
    ) -> (Result<T1, JoinError>, Result<T2, JoinError>) {
        let mut f1 = h1.join(cx);
        let mut f2 = h2.join(cx);
        let r1 = std::pin::Pin::new(&mut f1).await;
        let r2 = std::pin::Pin::new(&mut f2).await;
        (r1, r2)
    }

    /// Records the start of a race whose participants must all drain.
    fn record_loser_drain_start(&self, cx: &Cx, participants: Vec<TaskId>) -> Option<u64> {
        let time = cx.now_for_observability();
        cx.loser_drain_history_handle()
            .map(|history| history.record_race_start(self.region, participants, time))
    }

    fn record_loser_drain_task_complete(cx: &Cx, task: TaskId) {
        if let Some(history) = cx.loser_drain_history_handle() {
            history.record_task_complete(task, cx.now_for_observability());
        }
    }

    fn record_loser_drain_complete(cx: &Cx, race_id: Option<u64>, winner: TaskId) {
        if let (Some(race_id), Some(history)) = (race_id, cx.loser_drain_history_handle()) {
            history.record_race_complete(race_id, winner, cx.now_for_observability());
        }
    }

    async fn drain_owner_cancelled_race<T>(
        cx: &Cx,
        handles: &mut [TaskHandle<T>],
        participants: &[TaskId],
        race_id: Option<u64>,
        reason: CancelReason,
    ) -> JoinError {
        // Publish every cancellation before joining any participant: one
        // branch's cleanup may depend on another first observing the request.
        for handle in handles.iter() {
            if !handle.is_finished() {
                handle.abort_with_reason(reason.clone());
            }
        }
        let mut terminal = JoinError::Cancelled(reason);
        for (handle, &participant) in handles.iter_mut().zip(participants) {
            let result = handle.join(cx).await;
            Self::record_loser_drain_task_complete(cx, participant);
            if let Err(JoinError::Panicked(payload)) = result {
                if !matches!(terminal, JoinError::Panicked(_)) {
                    terminal = JoinError::Panicked(payload);
                }
            }
        }
        if let (Some(race_id), Some(history)) = (race_id, cx.loser_drain_history_handle()) {
            history.record_race_cancelled(race_id, cx.task_id(), cx.now_for_observability());
        }
        terminal
    }

    fn best_effort_poll_loser_join<T>(cx: &Cx, handle: &mut TaskHandle<T>) -> bool {
        let mut drain = std::pin::pin!(handle.join(cx));
        let waker = std::task::Waker::noop();
        let mut poll_cx = std::task::Context::from_waker(waker);
        matches!(drain.as_mut().poll(&mut poll_cx), Poll::Ready(_))
    }

    /// Races two task handles and returns the winner while draining the loser.
    ///
    /// If the owner observes cancellation before a branch completes, both
    /// branches receive its reason and are drained before returning cancellation.
    /// A panic during drain takes precedence. Cancellation masking is respected;
    /// cancellation after a winner was selected does not replace that result.
    ///
    /// Loser cancellation targets each handle's task. A task that awaits on a
    /// captured parent context never observes it, and the drain waits until
    /// that task finishes on its own; spawn each branch with the context its
    /// spawn closure receives.
    ///
    /// # Example
    /// ```ignore
    /// let h1 = scope.spawn_registered(state, cx, |child| async move { work_a(&child).await })?;
    /// let h2 = scope.spawn_registered(state, cx, |child| async move { work_b(&child).await })?;
    /// match scope.race(cx, h1, h2).await {
    ///     Ok(val) => println!("Winner result: {val}"),
    ///     Err(e) => println!("Race failed: {e}"),
    /// }
    /// ```
    pub async fn race<T>(
        &self,
        cx: &Cx,
        mut h1: TaskHandle<T>,
        mut h2: TaskHandle<T>,
    ) -> Result<T, JoinError> {
        // Mailbox handles change from provisional to arena IDs at admission.
        // Use the identities recorded at race start for every history event.
        let first_task = h1.task_id();
        let second_task = h2.task_id();
        let race_id = self.record_loser_drain_start(cx, vec![first_task, second_task]);
        let winner = {
            let f1 = h1.join_with_drop_reason(cx, CancelReason::race_loser());
            let mut f1 = std::pin::pin!(f1);
            let f2 = h2.join_with_drop_reason(cx, CancelReason::race_loser());
            let mut f2 = std::pin::pin!(f2);
            let decision = {
                let mut selection = std::pin::pin!(Select::new(f1.as_mut(), f2.as_mut()));
                let mut cancelled = cx.cancelled();
                std::future::poll_fn(|poll_cx| {
                    if let Poll::Ready(result) = selection.as_mut().poll(poll_cx) {
                        return Poll::Ready(Ok(result));
                    }
                    cancelled.subscribe(poll_cx.waker());
                    if cx.is_cancel_requested() && cx.checkpoint().is_err() {
                        return Poll::Ready(Err(cx
                            .cancel_reason()
                            .unwrap_or_else(|| CancelReason::user("race owner cancelled"))));
                    }
                    Poll::Pending
                })
                .await
            };
            if decision.is_err() {
                // Dropping an armed join would publish RaceLost before the
                // owner's reason, which cannot replace it when less severe.
                f1.defuse_drop_abort();
                f2.defuse_drop_abort();
            }
            decision
        };
        let winner = match winner {
            Ok(result) => result.map_err(|_| JoinError::PolledAfterCompletion)?,
            Err(reason) => {
                return Err(Self::drain_owner_cancelled_race(
                    cx,
                    &mut [h1, h2],
                    &[first_task, second_task],
                    race_id,
                    reason,
                )
                .await);
            }
        };

        match winner {
            Either::Left(res) => {
                Self::record_loser_drain_task_complete(cx, first_task);
                if matches!(&res, Err(JoinError::Panicked(_))) && !scheduler_drives_current_task() {
                    // In direct block_on tests there is no scheduler driving the
                    // loser task after the winner panic surfaces. Best-effort poll
                    // once so a cooperative loser can observe cancellation, then
                    // preserve the winner panic without deadlocking the test.
                    // Only a drain that happened is recorded (bi2462.101).
                    if Self::best_effort_poll_loser_join(cx, &mut h2) {
                        Self::record_loser_drain_task_complete(cx, second_task);
                        Self::record_loser_drain_complete(cx, race_id, first_task);
                    }
                    return res;
                }
                let loser_res = h2.join(cx).await;
                Self::record_loser_drain_task_complete(cx, second_task);
                Self::record_loser_drain_complete(cx, race_id, first_task);
                if let Err(JoinError::Panicked(p)) = res {
                    Err(JoinError::Panicked(p))
                } else if let Err(JoinError::Panicked(p)) = loser_res {
                    Err(JoinError::Panicked(p))
                } else {
                    res
                }
            }
            Either::Right(res) => {
                Self::record_loser_drain_task_complete(cx, second_task);
                if matches!(&res, Err(JoinError::Panicked(_))) && !scheduler_drives_current_task() {
                    // See the left-branch comment above.
                    if Self::best_effort_poll_loser_join(cx, &mut h1) {
                        Self::record_loser_drain_task_complete(cx, first_task);
                        Self::record_loser_drain_complete(cx, race_id, second_task);
                    }
                    return res;
                }
                let loser_res = h1.join(cx).await;
                Self::record_loser_drain_task_complete(cx, first_task);
                Self::record_loser_drain_complete(cx, race_id, second_task);
                if let Err(JoinError::Panicked(p)) = res {
                    Err(JoinError::Panicked(p))
                } else if let Err(JoinError::Panicked(p)) = loser_res {
                    Err(JoinError::Panicked(p))
                } else {
                    res
                }
            }
        }
    }

    /// Hedges a primary operation with a backup operation.
    ///
    /// 1. Spawns the primary task immediately.
    /// 2. Waits for the delay.
    /// 3. If primary finishes before delay: returns primary result.
    /// 4. If delay fires: spawns backup task and races them.
    ///
    /// The loser is cancelled and drained. Owner cancellation during the delay
    /// cancels and drains the primary without starting the backup. After the
    /// backup starts, cancellation and winner precedence follow [`Self::race`].
    ///
    /// # Arguments
    /// * `state` - The runtime state
    /// * `cx` - The capability context
    /// * `delay` - The hedge delay
    /// * `primary` - The primary future factory
    /// * `backup` - The backup future factory
    ///
    /// # Returns
    /// `Ok(T)` if successful, `Err(JoinError)` if failed/cancelled.
    pub async fn hedge<F1, Fut1, F2, Fut2, T>(
        &self,
        state: &mut RuntimeState,
        cx: &Cx,
        delay: std::time::Duration,
        primary: F1,
        backup: F2,
    ) -> Result<T, JoinError>
    where
        F1: FnOnce(Cx) -> Fut1 + Send + 'static,
        Fut1: Future<Output = T> + Send + 'static,
        F2: FnOnce(Cx) -> Fut2 + Send + 'static,
        Fut2: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        use crate::combinator::Either;
        // 1. Spawn primary
        let mut h1 = self
            .spawn_registered(state, cx, primary)
            .map_err(|err| JoinError::Cancelled(spawn_error_to_cancel_reason(err)))?;

        // 2. Race primary vs delay.
        // Scope the pinned join future so we can safely reuse h1 afterwards.
        let primary_or_delay = {
            let f1_primary = h1.join(cx);
            let mut f1_primary = std::pin::pin!(f1_primary);

            let now = cx
                .timer_driver()
                .map_or_else(crate::time::wall_now, |d| d.now());
            let sleep_fut = crate::time::sleep(now, delay);
            let mut sleep_pinned = std::pin::pin!(sleep_fut);

            let res = {
                let mut cancelled = cx.cancelled();
                std::future::poll_fn(|poll_cx| {
                    // A ready primary wins even when cancellation also wakes
                    // Sleep. Poll it explicitly before either decision so an
                    // alternating Select cannot skip an already-ready result.
                    if let Poll::Ready(result) = f1_primary.as_mut().poll(poll_cx) {
                        return Poll::Ready(Ok(Either::Left(result)));
                    }
                    cancelled.subscribe(poll_cx.waker());
                    if cx.is_cancel_requested() && cx.checkpoint().is_err() {
                        return Poll::Ready(Err(cx
                            .cancel_reason()
                            .unwrap_or_else(|| CancelReason::user("hedge owner cancelled"))));
                    }
                    if sleep_pinned.as_mut().poll(poll_cx).is_ready() {
                        // Cancellation can also arrive during the timer poll.
                        if cx.is_cancel_requested() && cx.checkpoint().is_err() {
                            return Poll::Ready(Err(cx
                                .cancel_reason()
                                .unwrap_or_else(|| CancelReason::user("hedge owner cancelled"))));
                        }
                        return Poll::Ready(Ok(Either::Right(())));
                    }
                    Poll::Pending
                })
                .await
            };
            if res.is_err() || matches!(res, Ok(Either::Right(()))) {
                f1_primary.defuse_drop_abort();
            }
            res
        };
        let primary_or_delay = match primary_or_delay {
            Ok(result) => result,
            Err(reason) => {
                let participants = [h1.task_id()];
                let race_id = self.record_loser_drain_start(cx, participants.to_vec());
                return Err(Self::drain_owner_cancelled_race(
                    cx,
                    &mut [h1],
                    &participants,
                    race_id,
                    reason,
                )
                .await);
            }
        };

        match primary_or_delay {
            Either::Left(res) => {
                // Primary finished first
                res
            }
            Either::Right(()) => {
                // Timeout fired. Spawn backup.
                let h2 = match self.spawn_registered(state, cx, backup) {
                    Ok(handle) => handle,
                    Err(spawn_err) => {
                        // Cancellation can arrive between selecting the delay and
                        // admitting its backup. Preserve the owner attribution and
                        // full drain guarantee on that refusal as well.
                        if cx.is_cancel_requested() && cx.checkpoint().is_err() {
                            let participants = [h1.task_id()];
                            let race_id = self.record_loser_drain_start(cx, participants.to_vec());
                            let reason = cx
                                .cancel_reason()
                                .unwrap_or_else(|| CancelReason::user("hedge owner cancelled"));
                            return Err(Self::drain_owner_cancelled_race(
                                cx,
                                &mut [h1],
                                &participants,
                                race_id,
                                reason,
                            )
                            .await);
                        }
                        // Backup admission failed after primary already started.
                        // Request cancellation on primary to avoid orphaned work.
                        let reason = spawn_error_to_cancel_reason(spawn_err);
                        h1.abort_with_reason(reason.clone());

                        if scheduler_drives_current_task() {
                            // In scheduler-backed runtime execution, fully drain the
                            // cancelled primary before returning.
                            match h1.join(cx).await {
                                Ok(res) => return Ok(res),
                                Err(JoinError::Panicked(p)) => return Err(JoinError::Panicked(p)),
                                Err(JoinError::Cancelled(_) | JoinError::PolledAfterCompletion) => {
                                }
                            }
                        } else {
                            // In no-scheduler contexts (e.g. direct unit-test block_on),
                            // full join can deadlock because nothing drives stored tasks.
                            // Keep this as best-effort and return promptly.
                            let mut drain = std::pin::pin!(h1.join(cx));
                            let waker = std::task::Waker::noop();
                            let mut poll_cx = Context::from_waker(waker);
                            match drain.as_mut().poll(&mut poll_cx) {
                                std::task::Poll::Ready(Ok(res)) => return Ok(res),
                                std::task::Poll::Ready(Err(JoinError::Panicked(p))) => {
                                    return Err(JoinError::Panicked(p));
                                }
                                _ => {}
                            }
                        }

                        return Err(JoinError::Cancelled(reason));
                    }
                };

                self.race(cx, h1, h2).await
            }
        }
    }

    /// Races multiple tasks, waiting for the first to complete.
    ///
    /// The winner's result is returned. Losers are cancelled and drained.
    /// Owner cancellation before selection cancels every unfinished participant
    /// with the owner's reason and drains all of them. A panic during that drain
    /// takes precedence over cancellation. A same-poll ready branch wins over
    /// owner cancellation; cancellation masking is respected.
    ///
    /// As with [`Scope::race`], a participant must observe cancellation on its
    /// own task context; one awaiting on a captured parent context is never
    /// reached by loser cancellation, and the drain waits until it finishes.
    /// [`Diagnostics::find_stalled_race_drains`](crate::observability::Diagnostics::find_stalled_race_drains)
    /// reports such races.
    ///
    /// # Arguments
    /// * `cx` - The capability context
    /// * `handles` - Vector of task handles to race
    ///
    /// # Returns
    /// `Ok((value, index))` if the winner succeeded.
    /// `Err(e)` if the winner failed (error/cancel/panic).
    pub async fn race_all<T>(
        &self,
        cx: &Cx,
        handles: Vec<TaskHandle<T>>,
    ) -> Result<(T, usize), JoinError> {
        self.race_all_with_regions(cx, handles, None).await
    }

    pub(crate) async fn race_all_with_regions<T>(
        &self,
        cx: &Cx,
        handles: Vec<TaskHandle<T>>,
        regions: Option<&super::race_factory::BranchRegions>,
    ) -> Result<(T, usize), JoinError> {
        let mut handles = handles;
        if handles.is_empty() {
            return Err(JoinError::Cancelled(
                cx.empty_race_cancellation("race_all cancelled").await,
            ));
        }
        // Keep the start IDs even when mailbox admission replaces a handle's
        // provisional identity while its join future is pending.
        let participant_tasks: Vec<_> = handles.iter().map(TaskHandle::task_id).collect();
        let race_id = self.record_loser_drain_start(cx, participant_tasks.clone());

        let mut futures: Vec<_> = handles
            .iter_mut()
            .map(|h| h.join_with_drop_reason(cx, CancelReason::race_loser()))
            .collect();
        let mut ready_results: Vec<Option<Result<T, JoinError>>> = std::iter::repeat_with(|| None)
            .take(futures.len())
            .collect();

        // Poll every candidate in each round and keep all same-round ready
        // outcomes. This prevents losing loser panic outcomes when multiple
        // tasks become ready in the same poll.
        let selection = {
            let mut cancelled = cx.cancelled();
            std::future::poll_fn(|poll_cx| {
                let mut newly_ready = Vec::new();

                for (i, future) in futures.iter_mut().enumerate() {
                    if ready_results[i].is_some() {
                        continue;
                    }
                    if let Poll::Ready(res) = std::pin::Pin::new(future).poll(poll_cx) {
                        ready_results[i] = Some(res);
                        newly_ready.push(i);
                    }
                }

                if !newly_ready.is_empty() {
                    // Keep same-round completion and fair winner selection
                    // ahead of owner cancellation, as on the two-task path.
                    let chosen = newly_ready[cx.random_usize(newly_ready.len())];
                    return Poll::Ready(Ok(chosen));
                }
                cancelled.subscribe(poll_cx.waker());
                if cx.is_cancel_requested() && cx.checkpoint().is_err() {
                    return Poll::Ready(Err(cx
                        .cancel_reason()
                        .unwrap_or_else(|| CancelReason::user("race_all owner cancelled"))));
                }
                Poll::Pending
            })
            .await
        };
        let winner_idx = match selection {
            Ok(index) => index,
            Err(reason) => {
                for future in &mut futures {
                    future.defuse_drop_abort();
                }
                drop(futures);
                if let Some(regions) = regions {
                    regions.cancel_except(None, &reason);
                }
                return Err(Self::drain_owner_cancelled_race(
                    cx,
                    &mut handles,
                    &participant_tasks,
                    race_id,
                    reason,
                )
                .await);
            }
        };

        let winner_result = ready_results[winner_idx]
            .take()
            .expect("winner index must have a ready result");
        let winner_task = participant_tasks[winner_idx];
        Self::record_loser_drain_task_complete(cx, winner_task);

        // Release mutable borrows of handles held by JoinFuture values before
        // explicit loser cancellation/join.
        drop(futures);

        if let Some(regions) = regions {
            regions.cancel_except(Some(winner_idx), &CancelReason::race_loser());
        }

        // Drain completed losers first so terminal panic outcomes are not
        // obscured by strengthening cancellation reasons on already-finished tasks.
        let mut loser_panic = None;
        let mut pending_loser_indices = Vec::new();
        for (i, handle) in handles.iter_mut().enumerate() {
            if i == winner_idx {
                continue;
            }
            if let Some(res) = ready_results[i].take() {
                Self::record_loser_drain_task_complete(cx, participant_tasks[i]);
                if let Err(JoinError::Panicked(p)) = res {
                    if loser_panic.is_none() {
                        loser_panic = Some(p);
                    }
                }
            } else if handle.is_finished() {
                let res = handle.join(cx).await;
                Self::record_loser_drain_task_complete(cx, participant_tasks[i]);
                if let Err(JoinError::Panicked(p)) = res {
                    if loser_panic.is_none() {
                        loser_panic = Some(p);
                    }
                }
            } else {
                pending_loser_indices.push(i);
            }
        }

        // Cancel and drain unfinished losers.
        // Note: Losers may also already have a race-loser reason from dropped
        // join futures; strengthening keeps attribution deterministic.
        for &idx in &pending_loser_indices {
            handles[idx].abort_with_reason(CancelReason::race_loser());
        }
        if matches!(&winner_result, Err(JoinError::Panicked(_))) && !scheduler_drives_current_task()
        {
            // In direct block_on tests there is no scheduler driving pending
            // losers after the winner panic surfaces. Best-effort poll each
            // loser once so cooperative tasks can observe cancellation, then
            // preserve the winner panic without deadlocking the test. Only a
            // drain that happened is recorded (asupersync-bi2462.101).
            let mut all_drained = true;
            for idx in pending_loser_indices {
                if Self::best_effort_poll_loser_join(cx, &mut handles[idx]) {
                    Self::record_loser_drain_task_complete(cx, participant_tasks[idx]);
                } else {
                    all_drained = false;
                }
            }
            if all_drained {
                Self::record_loser_drain_complete(cx, race_id, winner_task);
            }
            return winner_result.map(|val| (val, winner_idx));
        }
        for idx in pending_loser_indices {
            let res = handles[idx].join(cx).await;
            Self::record_loser_drain_task_complete(cx, participant_tasks[idx]);
            if let Err(JoinError::Panicked(p)) = res {
                if loser_panic.is_none() {
                    loser_panic = Some(p);
                }
            }
        }

        let winner_result = winner_result.map(|val| (val, winner_idx));
        Self::record_loser_drain_complete(cx, race_id, winner_task);
        if matches!(&winner_result, Err(JoinError::Panicked(_))) {
            return winner_result;
        }

        loser_panic.map_or(winner_result, |panic_payload| {
            Err(JoinError::Panicked(panic_payload))
        })
    }

    /// Joins multiple tasks, waiting for all to complete.
    ///
    /// Returns a vector of results in the same order as the input handles.
    pub async fn join_all<T>(
        &self,
        cx: &Cx,
        mut handles: Vec<TaskHandle<T>>,
    ) -> Vec<Result<T, JoinError>> {
        let mut futures: Vec<_> = handles.iter_mut().map(|h| h.join(cx)).collect();
        let mut results = Vec::with_capacity(futures.len());
        for fut in &mut futures {
            results.push(std::pin::Pin::new(fut).await);
        }
        results
    }

    pub(crate) fn build_child_task_cx<Caps>(
        &self,
        state: &RuntimeState,
        parent_cx: &Cx<Caps>,
        task_id: TaskId,
    ) -> (Cx<Caps>, Cx<cap::All>) {
        // br-asupersync-3b5fz6: Optimize Arc handle usage to reduce 45.1% CPU hotspot
        // Cache observability and entropy to avoid recomputation
        let child_observability = parent_cx.child_observability(self.region, task_id);
        let child_entropy = parent_cx.child_entropy(task_id);

        // Get driver handles once - minimize state.handle() calls
        let io_driver = state.io_driver_handle();
        let timer_driver = state.timer_driver_handle();
        let parent_causality = parent_cx.task_causality_snapshot();
        let logical_clock = state.build_task_logical_clock(task_id, parent_causality.as_ref());

        // Batch parent handle retrieval to reduce method call overhead
        let io_cap = parent_cx.io_cap_handle();
        let registry = parent_cx.registry_handle();
        #[cfg(feature = "full-runtime")]
        let remote_cap = parent_cx.remote_cap_handle();
        let blocking_pool = parent_cx.blocking_pool_handle_for_inheritance();
        #[cfg(feature = "full-runtime")]
        let evidence_sink = parent_cx.evidence_sink_handle();
        #[cfg(feature = "full-runtime")]
        let macaroon = parent_cx.macaroon_handle();
        // A parent without a pressure handle passes on the runtime's while
        // resource sampling runs (asupersync-1ir2em).
        let pressure_opt = parent_cx
            .pressure_handle()
            .or_else(|| state.task_pressure());

        // Build context with cached handles - minimizes Arc clone operations
        #[allow(unused_mut)]
        let mut child_cx = Cx::<Caps>::new_with_drivers(
            self.region,
            task_id,
            self.budget,
            Some(child_observability),
            io_driver,
            io_cap,
            timer_driver,
            Some(child_entropy),
        )
        .with_logical_clock(logical_clock)
        .with_task_causality_runtime(state.task_causality_runtime())
        .with_registry_handle(registry)
        .with_blocking_pool_handle(blocking_pool);
        #[cfg(feature = "full-runtime")]
        {
            child_cx = child_cx
                .with_remote_cap_handle(remote_cap)
                .with_evidence_sink(evidence_sink)
                .with_macaroon_handle(macaroon);
        }
        #[cfg(all(
            feature = "full-runtime",
            any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
        ))]
        {
            child_cx = child_cx.with_default_http_client_slot_from(parent_cx);
        }
        let _ = child_cx.apply_child_capability_budget(
            self.capability_budget,
            CapabilityBudgetRequirements::NONE,
        );

        // Apply pressure handle if present
        if let Some(pressure) = pressure_opt {
            child_cx = child_cx.with_pressure(pressure);
        }

        // Set state handles with minimal additional Arc clones
        child_cx.set_trace_buffer(state.trace_handle());
        child_cx.set_loser_drain_history_handle(state.loser_drain_history_handle());
        child_cx = child_cx
            .with_spawn_gateway(state.spawn_gateway())
            .with_pending_spawn_counter(
                state
                    .region(self.region)
                    .map(crate::record::RegionRecord::pending_spawn_handle),
            );
        child_cx.runtime_mask = parent_cx.runtime_mask;
        let child_cx_full = child_cx.retype::<cap::All>();

        (child_cx, child_cx_full)
    }

    /// Checks caller authority before a scope producer allocates resources or
    /// invokes user code. Actor and server producers share this boundary with
    /// ordinary scope tasks; holding the state does not exempt these APIs from
    /// the runtime's explicitly required spawn policy.
    pub(crate) fn verify_spawn_access<Caps>(
        &self,
        state: &RuntimeState,
        cx: &Cx<Caps>,
    ) -> Result<(), SpawnError> {
        if !cx.runtime_mask.has(cap::CapMask::SPAWN) {
            return Err(SpawnError::RuntimeUnavailable);
        }
        state.verify_required_spawn_authorization(cx, self.region, self.budget)
    }

    /// Creates a task record in the runtime state.
    ///
    /// This is a helper method used by all spawn variants.
    pub(crate) fn create_task_record(
        &self,
        state: &mut RuntimeState,
    ) -> Result<TaskId, SpawnError> {
        let now = state
            .timer_driver()
            .map_or(state.now, crate::time::TimerDriverHandle::now);

        let region = self.region;
        let budget = self.budget;
        let idx = state.insert_pooled_task_with(|idx, record| {
            // br-asupersync-j1e7zy: mutate the recycled record in place.
            // A previous version did `*record = TaskRecord::new_with_time(...)`,
            // which dropped the freshly-recycled `wake_state` Arc + `waiters`
            // SmallVec only to allocate replacements — making pool hits more
            // expensive than pool misses. `insert_pooled_task_with` (and
            // `Recyclable::reset` for `TaskRecord`) leave every other field at
            // its default, so we only need to overwrite the per-task identity
            // and budget fields.
            record.id = TaskId::from_arena(idx);
            record.owner = region;
            record.created_at = now;
            record.deadline = budget.deadline;
            record.polls_remaining = budget.poll_quota;
            #[cfg(feature = "tracing-integration")]
            {
                record.created_instant = crate::time::wall_now();
            }
        });
        let task_id = TaskId::from_arena(idx);

        // Add task to the owning region
        if let Some(region) = state.region(self.region) {
            if let Err(err) = region.add_task(task_id) {
                // Rollback task creation
                state.recycle_task(task_id);
                return Err(match err {
                    AdmissionError::Closed => SpawnError::RegionClosed(self.region),
                    AdmissionError::LimitReached { limit, live, .. } => {
                        SpawnError::RegionAtCapacity {
                            region: self.region,
                            limit,
                            live,
                        }
                    }
                });
            }
        } else {
            // Rollback task creation
            state.recycle_task(task_id);
            return Err(SpawnError::RegionNotFound(self.region));
        }

        state.notify_runtime_epoch_advance(crate::runtime::epoch_tracker::ModuleId::TaskTable);
        Ok(task_id)
    }

    // =========================================================================
    // Finalizer Registration
    // =========================================================================

    /// Registers a synchronous finalizer to run when the region closes.
    ///
    /// Finalizers are stored in LIFO order and executed during the Finalizing
    /// phase, after all children have completed. Use this for lightweight
    /// cleanup that doesn't need to await.
    ///
    /// # Arguments
    /// * `state` - The runtime state
    /// * `f` - The synchronous cleanup function
    ///
    /// # Returns
    /// `true` if the finalizer was registered successfully.
    ///
    /// # Example
    /// ```ignore
    /// scope.defer_sync(&mut state, || {
    ///     println!("Cleaning up!");
    /// });
    /// ```
    pub fn defer_sync<F>(&self, state: &mut RuntimeState, f: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        state.register_sync_finalizer(self.region, f)
    }

    /// Registers an asynchronous finalizer to run when the region closes.
    ///
    /// Async finalizers run under a cancel mask to prevent interruption.
    /// They are driven to completion with a bounded budget. Use this for
    /// cleanup that needs to perform async operations (e.g., closing
    /// connections, flushing buffers).
    ///
    /// # Arguments
    /// * `state` - The runtime state
    /// * `future` - The async cleanup future
    ///
    /// # Returns
    /// `true` if the finalizer was registered successfully.
    ///
    /// # Example
    /// ```ignore
    /// scope.defer_async(&mut state, async {
    ///     close_connection().await;
    /// });
    /// ```
    pub fn defer_async<F>(&self, state: &mut RuntimeState, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        state.register_async_finalizer(self.region, future)
    }
}

impl<P: Policy> std::fmt::Debug for Scope<'_, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope")
            .field("region", &self.region)
            .field("budget", &self.budget)
            .field("capability_budget", &self.capability_budget)
            .finish()
    }
}

// =============================================================================
// Executable M-of-N quorum and sequential first-ok
// =============================================================================

/// Maps a runtime [`SpawnError`] to the corresponding attribution-accurate [`CancelReason`].
fn spawn_error_to_cancel_reason(err: SpawnError) -> CancelReason {
    match err {
        SpawnError::RegionClosed(region) | SpawnError::RegionNotFound(region) => {
            CancelReason::parent_cancelled().with_region(region)
        }
        SpawnError::RegionAtCapacity { region, .. }
        | SpawnError::AuthorizationDenied { region, .. } => {
            CancelReason::resource_unavailable().with_region(region)
        }
        // No runtime, no spawn authority on this Cx, or a runtime shutting
        // down: none of these is a cancelled parent.
        SpawnError::RuntimeUnavailable
        | SpawnError::LocalSchedulerUnavailable
        | SpawnError::NameRegistrationFailed { .. }
        | SpawnError::AdmissionSlotAlreadyReserved { .. } => CancelReason::resource_unavailable(),
    }
}

/// Folds a spawned branch's join result into the four-valued [`Outcome`]
/// lattice consumed by the quorum / first-ok aggregators.
fn branch_join_to_outcome<T, E>(joined: Result<Result<T, E>, JoinError>) -> Outcome<T, E> {
    match joined {
        Ok(Ok(value)) => Outcome::Ok(value),
        Ok(Err(error)) => Outcome::Err(error),
        Err(JoinError::Cancelled(reason)) => Outcome::Cancelled(reason),
        Err(JoinError::Panicked(payload)) => Outcome::Panicked(payload),
        Err(JoinError::PolledAfterCompletion) => Outcome::Panicked(PanicPayload::new(
            "branch join handle polled after completion",
        )),
    }
}

/// Branch handles a combinator is still waiting on. A combinator future
/// dropped before it cancels and joins its branches itself (it lost a
/// `select!`, an outer timeout fired) would leave them running with no
/// request to stop, since a dropped `TaskHandle` detaches, and the deadline of
/// `Scope::timeout` would be gone with it. Dropping this requests cancellation
/// of every branch that has not published its result, as dropping a race's
/// join futures does; the region still owns the branches and drains them.
struct AbortUnfinishedOnDrop<T>(Vec<TaskHandle<T>>);

impl<T> std::ops::Deref for AbortUnfinishedOnDrop<T> {
    type Target = Vec<TaskHandle<T>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> std::ops::DerefMut for AbortUnfinishedOnDrop<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> Drop for AbortUnfinishedOnDrop<T> {
    fn drop(&mut self) {
        for handle in &self.0 {
            if !handle.terminal_published() {
                handle.abort();
            }
        }
    }
}

impl<P: Policy> Scope<'_, P> {
    /// Runs `branches` concurrently in this scope's region and resolves once
    /// `needed` of them have returned `Ok` — M-of-N completion.
    ///
    /// Every branch is spawned as a region task through the same
    /// cancellation-dominant admission path [`JoinSet`](crate::combinator::JoinSet)
    /// uses, so a branch that returns a value *after* it was cancelled is
    /// reported as [`Outcome::Cancelled`], never as a late winner. Progress is
    /// observed by polling every branch's join handle each round, exactly like
    /// [`Scope::race_all`], and the wait ends at the first of:
    ///
    /// 1. `needed` branches have returned `Ok` (quorum met);
    /// 2. so many branches have failed that `needed` successes can no longer
    ///    happen (quorum impossible; see
    ///    [`quorum_still_possible`](crate::combinator::quorum::quorum_still_possible));
    /// 3. the caller's `cx` is cancelled.
    ///
    /// In all three cases every still-running branch is then protocol-cancelled
    /// (with [`CancelReason::quorum_met`], or the caller's own reason in case 3)
    /// **and joined to termination** before this future returns — losers are
    /// drained, never drop-abandoned, mirroring the `race_all` loser-drain
    /// invariant. The drain is recorded in the loser-drain history when one is
    /// wired (`winner` = the first successful branch in spawn order, or the
    /// first branch when none succeeded).
    ///
    /// The terminal outcomes are aggregated in spawn order through
    /// [`quorum_outcomes`](crate::combinator::quorum::quorum_outcomes) and
    /// [`quorum_to_result`](crate::combinator::quorum::quorum_to_result):
    ///
    /// - `Ok(values)`: the successful values in spawn order. At least `needed`
    ///   values are returned; a branch that completed successfully in the same
    ///   scheduling round as the deciding success (before cancellation could be
    ///   requested) is included as well.
    /// - [`QuorumError::InvalidQuorum`](crate::combinator::quorum::QuorumError::InvalidQuorum):
    ///   `needed == 0` or `needed > branches.len()`. Rejected deterministically
    ///   **before any branch is spawned**. The outcome folder keeps `quorum(0, N)`
    ///   as its additive identity; this executable entry rejects it because
    ///   "spawn N branches and immediately cancel them all" is never what a
    ///   caller means.
    /// - [`QuorumError::InsufficientSuccesses`](crate::combinator::quorum::QuorumError::InsufficientSuccesses):
    ///   quorum impossible; returned only after all branches terminated.
    /// - [`QuorumError::Cancelled`](crate::combinator::quorum::QuorumError::Cancelled):
    ///   the caller was cancelled (or a branch failed admission) before the
    ///   quorum was met; every branch has been drained.
    /// - [`QuorumError::Panicked`](crate::combinator::quorum::QuorumError::Panicked):
    ///   any branch — winner or drained loser — panicked. A panic outranks a
    ///   met quorum, exactly as documented on `quorum_to_result`.
    ///
    /// Branch factories must be `Send + 'static` (they run as spawned tasks);
    /// heterogeneous branches can be boxed:
    ///
    /// ```ignore
    /// type Branch = Box<dyn FnOnce(Cx) -> Pin<Box<dyn Future<Output = Result<u32, String>> + Send>> + Send>;
    /// let branches: Vec<Branch> = vec![
    ///     Box::new(|cx| Box::pin(replica_a(cx))),
    ///     Box::new(|cx| Box::pin(replica_b(cx))),
    ///     Box::new(|cx| Box::pin(replica_c(cx))),
    /// ];
    /// let two_of_three = cx.scope().quorum(&cx, 2, branches).await?;
    /// ```
    ///
    /// # Errors
    ///
    /// See the variant list above. Never panics on invalid `needed`.
    pub async fn quorum<T, E, I, F, Fut>(
        &self,
        cx: &Cx,
        needed: usize,
        branches: I,
    ) -> Result<Vec<T>, crate::combinator::quorum::QuorumError<E>>
    where
        I: IntoIterator<Item = F>,
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        use crate::combinator::quorum::{
            QuorumError, QuorumFailure, quorum_achieved, quorum_outcomes, quorum_still_possible,
            quorum_to_result,
        };

        let branches: Vec<F> = branches.into_iter().collect();
        let total = branches.len();
        if needed == 0 || needed > total {
            return Err(QuorumError::InvalidQuorum {
                required: needed,
                total,
            });
        }

        let mut handles = AbortUnfinishedOnDrop(self.spawn_quorum_branches(cx, branches).await?);
        // Quorum branches can still be awaiting mailbox admission. Completion
        // history must use the same identities as this start record.
        let participants: Vec<TaskId> = handles.iter().map(TaskHandle::task_id).collect();
        let race_id = self.record_loser_drain_start(cx, participants.clone());

        let mut outcomes: Vec<Option<Outcome<T, E>>> =
            std::iter::repeat_with(|| None).take(total).collect();
        let mut successes = 0_usize;
        let mut failures = 0_usize;
        let mut caller_cancelled = false;

        // Phase 1: collect terminal outcomes as they land until the quorum is
        // met, provably impossible, or the caller is cancelled. Every branch is
        // polled each round so same-round terminals are never lost.
        {
            // The explicit owner need not be the task polling this future.
            // Join handles wake on branch completion, not owner cancellation.
            let mut cancelled = cx.cancelled();
            std::future::poll_fn(|poll_cx| {
                for (index, handle) in handles.iter_mut().enumerate() {
                    if outcomes[index].is_some() {
                        continue;
                    }
                    if let Poll::Ready(joined) = handle.poll_join(poll_cx) {
                        let outcome = branch_join_to_outcome(joined);
                        if outcome.is_ok() {
                            successes += 1;
                        } else {
                            failures += 1;
                        }
                        Self::record_loser_drain_task_complete(cx, participants[index]);
                        outcomes[index] = Some(outcome);
                    }
                }
                if quorum_achieved(needed, successes)
                    || !quorum_still_possible(needed, total, successes, failures)
                {
                    return Poll::Ready(());
                }
                cancelled.subscribe(poll_cx.waker());
                if cx.checkpoint().is_err() {
                    caller_cancelled = true;
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }

        // Phase 2: protocol-cancel every branch that is still running, then
        // join each one to termination. Already-finished branches are joined
        // without an abort so a terminal panic is not obscured by a
        // strengthened cancellation reason (same rule as `race_all`).
        let drain_reason = if caller_cancelled {
            cx.cancel_reason()
                .unwrap_or_else(|| CancelReason::user("quorum cancelled"))
        } else {
            CancelReason::quorum_met()
        };
        for (index, handle) in handles.iter().enumerate() {
            if outcomes[index].is_none() && !handle.is_finished() {
                handle.abort_with_reason(drain_reason.clone());
            }
        }
        for (index, handle) in handles.iter_mut().enumerate() {
            if outcomes[index].is_some() {
                continue;
            }
            let outcome = branch_join_to_outcome(handle.join(cx).await);
            Self::record_loser_drain_task_complete(cx, participants[index]);
            outcomes[index] = Some(outcome);
        }

        let winner = outcomes
            .iter()
            .zip(&participants)
            .find_map(|(outcome, task)| match outcome {
                Some(Outcome::Ok(_)) => Some(*task),
                _ => None,
            })
            .unwrap_or(participants[0]);
        Self::record_loser_drain_complete(cx, race_id, winner);

        let outcomes: Vec<Outcome<T, E>> = outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every quorum branch was joined to a terminal outcome"))
            .collect();
        let result = quorum_outcomes(needed, outcomes);
        // A caller cancelled before the quorum was met gets Cancelled, as
        // documented, whatever its kind. A caller cancelled as a race loser
        // drains its branches with RaceLost, which quorum_to_result takes for
        // ordinary quorum losers, so it came back as InsufficientSuccesses, a
        // retryable failure (br-asupersync-1sngsf). A panic still outranks it.
        if caller_cancelled && !result.quorum_met {
            let mut reason = drain_reason;
            for (_, failure) in &result.failures {
                match failure {
                    QuorumFailure::Panicked(payload) => {
                        return Err(QuorumError::Panicked(payload.clone()));
                    }
                    QuorumFailure::Cancelled(branch_reason) => {
                        reason.strengthen(branch_reason);
                    }
                    QuorumFailure::Error(_) => {}
                }
            }
            return Err(QuorumError::Cancelled(reason));
        }
        quorum_to_result(result)
    }

    /// Spawns every quorum branch into this scope's region, failing closed on
    /// the first admission failure: siblings already admitted are cancelled
    /// **and drained** before the error is returned.
    async fn spawn_quorum_branches<T, E, F, Fut>(
        &self,
        cx: &Cx,
        branches: Vec<F>,
    ) -> Result<Vec<TaskHandle<Result<T, E>>>, crate::combinator::quorum::QuorumError<E>>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        use crate::combinator::quorum::QuorumError;

        let mut handles: Vec<TaskHandle<Result<T, E>>> = Vec::with_capacity(branches.len());
        for branch in branches {
            match cx.spawn_in_cancellation_dominant(self, branch) {
                Ok(handle) => handles.push(handle),
                Err(spawn_err) => {
                    let reason = spawn_error_to_cancel_reason(spawn_err);
                    for handle in &handles {
                        handle.abort_with_reason(reason.clone());
                    }
                    let mut sibling_panic = None;
                    for handle in &mut handles {
                        if let Err(JoinError::Panicked(payload)) = handle.join(cx).await {
                            sibling_panic.get_or_insert(payload);
                        }
                    }
                    return Err(
                        sibling_panic.map_or(QuorumError::Cancelled(reason), QuorumError::Panicked)
                    );
                }
            }
        }
        Ok(handles)
    }

    /// Tries `factories` **sequentially** — each one is invoked and its branch
    /// run to a terminal outcome before the next is even constructed — and
    /// resolves with the first `Ok` value.
    ///
    /// Each attempt is spawned as a cancellation-dominant task in this scope's
    /// region (the same admission path [`JoinSet`](crate::combinator::JoinSet)
    /// uses) and joined to termination. Later factories are never invoked
    /// once an attempt succeeds, so `factories[i + 1]` runs only if
    /// `factories[0..=i]` all failed with `Err`. Before each attempt, and on
    /// every poll while an attempt is in flight, the caller's `cx` is
    /// checkpointed: if the caller has been cancelled, the in-flight attempt is
    /// protocol-cancelled with the caller's reason and **drained** (joined to
    /// termination) before the chain stops, and no further factory is invoked.
    ///
    /// The terminal outcomes are aggregated through
    /// [`FirstOkResult`](crate::combinator::first_ok::FirstOkResult) and
    /// [`first_ok_to_result`](crate::combinator::first_ok::first_ok_to_result):
    ///
    /// - `Ok(value)`: the first successful attempt's value.
    /// - [`FirstOkError::AllFailed`](crate::combinator::first_ok::FirstOkError::AllFailed):
    ///   every attempt returned `Err`; carries the errors in attempt order.
    /// - [`FirstOkError::Cancelled`](crate::combinator::first_ok::FirstOkError::Cancelled):
    ///   the caller was cancelled (or an attempt failed admission) before any
    ///   attempt succeeded; carries the errors collected so far.
    /// - [`FirstOkError::Panicked`](crate::combinator::first_ok::FirstOkError::Panicked):
    ///   an attempt panicked; the chain stops there.
    /// - [`FirstOkError::Empty`](crate::combinator::first_ok::FirstOkError::Empty):
    ///   no factories were supplied.
    ///
    /// This is the runtime-backed counterpart of the inline [`first_ok!`]
    /// macro: the macro awaits futures in place, this method runs each attempt
    /// as a region task whose cancellation and drain are owned by the runtime.
    /// Heterogeneous factories can be boxed exactly as for [`Scope::quorum`].
    ///
    /// [`first_ok!`]: crate::first_ok
    ///
    /// # Errors
    ///
    /// See the variant list above.
    pub async fn first_ok<T, E, I, F, Fut>(
        &self,
        cx: &Cx,
        factories: I,
    ) -> Result<T, crate::combinator::first_ok::FirstOkError<E>>
    where
        I: IntoIterator<Item = F>,
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        use crate::combinator::first_ok::{
            FirstOkError, FirstOkFailure, FirstOkResult, first_ok_to_result,
        };

        let factories: Vec<F> = factories.into_iter().collect();
        let total = factories.len();
        if total == 0 {
            return Err(FirstOkError::Empty);
        }
        let mut failures: Vec<(usize, FirstOkFailure<E>)> = Vec::new();

        for (index, factory) in factories.into_iter().enumerate() {
            // Never start a new attempt once the caller is cancelled.
            if cx.checkpoint().is_err() {
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("first_ok cancelled"));
                failures.push((index, FirstOkFailure::Cancelled(reason)));
                return first_ok_to_result(FirstOkResult::failure(failures, total));
            }

            let mut attempt = match cx.spawn_in_cancellation_dominant(self, factory) {
                Ok(handle) => AbortUnfinishedOnDrop(vec![handle]),
                Err(spawn_err) => {
                    failures.push((
                        index,
                        FirstOkFailure::Cancelled(spawn_error_to_cancel_reason(spawn_err)),
                    ));
                    return first_ok_to_result(FirstOkResult::failure(failures, total));
                }
            };

            // Await the attempt to termination. If the caller is cancelled
            // while it is in flight, forward the cancellation to the attempt
            // once and keep joining: the attempt is drained, not abandoned.
            let handle = &mut attempt[0];
            let mut abort_requested = false;
            let joined = {
                let mut cancelled = cx.cancelled();
                std::future::poll_fn(|poll_cx| {
                    if !abort_requested {
                        // Register before the checkpoint so cancellation of a
                        // different owner task wakes this parked fallback chain.
                        cancelled.subscribe(poll_cx.waker());
                        if cx.checkpoint().is_err() {
                            let reason = cx
                                .cancel_reason()
                                .unwrap_or_else(|| CancelReason::user("first_ok cancelled"));
                            handle.abort_with_reason(reason);
                            abort_requested = true;
                        }
                    }
                    handle.poll_join(poll_cx)
                })
                .await
            };

            match branch_join_to_outcome(joined) {
                Outcome::Ok(value) => return Ok(value),
                Outcome::Err(error) => failures.push((index, FirstOkFailure::Error(error))),
                Outcome::Cancelled(reason) => {
                    failures.push((index, FirstOkFailure::Cancelled(reason)));
                    return first_ok_to_result(FirstOkResult::failure(failures, total));
                }
                Outcome::Panicked(payload) => {
                    failures.push((index, FirstOkFailure::Panicked(payload)));
                    return first_ok_to_result(FirstOkResult::failure(failures, total));
                }
            }
        }

        first_ok_to_result(FirstOkResult::failure(failures, total))
    }

    /// Runs `operation` as a task in this scope's region with a deadline and
    /// **drains** it if the deadline expires.
    ///
    /// This is the drain-correct counterpart of
    /// [`crate::time::timeout`], which drops the inner future when the clock
    /// wins. Here the operation is spawned as a region task; when `duration`
    /// elapses first the task is protocol-cancelled with
    /// [`CancelReason::timeout`] (with the caller's own reason when the caller
    /// is cancelled first) and then **joined** before this method returns, so
    /// the operation's cleanup has run and the region cannot observe an abandoned child.
    ///
    /// The operation is spawned through the ordinary [`Cx::spawn_in`] path,
    /// so the result classification follows the runtime's acknowledged-value
    /// rule: an operation that observes the cancellation (a failed
    /// `checkpoint`) and still returns `Ok`/`Err`/panics has that terminal
    /// outcome preserved as `TimedResult::Completed` (see
    /// [`make_timed_result`](crate::combinator::timeout::make_timed_result));
    /// data produced after the deadline is surfaced rather than lost. Only an
    /// operation that never acknowledged the cancellation (cancellation-blind,
    /// or cancelled before its first poll) is reported as
    /// `TimedResult::TimedOut`, also when it was the caller's cancellation,
    /// not the deadline, that ended the wait.
    ///
    /// The deadline and wake registration use the explicit `cx`'s timer driver,
    /// so lab virtual time drives them deterministically. Without a driver,
    /// they use the wall-clock fallback, even when a different context polls
    /// this future.
    ///
    /// # Errors
    ///
    /// Returns the admission error if the operation cannot be spawned.
    pub async fn timeout<T, E, F, Fut>(
        &self,
        cx: &Cx,
        duration: std::time::Duration,
        operation: F,
    ) -> Result<crate::combinator::timeout::TimedResult<T, E>, SpawnError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        use crate::combinator::timeout::make_timed_result;

        let timer = cx.timer_driver();
        let driverless = timer.is_none();
        let (deadline, sleep) = if let Some(timer) = timer {
            let deadline = timer.now() + duration;
            (
                deadline,
                crate::time::Sleep::with_timer_driver(deadline, timer),
            )
        } else {
            // The fallback clock also consults the ambient Cx. Hide a foreign
            // polling context while choosing this owner's wall-clock deadline.
            let _owner = Cx::set_current(Some(cx.clone()));
            let deadline = crate::time::wall_now() + duration;
            (deadline, crate::time::Sleep::new(deadline))
        };
        let mut sleep = std::pin::pin!(sleep);
        let mut operation_handle = AbortUnfinishedOnDrop(vec![cx.spawn_in(self, operation)?]);
        let handle = &mut operation_handle[0];
        let task = handle.task_id();
        let race_id = self.record_loser_drain_start(cx, vec![task]);

        // Phase 1: wait for the operation, the deadline, or caller cancellation.
        let mut caller_cancelled = false;
        let early = {
            let mut cancelled = cx.cancelled();
            std::future::poll_fn(|poll_cx| {
                if let Poll::Ready(joined) = handle.poll_join(poll_cx) {
                    return Poll::Ready(Some(branch_join_to_outcome(joined)));
                }
                // Observe the explicit owner before checking cancellation:
                // poll_deadline only registers a timer, which might otherwise
                // be the next wake even when the owner was cancelled earlier.
                cancelled.subscribe(poll_cx.waker());
                // A driverless owner must retain its wall-clock fallback for
                // both budget checks and timer registration on every poll.
                // The child's join above keeps the actual polling context.
                let _owner = driverless.then(|| Cx::set_current(Some(cx.clone())));
                // The caller's cancellation is checked before the timer, and the
                // timer is polled for its deadline only. The cancel-aware poll
                // also completed on the caller's cancellation, so that was
                // reported as a timeout and the operation aborted with Timeout
                // instead of the caller's reason.
                if cx.checkpoint().is_err() {
                    caller_cancelled = true;
                    return Poll::Ready(None);
                }
                if sleep.as_mut().poll_deadline(poll_cx).is_ready() {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await
        };

        let (outcome, completed_in_time) = match early {
            Some(outcome) => (outcome, true),
            None => {
                // Phase 2: the deadline (or the caller's cancellation) won.
                // Protocol-cancel the task and join it to termination.
                let reason = if caller_cancelled {
                    cx.cancel_reason()
                        .unwrap_or_else(|| CancelReason::user("timeout cancelled"))
                } else {
                    CancelReason::timeout()
                };
                if !handle.is_finished() {
                    handle.abort_with_reason(reason);
                }
                (branch_join_to_outcome(handle.join(cx).await), false)
            }
        };
        Self::record_loser_drain_task_complete(cx, task);
        Self::record_loser_drain_complete(cx, race_id, task);
        Ok(make_timed_result(outcome, deadline, completed_in_time))
    }
}

#[cfg(test)]
#[path = "scope_inline_tests.rs"]
mod tests;
