//! Experimental: not used by the runtime. Contract: `asupersync-fos-ucr-04-tdr`.
//!
//! One account for `asupersync::{Cx, Budget}` and
//! `franken_kernel::{Cx, Budget, KernelContext}` (FrankenOS UCR-04).
//!
//! # Ownership model
//!
//! A [`UnifiedCx`] wraps one live runtime [`Cx`] and owns one account that both
//! interfaces read and change:
//!
//! - Runtime callers inspect `&asupersync::Cx` via [`UnifiedCx::asupersync_cx`].
//!   Its budget and cancellation state follow the account.
//! - Kernel/model callers receive `&dyn franken_kernel::KernelContext` (the
//!   exact same `UnifiedCx`) or a read-only [`franken_kernel::Cx`] snapshot via
//!   [`UnifiedCx::kernel_cx_snapshot`].
//!
//! # Time is narrowed, cost and polls are carved
//!
//! The account follows rules K1 to K7 of the kernel profile, section 12 of
//! `asupersync_v4_formal_semantics.md`:
//!
//! - **Cost and polls are amounts.** A grant takes them out of what the parent
//!   can spend, a charge spends them once, and what a child leaves returns to
//!   its parent. At every step
//!   `limit = free + spent + granted to live children`.
//! - **A deadline is a point in time.** A child's deadline is the instant of the
//!   grant plus [`ChildGrantSpec::ms`], or the parent's deadline if that is
//!   earlier. A grant takes no time from the parent, and no time returns at the
//!   end. Children that run side by side may each have the whole window that
//!   their parent has left. At its deadline the runtime cancels a context, also
//!   while its task is parked.
//! - **A priority is a ceiling.** A child keeps its own or gets its parent's,
//!   whichever is lower.
//!
//! The scheduler debits every poll of a task from the budget in its [`Cx`].
//! Each call on a context counts these polls before it does anything else, so
//! none of them is given back. When a cancelled task starts to clean up, the
//! runtime replaces that budget with a cleanup budget. From then on the account
//! leaves it alone, and polls made since the last call stay uncounted.

#![forbid(unsafe_code)]

use crate::cx::Cx;
use crate::types::id::{next_bootstrap_region_id, next_bootstrap_task_id};
use crate::types::{Budget, CancelKind, CancelReason, RegionId, TaskId, Time};
use franken_kernel::{
    BalanceSnapshot, Budget as KernelBudget, BudgetDimension, BudgetError, BudgetOwner,
    CancelLineage, CapabilitySet, Cx as KernelCx, FinalizationReceipt, KernelContext,
    KernelRegionId, KernelTaskId, TraceId,
};
use std::sync::{Arc, Weak};
use std::time::Duration;

const NANOS_PER_MS: u64 = 1_000_000;

/// Losslessly convert a runtime [`RegionId`] into the shared
/// [`franken_kernel::KernelRegionId`] vocabulary.
#[inline]
#[must_use]
pub const fn region_id_to_kernel(id: RegionId) -> KernelRegionId {
    let idx = id.arena_index();
    KernelRegionId::from_parts(idx.index(), idx.generation())
}

/// Losslessly convert a runtime [`TaskId`] into the shared
/// [`franken_kernel::KernelTaskId`] vocabulary.
#[inline]
#[must_use]
pub const fn task_id_to_kernel(id: TaskId) -> KernelTaskId {
    let idx = id.arena_index();
    KernelTaskId::from_parts(idx.index(), idx.generation())
}

/// Conservatively project an `asupersync::Budget` into a
/// [`franken_kernel::Budget`] at reference instant `now`.
///
/// Conservation rules (never amplifies authority):
/// - If any runtime quota (`poll_quota` or `cost_quota`) is already exhausted,
///   returns `Budget::new(0)` rather than projecting a positive time balance.
/// - If `deadline` is `None`, returns `Budget::UNLIMITED`.
/// - If `deadline <= now`, returns `Budget::new(0)`.
/// - Sub-millisecond remainders are floored (`remaining_ns / 1_000_000`), never
///   rounded up.
/// - If a finite remainder equals `u64::MAX` milliseconds (colliding with
///   `Budget::UNLIMITED`), returns [`BudgetError::UnlimitedSentinelCollision`].
///
/// # Errors
///
/// Returns [`BudgetError::UnlimitedSentinelCollision`] if a finite remaining
/// millisecond count collides with `u64::MAX`.
pub fn asupersync_budget_to_kernel_conservative(
    budget: &Budget,
    now: Time,
) -> Result<KernelBudget, BudgetError> {
    if budget.is_exhausted() {
        return Ok(KernelBudget::new(0));
    }
    let Some(deadline) = budget.deadline else {
        return Ok(KernelBudget::UNLIMITED);
    };
    if deadline <= now {
        return Ok(KernelBudget::new(0));
    }
    let remaining_ns = deadline.as_nanos() - now.as_nanos();
    let remaining_ms = remaining_ns / NANOS_PER_MS;
    if remaining_ms == u64::MAX {
        return Err(BudgetError::UnlimitedSentinelCollision);
    }
    Ok(KernelBudget::new(remaining_ms))
}

/// Strictly project an `asupersync::Budget` into a [`franken_kernel::Budget`]
/// at reference instant `now`, refusing unrepresentable sub-millisecond
/// remainders or exhausted runtime dimensions.
///
/// # Errors
///
/// - [`BudgetError::RuntimeDimensionExhausted`] if `poll_quota == 0` or
///   `cost_quota == Some(0)`.
/// - [`BudgetError::SubMillisecondPrecisionLoss`] if `(deadline - now)` is not
///   an exact multiple of 1 ms.
/// - [`BudgetError::UnlimitedSentinelCollision`] if a finite remainder collides
///   with `Budget::UNLIMITED`.
pub fn asupersync_budget_to_kernel_exact(
    budget: &Budget,
    now: Time,
) -> Result<KernelBudget, BudgetError> {
    if budget.poll_quota == 0 {
        return Err(BudgetError::RuntimeDimensionExhausted {
            dimension: BudgetDimension::PollQuota,
        });
    }
    if matches!(budget.cost_quota, Some(0)) {
        return Err(BudgetError::RuntimeDimensionExhausted {
            dimension: BudgetDimension::CostQuota,
        });
    }
    let Some(deadline) = budget.deadline else {
        return Ok(KernelBudget::UNLIMITED);
    };
    if deadline <= now {
        return Ok(KernelBudget::new(0));
    }
    let remaining_ns = deadline.as_nanos() - now.as_nanos();
    if remaining_ns % NANOS_PER_MS != 0 {
        return Err(BudgetError::SubMillisecondPrecisionLoss { remaining_ns });
    }
    let remaining_ms = remaining_ns / NANOS_PER_MS;
    if remaining_ms == u64::MAX {
        return Err(BudgetError::UnlimitedSentinelCollision);
    }
    Ok(KernelBudget::new(remaining_ms))
}

/// Convert a [`franken_kernel::Budget`] into an `asupersync::Budget` anchored
/// at `now`, failing closed on nanosecond overflow instead of silently turning
/// a finite budget into an infinite or saturated deadline.
///
/// # Errors
///
/// Returns [`BudgetError::DeadlineOverflow`] if `remaining_ms * 1_000_000 + now`
/// overflows `u64`.
pub fn kernel_budget_to_asupersync(kernel: KernelBudget, now: Time) -> Result<Budget, BudgetError> {
    if kernel.is_unlimited() {
        return Ok(Budget::INFINITE);
    }
    let Deadline(deadline) = Deadline::after(now, kernel.remaining_ms())?;
    Ok(Budget::new().with_deadline(deadline))
}

/// Tighten an existing `parent` `asupersync::Budget` using a
/// [`franken_kernel::Budget`] at instant `now`, rejecting any conversion that
/// would increase authority.
///
/// # Errors
///
/// - [`BudgetError::AuthorityAmplification`] if `parent` is already exhausted
///   while `kernel.remaining_ms() > 0`, if `kernel` is `UNLIMITED` while
///   `parent` has a finite deadline, or if `now + kernel` exceeds `parent`'s
///   deadline.
/// - [`BudgetError::DeadlineOverflow`] if `now + kernel` overflows `u64`.
pub fn tighten_asupersync_budget_from_kernel(
    parent: &Budget,
    kernel: KernelBudget,
    now: Time,
) -> Result<Budget, BudgetError> {
    if parent.is_exhausted() && kernel.remaining_ms() > 0 {
        let dim = if parent.poll_quota == 0 {
            BudgetDimension::PollQuota
        } else {
            BudgetDimension::CostQuota
        };
        return Err(BudgetError::AuthorityAmplification {
            dimension: dim,
            parent_limit: Some(0),
            requested_limit: if kernel.is_unlimited() {
                None
            } else {
                Some(kernel.remaining_ms())
            },
        });
    }

    if kernel.is_unlimited() {
        if let Some(parent_deadline) = parent.deadline {
            let parent_rem_ms =
                parent_deadline.as_nanos().saturating_sub(now.as_nanos()) / NANOS_PER_MS;
            return Err(BudgetError::AuthorityAmplification {
                dimension: BudgetDimension::TimeMs,
                parent_limit: Some(parent_rem_ms),
                requested_limit: None,
            });
        }
        return Ok(*parent);
    }

    let converted = kernel_budget_to_asupersync(kernel, now)?;
    let requested_deadline = converted
        .deadline
        .expect("finite kernel budget always produces a deadline");

    if let Some(parent_deadline) = parent.deadline {
        if requested_deadline > parent_deadline {
            let parent_rem_ms =
                parent_deadline.as_nanos().saturating_sub(now.as_nanos()) / NANOS_PER_MS;
            return Err(BudgetError::AuthorityAmplification {
                dimension: BudgetDimension::TimeMs,
                parent_limit: Some(parent_rem_ms),
                requested_limit: Some(kernel.remaining_ms()),
            });
        }
    }

    Ok(Budget {
        deadline: Some(requested_deadline),
        poll_quota: parent.poll_quota,
        cost_quota: parent.cost_quota,
        priority: parent.priority,
    })
}

/// Capability-name summary carried by a read-only [`franken_kernel::Cx`]
/// snapshot projected from [`UnifiedCx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedCapView {
    names: Vec<String>,
}

impl UnifiedCapView {
    /// Construct a capability view from sorted/deduplicated names.
    #[must_use]
    pub fn new(names: Vec<String>) -> Self {
        Self { names }
    }
}

impl CapabilitySet for UnifiedCapView {
    fn capability_names(&self) -> Vec<&str> {
        self.names.iter().map(String::as_str).collect()
    }

    fn count(&self) -> usize {
        self.names.len()
    }
}

/// Specification for carving a child context from a parent [`UnifiedCx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildGrantSpec {
    /// The longest time the child may run, in milliseconds from the grant. The
    /// parent keeps its own time. A window that ends after the parent's deadline
    /// is cut there.
    pub ms: u64,
    /// Cost units taken from the parent for the child (`None` inherits
    /// unbounded cost ONLY if parent's cost is unbounded; rejected otherwise).
    pub cost_quota: Option<u64>,
    /// Polls taken from the parent for the child.
    pub poll_quota: u32,
    /// Optional narrowed capability subset (`None` inherits parent's set).
    pub capabilities: Option<Vec<String>>,
}

impl ChildGrantSpec {
    /// Build a child grant from a time window in milliseconds, a cost quota and
    /// a poll quota.
    #[must_use]
    pub const fn new(ms: u64, cost_quota: Option<u64>, poll_quota: u32) -> Self {
        Self {
            ms,
            cost_quota,
            poll_quota,
            capabilities: None,
        }
    }

    /// Narrow the child's capability names (must be a subset of parent's names).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = Some(capabilities);
        self
    }
}

/// A point in time. Every operation moves it earlier or leaves it, and none
/// takes time from another context (K3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Deadline(Time);

impl Deadline {
    fn after(now: Time, ms: u64) -> Result<Self, BudgetError> {
        ms.checked_mul(NANOS_PER_MS)
            .and_then(|ns| now.as_nanos().checked_add(ns))
            .map(|ns| Self(Time::from_nanos(ns)))
            .ok_or(BudgetError::DeadlineOverflow {
                now_ns: now.as_nanos(),
                remaining_ms: ms,
            })
    }

    fn meet(self, other: Self) -> Self {
        self.min(other)
    }

    const fn earlier_by(self, ms: u64) -> Self {
        let ns = ms.saturating_mul(NANOS_PER_MS);
        Self(Time::from_nanos(self.0.as_nanos().saturating_sub(ns)))
    }

    const fn remaining_ms(self, now: Time) -> u64 {
        self.0.as_nanos().saturating_sub(now.as_nanos()) / NANOS_PER_MS
    }
}

/// An amount that is spent once (K1, K4, K5). What is free is not stored: it is
/// what the limit leaves after everything spent and granted, so the
/// conservation law (K6) cannot be broken by a forgotten update.
#[derive(Clone, Copy, Debug)]
struct Quota {
    /// `None` is unbounded.
    limit: Option<u64>,
    spent_self: u64,
    spent_by_children: u64,
    granted: u64,
}

impl Quota {
    const fn new(limit: Option<u64>) -> Self {
        Self {
            limit,
            spent_self: 0,
            spent_by_children: 0,
            granted: 0,
        }
    }

    const fn spent(&self) -> u64 {
        self.spent_self.saturating_add(self.spent_by_children)
    }

    fn free(&self) -> Option<u64> {
        self.limit.map(|limit| limit - self.spent() - self.granted)
    }

    /// Refuses an amount that is not free. `None` asks for an unbounded amount.
    fn check(&self, dimension: BudgetDimension, amount: Option<u64>) -> Result<(), BudgetError> {
        match (self.free(), amount) {
            (Some(free), None) => Err(BudgetError::AuthorityAmplification {
                dimension,
                parent_limit: Some(free),
                requested_limit: None,
            }),
            (Some(free), Some(amount)) if amount > free => Err(BudgetError::InsufficientBalance {
                dimension,
                requested: amount,
                available: free,
            }),
            _ => Ok(()),
        }
    }

    /// Spends a checked amount.
    const fn spend(&mut self, amount: u64) {
        self.spent_self = self.spent_self.saturating_add(amount);
    }

    /// Takes a checked amount out for a child.
    const fn split(&mut self, limit: Option<u64>) -> Self {
        if let (Some(_), Some(limit)) = (self.limit, limit) {
            self.granted += limit;
        }
        Self::new(limit)
    }

    /// Takes a child's quota back: what it spent is spent, the rest is free.
    const fn settle(&mut self, child: &Self) {
        if let (Some(_), Some(limit)) = (self.limit, child.limit) {
            self.granted -= limit;
        }
        self.spent_by_children = self.spent_by_children.saturating_add(child.spent());
    }

    /// Counts what somebody else has taken since this quota was last written.
    fn lower_to(&mut self, live: Option<u64>) {
        if let (Some(free), Some(live)) = (self.free(), live) {
            self.spend(free.saturating_sub(live));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    /// The [`UnifiedCx`] was dropped while a child was live. The last child to
    /// settle closes the account.
    Abandoned,
    Closed,
}

struct Account {
    owner: BudgetOwner,
    phase: Phase,
    /// The latest instant this account knows of.
    now: Time,
    deadline: Deadline,
    granted_ms: u64,
    given_up_ms: u64,
    cost: Quota,
    polls: Quota,
    cancel_lineage: Option<CancelLineage>,
    live_children: usize,
    /// For cancellations and earlier deadlines. Who is live is decided by
    /// `live_children` alone.
    children: Vec<Weak<UnifiedNode>>,
}

impl Account {
    const fn open(
        owner: BudgetOwner,
        now: Time,
        deadline: Deadline,
        cost: Quota,
        polls: Quota,
    ) -> Self {
        Self {
            owner,
            phase: Phase::Open,
            now,
            deadline,
            granted_ms: deadline.remaining_ms(now),
            given_up_ms: 0,
            cost,
            polls,
            cancel_lineage: None,
            live_children: 0,
            children: Vec::new(),
        }
    }

    fn check_usable(&self) -> Result<(), BudgetError> {
        if self.phase != Phase::Open {
            return Err(BudgetError::ContextFinalized);
        }
        if let Some(lineage) = self.cancel_lineage.clone() {
            return Err(BudgetError::ContextCancelled { lineage });
        }
        Ok(())
    }

    fn remaining_ms(&self) -> u64 {
        if self.phase == Phase::Open {
            self.deadline.remaining_ms(self.now)
        } else {
            0
        }
    }

    /// What can still be spent of a quota of this account.
    fn spendable(&self, quota: &Quota) -> Option<u64> {
        if self.phase == Phase::Open {
            quota.free()
        } else {
            quota.limit.map(|_| 0)
        }
    }

    fn give_up_ms(&mut self, ms: u64) {
        self.deadline = self.deadline.earlier_by(ms);
        self.given_up_ms += ms;
    }

    /// Takes over what the runtime has spent or narrowed in its own budget.
    fn count_runtime_use(&mut self, live: Budget) {
        if let Some(deadline) = live.deadline {
            self.deadline = self.deadline.meet(Deadline(deadline));
        }
        self.cost.lower_to(live.cost_quota);
        self.polls.lower_to(Some(u64::from(live.poll_quota)));
    }

    fn runtime_budget(&self, priority: u8) -> Budget {
        if self.phase != Phase::Open {
            return Budget::ZERO;
        }
        Budget {
            deadline: Some(self.deadline.0),
            poll_quota: poll_count(self.polls.free().unwrap_or(u64::MAX)),
            cost_quota: self.cost.free(),
            priority,
        }
    }
}

/// Poll quotas start as `u32`, so nothing is cut here.
fn poll_count(amount: u64) -> u32 {
    u32::try_from(amount).unwrap_or(u32::MAX)
}

struct UnifiedNode {
    trace_id: TraceId,
    region: KernelRegionId,
    parent_region: Option<KernelRegionId>,
    task: KernelTaskId,
    depth: u32,
    priority: u8,
    capabilities: Vec<String>,
    runtime_cx: Cx,
    /// The runtime context whose clock the whole tree reads, or `None` if its
    /// callers pass the time.
    clock: Option<Cx>,
    parent: Option<Arc<Self>>,
    account: crate::sync::pl::Mutex<Account>,
}

impl UnifiedNode {
    /// The one way to change an account. It reads the clock, counts what the
    /// runtime has used since the last call, runs `operation`, writes the
    /// result into the runtime context and passes an earlier deadline on to the
    /// children.
    ///
    /// Two accounts are never locked at the same time, and no reference to a
    /// node is dropped under a lock, because that could drop a whole tree there.
    fn with_account<R>(&self, now: Option<Time>, operation: impl FnOnce(&mut Account) -> R) -> R {
        let now = now.or_else(|| self.clock.as_ref().map(Cx::now));
        let (result, deadline, open, children) = {
            let mut account = self.account.lock();
            let before = account.deadline;
            let result = self.reconciled(&mut account, now, operation);
            if account.deadline == before {
                return result;
            }
            let children: Vec<Arc<Self>> =
                account.children.iter().filter_map(Weak::upgrade).collect();
            let open = account.phase == Phase::Open;
            (result, account.deadline, open, children)
        };
        if open {
            self.arm_deadline();
        }
        for child in children {
            child.narrow(deadline);
        }
        result
    }

    /// Lets the runtime cancel this context at its deadline even if its task is
    /// parked then. The runtime itself arms that timer only once, when it admits
    /// the task, so a deadline that is set or moved later needs a new one.
    fn arm_deadline(&self) {
        let deadline = || self.runtime_cx.inner.read().budget.deadline;
        loop {
            let armed_for = deadline();
            let retired = self.runtime_cx.inner.write().budget_deadline_timer.take();
            drop(retired);
            self.runtime_cx.arm_budget_deadline();
            // Two callers may have crossed: the one that armed the later
            // deadline sees the earlier one here.
            if deadline() == armed_for {
                return;
            }
        }
    }

    fn reconciled<R>(
        &self,
        account: &mut Account,
        now: Option<Time>,
        operation: impl FnOnce(&mut Account) -> R,
    ) -> R {
        // The scheduler debits polls under this lock.
        let mut inner = self.runtime_cx.inner.write();
        // A cancelled task that cleans up keeps the budget the runtime gave it.
        let shared = account.phase == Phase::Open && !inner.cleanup_phase;
        if shared {
            account.count_runtime_use(inner.budget);
        }
        if let Some(now) = now {
            account.now = account.now.max(now);
        }
        let result = operation(account);
        if shared {
            inner.budget = account.runtime_budget(self.priority);
        }
        result
    }

    fn narrow(&self, deadline: Deadline) {
        self.with_account(None, |account| {
            account.deadline = account.deadline.meet(deadline);
        });
    }

    /// Check ancestor nodes without holding `self.account` so two node locks are
    /// never held simultaneously, and propagate any direct runtime cancellation
    /// down into `self`.
    fn sync_cancellation_from_ancestors_and_runtime(&self) -> Option<CancelLineage> {
        let ancestor_lineage = self
            .parent
            .as_ref()
            .and_then(|p| p.sync_cancellation_from_ancestors_and_runtime());

        if let Some(anc) = ancestor_lineage {
            let derived = CancelLineage {
                origin_region: anc.origin_region,
                current_region: self.region,
                depth: self.depth,
                reason_code: anc.reason_code,
            };
            {
                let mut account = self.account.lock();
                if account.cancel_lineage.is_none() {
                    account.cancel_lineage = Some(derived.clone());
                }
            }
            if !self.runtime_cx.is_cancel_requested() {
                self.runtime_cx
                    .cancel_with(CancelKind::ParentCancelled, None);
            }
            return Some(derived);
        }

        let mut account = self.account.lock();
        if account.cancel_lineage.is_none() && self.runtime_cx.is_cancel_requested() {
            let reason_code = self
                .runtime_cx
                .cancel_reason()
                .map_or_else(|| "cancelled".to_string(), |r| format!("{:?}", r.kind));
            account.cancel_lineage = Some(CancelLineage {
                origin_region: self.region,
                current_region: self.region,
                depth: self.depth,
                reason_code,
            });
        }
        account.cancel_lineage.clone()
    }

    fn snapshot(&self, account: &Account) -> BalanceSnapshot {
        BalanceSnapshot {
            owner: account.owner,
            region: self.region,
            parent_region: self.parent_region,
            task: self.task,
            trace_id: self.trace_id,
            depth: self.depth,
            initial_ms: account.granted_ms,
            spendable_ms: account.remaining_ms(),
            spent_self_ms: account.given_up_ms,
            cost_initial: account.cost.limit,
            cost_spendable: account.spendable(&account.cost),
            cost_spent_self: account.cost.spent_self,
            cost_spent_by_finalized_children: account.cost.spent_by_children,
            cost_reserved_by_active_children: account.cost.granted,
            poll_initial: poll_count(account.polls.limit.unwrap_or(u64::MAX)),
            poll_spendable: poll_count(account.spendable(&account.polls).unwrap_or(u64::MAX)),
            poll_spent_self: poll_count(account.polls.spent_self),
            poll_spent_by_finalized_children: poll_count(account.polls.spent_by_children),
            poll_reserved_by_active_children: poll_count(account.polls.granted),
            cancelled: account.cancel_lineage.is_some(),
            finalized: account.phase == Phase::Closed,
        }
    }

    fn propagate_cancel_subtree(
        &self,
        origin_region: KernelRegionId,
        reason: &CancelReason,
        reason_code: &str,
    ) {
        let children: Vec<Arc<Self>> = {
            let mut account = self.account.lock();
            if account.cancel_lineage.is_none() {
                account.cancel_lineage = Some(CancelLineage {
                    origin_region,
                    current_region: self.region,
                    depth: self.depth,
                    reason_code: reason_code.to_string(),
                });
            }
            account.children.iter().filter_map(Weak::upgrade).collect()
        };
        if !self.runtime_cx.is_cancel_requested() {
            self.runtime_cx.cancel_with_reason(reason.clone());
        }
        for child in children {
            child.propagate_cancel_subtree(origin_region, reason, reason_code);
        }
    }

    /// Closes an account without live children.
    fn close(&self, account: &mut Account) -> FinalizationReceipt {
        debug_assert_eq!(account.live_children, 0);
        account.phase = Phase::Closed;
        account.children.clear();
        FinalizationReceipt {
            region: self.region,
            parent_region: self.parent_region,
            granted_ms: account.granted_ms,
            spent_ms: account.given_up_ms,
            carved_cost: account.cost.limit,
            spent_cost: account.cost.spent(),
            returned_cost: account.cost.free(),
            carved_polls: poll_count(account.polls.limit.unwrap_or(u64::MAX)),
            spent_polls: poll_count(account.polls.spent()),
            returned_polls: poll_count(account.polls.free().unwrap_or(u64::MAX)),
            was_cancelled: account.cancel_lineage.is_some(),
        }
    }

    /// Returns the quotas of this closed node to its parent, and then those of
    /// every ancestor that waited only for its last child.
    fn settle_with_ancestors(&self, mut cost: Quota, mut polls: Quota) {
        let mut closed = self;
        while let Some(parent) = &closed.parent {
            let waited = parent.with_account(None, |account| {
                account.cost.settle(&cost);
                account.polls.settle(&polls);
                account.live_children -= 1;
                account.children.retain(|child| {
                    !std::ptr::eq(child.as_ptr(), closed) && child.strong_count() > 0
                });
                if account.phase != Phase::Abandoned || account.live_children > 0 {
                    return None;
                }
                parent.close(account);
                Some((account.cost, account.polls))
            });
            let Some(quotas) = waited else {
                return;
            };
            (cost, polls) = quotas;
            closed = parent;
        }
    }
}

/// Single-owner capability context unifying `asupersync::Cx` and
/// `franken_kernel::KernelContext` without parallel spendable grants.
///
/// **Experimental:** not used by the runtime. See the [module](crate::cx::kernel_bridge).
///
/// Intentionally does not implement `Clone` so there is exactly one owner
/// responsible for carving children and calling [`UnifiedCx::finalize`]. Pass
/// `&UnifiedCx` simultaneously to runtime code (via [`Self::asupersync_cx`])
/// and kernel/model code (as `&dyn franken_kernel::KernelContext`).
///
/// Keep a child for as long as its work runs. Dropping it ends it as
/// [`UnifiedCx::finalize`] does, only without a receipt: its runtime context has
/// no budget from then on, what it spent stays spent, and the rest returns to
/// the parent. If it still has live children, this happens when the last of
/// them ends. Dropping a root leaves its runtime context as it is.
pub struct UnifiedCx {
    node: Arc<UnifiedNode>,
}

impl UnifiedCx {
    /// Wrap a live runtime [`Cx`] in a root context whose callers pass the time.
    ///
    /// Remaining milliseconds are counted from `now`, or from the latest later
    /// instant given to [`Self::carve_child_at`] or [`Self::bind_child_cx_at`].
    /// [`Self::on_runtime_clock`] reads the clock of the runtime instead.
    ///
    /// Rejects any `initial_ms`, `cost_quota`, or `poll_quota` that would
    /// amplify the authority already held by `runtime_cx.budget()` at `now`.
    ///
    /// # Errors
    ///
    /// - [`BudgetError::AuthorityAmplification`] if requested limits exceed
    ///   `runtime_cx.budget()`.
    /// - [`BudgetError::DeadlineOverflow`] if `now + initial_ms` overflows `u64`.
    /// - [`BudgetError::UnlimitedSentinelCollision`] if `initial_ms == u64::MAX`.
    /// - [`BudgetError::ContextCancelled`] if `runtime_cx` is already cancelled.
    pub fn from_runtime_cx(
        runtime_cx: Cx,
        trace_id: TraceId,
        initial_ms: u64,
        cost_quota: Option<u64>,
        poll_quota: u32,
        now: Time,
    ) -> Result<Self, BudgetError> {
        Self::root(
            runtime_cx, trace_id, initial_ms, cost_quota, poll_quota, now, None,
        )
    }

    /// Wrap a live runtime [`Cx`] in a root context that reads the time from
    /// [`Cx::now`] of `runtime_cx`, for itself and for every context below it.
    ///
    /// # Errors
    ///
    /// The same as for [`Self::from_runtime_cx`].
    pub fn on_runtime_clock(
        runtime_cx: Cx,
        trace_id: TraceId,
        initial_ms: u64,
        cost_quota: Option<u64>,
        poll_quota: u32,
    ) -> Result<Self, BudgetError> {
        let now = runtime_cx.now();
        let clock = Some(runtime_cx.clone());
        Self::root(
            runtime_cx, trace_id, initial_ms, cost_quota, poll_quota, now, clock,
        )
    }

    fn root(
        runtime_cx: Cx,
        trace_id: TraceId,
        initial_ms: u64,
        cost_quota: Option<u64>,
        poll_quota: u32,
        now: Time,
        clock: Option<Cx>,
    ) -> Result<Self, BudgetError> {
        let region = region_id_to_kernel(runtime_cx.region_id());
        let task = task_id_to_kernel(runtime_cx.task_id());
        if runtime_cx.is_cancel_requested() {
            let reason_code = runtime_cx
                .cancel_reason()
                .map_or_else(|| "cancelled".to_string(), |r| format!("{:?}", r.kind));
            return Err(BudgetError::ContextCancelled {
                lineage: CancelLineage {
                    origin_region: region,
                    current_region: region,
                    depth: 0,
                    reason_code,
                },
            });
        }
        if initial_ms == u64::MAX {
            return Err(BudgetError::UnlimitedSentinelCollision);
        }

        let current_budget = runtime_cx.budget();
        // Validate millisecond authority against existing runtime deadline (and
        // reject nanosecond overflow).
        let _tightened = tighten_asupersync_budget_from_kernel(
            &current_budget,
            KernelBudget::new(initial_ms),
            now,
        )?;

        // Validate cost authority against existing runtime cost_quota.
        match (current_budget.cost_quota, cost_quota) {
            (Some(parent_cost), None) => {
                return Err(BudgetError::AuthorityAmplification {
                    dimension: BudgetDimension::CostQuota,
                    parent_limit: Some(parent_cost),
                    requested_limit: None,
                });
            }
            (Some(parent_cost), Some(req_cost)) if req_cost > parent_cost => {
                return Err(BudgetError::AuthorityAmplification {
                    dimension: BudgetDimension::CostQuota,
                    parent_limit: Some(parent_cost),
                    requested_limit: Some(req_cost),
                });
            }
            _ => {}
        }

        // Validate poll authority against existing runtime poll_quota.
        if poll_quota > current_budget.poll_quota {
            return Err(BudgetError::AuthorityAmplification {
                dimension: BudgetDimension::PollQuota,
                parent_limit: Some(u64::from(current_budget.poll_quota)),
                requested_limit: Some(u64::from(poll_quota)),
            });
        }

        let account = Account::open(
            BudgetOwner::RuntimeAuthoritative,
            now,
            Deadline::after(now, initial_ms)?,
            Quota::new(cost_quota),
            Quota::new(Some(u64::from(poll_quota))),
        );
        let node = Arc::new(UnifiedNode {
            trace_id,
            region,
            parent_region: None,
            task,
            depth: 0,
            priority: current_budget.priority,
            capabilities: runtime_capability_names(&runtime_cx),
            runtime_cx,
            clock,
            parent: None,
            account: crate::sync::pl::Mutex::new(account),
        });
        node.with_account(None, |_| ());
        node.arm_deadline();
        Ok(Self { node })
    }

    /// Borrow the underlying live `asupersync::Cx` owned by this context.
    #[inline]
    #[must_use]
    pub fn asupersync_cx(&self) -> &Cx {
        &self.node.runtime_cx
    }

    /// Produce a read-only [`franken_kernel::Cx`] snapshot reflecting the live
    /// remaining balance, trace identity, capabilities, and nesting depth of
    /// this context.
    #[must_use]
    pub fn kernel_cx_snapshot(&self) -> KernelCx<'_, UnifiedCapView> {
        let budget = self.read(|account| {
            KernelBudget::new(if account.cancel_lineage.is_some() {
                0
            } else {
                account.remaining_ms()
            })
        });
        KernelCx::snapshot_at_depth(
            self.node.trace_id,
            budget,
            UnifiedCapView::new(self.node.capabilities.clone()),
            self.node.depth,
        )
    }

    /// Grant `spec` to a new child [`UnifiedCx`] backed by a fresh child runtime
    /// [`Cx`]. The child's cost and polls come out of what `self` can spend; its
    /// deadline is never later than that of `self`.
    ///
    /// The child's time runs from the present on the runtime's clock
    /// ([`Self::on_runtime_clock`]), or else from the latest instant this
    /// context was given. Use [`Self::carve_child_at`] to pass the instant.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] on insufficient balance, an elapsed deadline,
    /// authority/capability amplification, cancellation, or finalization.
    pub fn carve_child(&self, spec: ChildGrantSpec) -> Result<Self, BudgetError> {
        self.grant(self.fresh_child_cx(), spec, None)
    }

    /// [`Self::carve_child`] at the instant `now`.
    ///
    /// # Errors
    ///
    /// The same as for [`Self::carve_child`].
    pub fn carve_child_at(&self, spec: ChildGrantSpec, now: Time) -> Result<Self, BudgetError> {
        self.grant(self.fresh_child_cx(), spec, Some(now))
    }

    /// Grant `spec` to an already-allocated runtime child [`Cx`] (for example
    /// from a live `Runtime` / `Scope` child region).
    ///
    /// A limit that `child_cx` already has stays in force: in each dimension the
    /// child gets the lower of the two, and only that amount leaves `self`. The
    /// child's time runs as described for [`Self::carve_child`].
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] on region collision (`child_cx.region_id() ==
    /// self.region_id()`), insufficient balance, an elapsed deadline,
    /// authority/capability amplification, cancellation, or finalization.
    pub fn bind_child_cx(&self, child_cx: Cx, spec: ChildGrantSpec) -> Result<Self, BudgetError> {
        self.grant(child_cx, spec, None)
    }

    /// [`Self::bind_child_cx`] at the instant `now`.
    ///
    /// # Errors
    ///
    /// The same as for [`Self::bind_child_cx`].
    pub fn bind_child_cx_at(
        &self,
        child_cx: Cx,
        spec: ChildGrantSpec,
        now: Time,
    ) -> Result<Self, BudgetError> {
        self.grant(child_cx, spec, Some(now))
    }

    fn fresh_child_cx(&self) -> Cx {
        Cx::new_with_drivers(
            next_bootstrap_region_id(),
            next_bootstrap_task_id(),
            Budget::INFINITE.with_priority(self.node.priority),
            None,
            None,
            None,
            self.node.runtime_cx.timer_driver(),
            None,
        )
    }

    fn grant(
        &self,
        child_cx: Cx,
        spec: ChildGrantSpec,
        now: Option<Time>,
    ) -> Result<Self, BudgetError> {
        let parent = &self.node;
        let child_region = region_id_to_kernel(child_cx.region_id());
        if child_region == parent.region {
            return Err(BudgetError::RegionLineageMismatch {
                parent_region: parent.region,
                child_region,
            });
        }
        if spec.ms == u64::MAX {
            return Err(BudgetError::UnlimitedSentinelCollision);
        }

        // Validate capability narrowing before taking any balance lock.
        let capabilities = match spec.capabilities {
            Some(requested) => {
                let mut missing = Vec::new();
                for cap in &requested {
                    if !parent.capabilities.contains(cap) {
                        missing.push(cap.clone());
                    }
                }
                if !missing.is_empty() {
                    return Err(BudgetError::CapabilityAmplification {
                        missing_in_parent: missing,
                    });
                }
                requested
            }
            None => parent.capabilities.clone(),
        };

        let own = child_cx.budget();
        let child_task = task_id_to_kernel(child_cx.task_id());
        let node = self.change(now, |account| {
            let mut deadline = Deadline::after(account.now, spec.ms)?.meet(account.deadline);
            if let Some(own) = own.deadline {
                deadline = deadline.meet(Deadline(own));
            }
            if deadline.0 <= account.now {
                return Err(BudgetError::DeadlineElapsed {
                    now_ns: account.now.as_nanos(),
                    deadline_ns: deadline.0.as_nanos(),
                });
            }
            // Every dimension is checked before the first one is touched (K2).
            account
                .cost
                .check(BudgetDimension::CostQuota, spec.cost_quota)?;
            account
                .polls
                .check(BudgetDimension::PollQuota, Some(u64::from(spec.poll_quota)))?;

            let cost = match (spec.cost_quota, own.cost_quota) {
                (Some(asked), Some(own)) => Some(asked.min(own)),
                (asked, own) => asked.or(own),
            };
            let polls = u64::from(spec.poll_quota.min(own.poll_quota));
            let child = Account::open(
                BudgetOwner::ChildEscrow,
                account.now,
                deadline,
                account.cost.split(cost),
                account.polls.split(Some(polls)),
            );
            let node = Arc::new(UnifiedNode {
                trace_id: parent.trace_id,
                region: child_region,
                parent_region: Some(parent.region),
                task: child_task,
                depth: parent.depth.saturating_add(1),
                priority: parent.priority.min(own.priority),
                capabilities,
                // A clone, so that a refused grant drops no context in here.
                runtime_cx: child_cx.clone(),
                clock: parent.clock.clone(),
                parent: Some(Arc::clone(parent)),
                account: crate::sync::pl::Mutex::new(child),
            });
            account.live_children += 1;
            account.children.push(Arc::downgrade(&node));
            Ok(node)
        })?;
        node.with_account(None, |_| ());
        node.arm_deadline();
        Ok(Self { node })
    }

    /// Reads the account as it is now, whatever its phase.
    fn read<R>(&self, read: impl FnOnce(&Account) -> R) -> R {
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        self.node.with_account(None, |account| read(account))
    }

    /// Changes the account unless it is closed or cancelled.
    fn change<R>(
        &self,
        now: Option<Time>,
        change: impl FnOnce(&mut Account) -> Result<R, BudgetError>,
    ) -> Result<R, BudgetError> {
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        self.node.with_account(now, |account| {
            account.check_usable()?;
            change(account)
        })
    }

    /// Atomically charge `(ms, cost, polls)` against this context's single
    /// authoritative balance (used by runtime-side callers). Either all three
    /// dimensions succeed together or none is mutated.
    ///
    /// Charged milliseconds move the deadline of this context that much earlier,
    /// and with it that of every child that would now outlive it. Time that
    /// passes on the runtime's clock needs no charge.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InsufficientBalance`],
    /// [`BudgetError::ContextCancelled`], or [`BudgetError::ContextFinalized`].
    pub fn charge_runtime(
        &self,
        ms: u64,
        cost: u64,
        polls: u32,
    ) -> Result<BalanceSnapshot, BudgetError> {
        let polls = u64::from(polls);
        self.change(None, |account| {
            let available = account.remaining_ms();
            if ms > available {
                return Err(BudgetError::InsufficientBalance {
                    dimension: BudgetDimension::TimeMs,
                    requested: ms,
                    available,
                });
            }
            account.cost.check(BudgetDimension::CostQuota, Some(cost))?;
            account
                .polls
                .check(BudgetDimension::PollQuota, Some(polls))?;

            account.give_up_ms(ms);
            account.cost.spend(cost);
            account.polls.spend(polls);
            Ok(self.node.snapshot(account))
        })
    }

    /// Reconcile a candidate [`franken_kernel::Budget`] returned from a
    /// kernel-side calculation back into this context, rejecting any authority
    /// amplification and giving up the exact difference once.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::AuthorityAmplification`] if `candidate` exceeds
    /// the time this context has left (including `UNLIMITED`), or
    /// [`BudgetError::ContextCancelled`] / [`BudgetError::ContextFinalized`].
    pub fn reconcile_kernel_budget(
        &self,
        candidate: KernelBudget,
    ) -> Result<BalanceSnapshot, BudgetError> {
        self.change(None, |account| {
            let current = account.remaining_ms();
            let tightened = KernelBudget::new(current).try_tighten(candidate)?;
            account.give_up_ms(current - tightened.remaining_ms());
            Ok(self.node.snapshot(account))
        })
    }

    /// Request cancellation on this context and propagate cancellation down to
    /// every active descendant context and underlying `asupersync::Cx`,
    /// preserving the origin region and cancellation lineage.
    pub fn cancel(&self, kind: CancelKind, message: Option<&'static str>) {
        let mut reason = CancelReason::new(kind);
        if let Some(msg) = message {
            reason = reason.with_message(msg);
        }
        self.cancel_with_reason(reason);
    }

    /// Request cancellation with an explicit [`CancelReason`].
    pub fn cancel_with_reason(&self, reason: CancelReason) {
        let reason_code = match reason.message.as_deref() {
            Some(msg) => format!("{:?}:{msg}", reason.kind),
            None => format!("{:?}", reason.kind),
        };
        self.node
            .propagate_cancel_subtree(self.node.region, &reason, &reason_code);
    }

    /// Finalize this context and atomically settle unspent cost and polls back
    /// to its parent without duplicating charges. Its runtime context has no
    /// budget from then on, unless its task is already cleaning up after a
    /// cancellation: that task keeps its cleanup budget.
    ///
    /// # Errors
    ///
    /// - [`BudgetError::ContextFinalized`] if already finalized.
    /// - [`BudgetError::ActiveChildrenUnfinalized`] if any child context carved
    ///   from this node is still live.
    pub fn finalize(&self) -> Result<FinalizationReceipt, BudgetError> {
        let node = &self.node;
        let _ = node.sync_cancellation_from_ancestors_and_runtime();
        let (receipt, cost, polls) = node.with_account(None, |account| {
            if account.phase != Phase::Open {
                return Err(BudgetError::ContextFinalized);
            }
            if account.live_children > 0 {
                return Err(BudgetError::ActiveChildrenUnfinalized {
                    active_children: account.live_children,
                });
            }
            Ok((node.close(account), account.cost, account.polls))
        })?;
        node.settle_with_ancestors(cost, polls);
        Ok(receipt)
    }

    /// Return the instant that this context's remaining milliseconds are counted
    /// from: the latest one it knows of.
    #[must_use]
    pub fn anchor_time(&self) -> Time {
        self.read(|account| account.now)
    }

    /// Return the remaining millisecond duration computed directly from the
    /// live `asupersync::Cx` deadline at `anchor_time()`.
    #[must_use]
    pub fn runtime_remaining_duration(&self) -> Option<Duration> {
        let anchor = self.anchor_time();
        self.node.runtime_cx.budget().remaining_time(anchor)
    }
}

impl Drop for UnifiedCx {
    fn drop(&mut self) {
        let node = &self.node;
        if node.parent.is_none() {
            return;
        }
        let closed = node.with_account(None, |account| {
            if account.phase != Phase::Open {
                return None;
            }
            if account.live_children > 0 {
                account.phase = Phase::Abandoned;
                return None;
            }
            node.close(account);
            Some((account.cost, account.polls))
        });
        if let Some((cost, polls)) = closed {
            node.settle_with_ancestors(cost, polls);
        }
    }
}

impl KernelContext for UnifiedCx {
    fn trace_id(&self) -> TraceId {
        self.node.trace_id
    }

    fn region_id(&self) -> KernelRegionId {
        self.node.region
    }

    fn parent_region_id(&self) -> Option<KernelRegionId> {
        self.node.parent_region
    }

    fn task_id(&self) -> KernelTaskId {
        self.node.task
    }

    fn depth(&self) -> u32 {
        self.node.depth
    }

    fn budget(&self) -> KernelBudget {
        self.read(|account| KernelBudget::new(account.remaining_ms()))
    }

    fn balance_snapshot(&self) -> BalanceSnapshot {
        self.read(|account| self.node.snapshot(account))
    }

    fn is_cancelled(&self) -> bool {
        self.node
            .sync_cancellation_from_ancestors_and_runtime()
            .is_some()
    }

    fn cancel_lineage(&self) -> Option<CancelLineage> {
        self.node.sync_cancellation_from_ancestors_and_runtime()
    }

    fn is_finalized(&self) -> bool {
        self.node.account.lock().phase == Phase::Closed
    }

    fn capability_names(&self) -> Vec<String> {
        self.node.capabilities.clone()
    }

    fn charge_ms(&self, ms: u64) -> Result<KernelBudget, BudgetError> {
        let snap = self.charge_runtime(ms, 0, 0)?;
        Ok(KernelBudget::new(snap.spendable_ms))
    }

    fn charge_cost(&self, units: u64) -> Result<Option<u64>, BudgetError> {
        let snap = self.charge_runtime(0, units, 0)?;
        Ok(snap.cost_spendable)
    }

    fn charge_polls(&self, polls: u32) -> Result<u32, BudgetError> {
        let snap = self.charge_runtime(0, 0, polls)?;
        Ok(snap.poll_spendable)
    }
}

fn runtime_capability_names(cx: &Cx) -> Vec<String> {
    let caps = cx.capabilities();
    let mut names = Vec::new();
    if caps.spawn {
        names.push("spawn".to_string());
    }
    if caps.time {
        names.push("time".to_string());
    }
    if caps.entropy {
        names.push("entropy".to_string());
    }
    if caps.io {
        names.push("io".to_string());
    }
    if caps.remote {
        names.push("remote".to_string());
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    const COST: BudgetDimension = BudgetDimension::CostQuota;

    #[test]
    fn a_quota_adds_up_after_every_step() {
        let mut parent = Quota::new(Some(10));
        parent.spend(3);
        assert_eq!(parent.free(), Some(7));
        let mut child = parent.split(Some(5));
        assert_eq!((parent.free(), child.free()), (Some(2), Some(5)));
        assert_eq!(
            parent.check(COST, Some(3)),
            Err(BudgetError::InsufficientBalance {
                dimension: COST,
                requested: 3,
                available: 2,
            })
        );
        assert!(parent.check(COST, None).is_err());

        child.spend(4);
        parent.settle(&child);
        assert_eq!((parent.free(), parent.spent()), (Some(3), 7));

        // Somebody else took two. A higher number gives nothing back.
        parent.lower_to(Some(1));
        assert_eq!((parent.free(), parent.spent()), (Some(1), 9));
        parent.lower_to(Some(8));
        parent.lower_to(None);
        assert_eq!((parent.free(), parent.spent()), (Some(1), 9));
    }

    #[test]
    fn an_unbounded_quota_counts_what_was_spent() {
        let mut parent = Quota::new(None);
        assert!(parent.check(COST, None).is_ok());
        let mut bounded = parent.split(Some(5));
        let mut unbounded = parent.split(None);
        bounded.spend(5);
        unbounded.spend(u64::MAX);
        parent.settle(&bounded);
        assert_eq!((parent.free(), parent.spent()), (None, 5));
        parent.settle(&unbounded);
        assert_eq!((parent.free(), parent.spent()), (None, u64::MAX));
    }

    #[test]
    fn a_deadline_only_moves_earlier() {
        let now = Time::from_millis(10);
        let deadline = Deadline::after(now, 5).expect("15 ms");
        assert_eq!(deadline, Deadline(Time::from_millis(15)));
        assert_eq!(deadline.remaining_ms(now), 5);
        // Less than a millisecond counts as none.
        assert_eq!(deadline.remaining_ms(Time::from_nanos(14_000_001)), 0);
        assert_eq!(deadline.remaining_ms(Time::from_millis(20)), 0);

        let earlier = deadline.earlier_by(3);
        assert_eq!(earlier, Deadline(Time::from_millis(12)));
        assert_eq!(deadline.meet(earlier), earlier);
        assert_eq!(earlier.meet(deadline), earlier);
        assert_eq!(deadline.earlier_by(u64::MAX), Deadline(Time::ZERO));

        for ms in [u64::MAX, u64::MAX / NANOS_PER_MS] {
            assert_eq!(
                Deadline::after(now, ms),
                Err(BudgetError::DeadlineOverflow {
                    now_ns: now.as_nanos(),
                    remaining_ms: ms,
                })
            );
        }
    }
}
