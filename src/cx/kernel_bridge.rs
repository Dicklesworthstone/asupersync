//! Experimental: not used by the runtime. Open defects: `asupersync-bi2462.179`.
//!
//! Single-owner reconciliation between `asupersync::{Cx, Budget}` and
//! `franken_kernel::{Cx, Budget, KernelContext}` (FrankenOS UCR-04).
//!
//! # Ownership Model
//!
//! A [`UnifiedCx`] wraps one live runtime [`Cx`] and owns a single
//! authoritative balance node shared across both public interfaces:
//!
//! - Runtime callers inspect `&asupersync::Cx` via [`UnifiedCx::asupersync_cx`],
//!   whose live `CxInner::budget` and cancellation state stay synchronously
//!   reconciled with the ledger.
//! - Kernel/model callers receive `&dyn franken_kernel::KernelContext` (the
//!   exact same `UnifiedCx`) or a read-only [`franken_kernel::Cx`] snapshot via
//!   [`UnifiedCx::kernel_cx_snapshot`].
//! - Carve/spend/cancel/finalize operations are atomic and strictly conserving:
//!   carving a child escrows budget out of the parent's spendable balance so no
//!   parallel spendable grants can exist; child charges debit only the child's
//!   escrow (never double-charging the parent); finalizing a child returns only
//!   its unspent remainder to the parent; and any conversion or child grant
//!   that would amplify authority fails closed with [`BudgetError`].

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
    let remaining_ms = kernel.remaining_ms();
    let delta_ns = remaining_ms
        .checked_mul(NANOS_PER_MS)
        .ok_or(BudgetError::DeadlineOverflow {
            now_ns: now.as_nanos(),
            remaining_ms,
        })?;
    let deadline_ns =
        now.as_nanos()
            .checked_add(delta_ns)
            .ok_or(BudgetError::DeadlineOverflow {
                now_ns: now.as_nanos(),
                remaining_ms,
            })?;
    Ok(Budget::new().with_deadline(Time::from_nanos(deadline_ns)))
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
    /// Milliseconds to escrow from parent into child.
    pub ms: u64,
    /// Optional cost units to escrow from parent into child (`None` inherits
    /// unbounded cost ONLY if parent's cost is unbounded; rejected otherwise).
    pub cost_quota: Option<u64>,
    /// Poll quota to escrow from parent into child.
    pub poll_quota: u32,
    /// Optional narrowed capability subset (`None` inherits parent's set).
    pub capabilities: Option<Vec<String>>,
}

impl ChildGrantSpec {
    /// Build a child grant specification with explicit millisecond, cost, and
    /// poll quotas.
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

struct NodeState {
    owner: BudgetOwner,
    anchor_now: Time,
    priority: u8,
    initial_ms: u64,
    spendable_ms: u64,
    spent_self_ms: u64,
    spent_by_finalized_children_ms: u64,
    reserved_by_active_children_ms: u64,
    cost_initial: Option<u64>,
    cost_spendable: Option<u64>,
    cost_spent_self: u64,
    cost_spent_by_finalized_children: u64,
    cost_reserved_by_active_children: u64,
    poll_initial: u32,
    poll_spendable: u32,
    poll_spent_self: u32,
    poll_spent_by_finalized_children: u32,
    poll_reserved_by_active_children: u32,
    cancel_lineage: Option<CancelLineage>,
    finalized: bool,
    active_children: Vec<Weak<UnifiedNode>>,
}

struct UnifiedNode {
    trace_id: TraceId,
    region: KernelRegionId,
    parent_region: Option<KernelRegionId>,
    task: KernelTaskId,
    depth: u32,
    capabilities: Vec<String>,
    runtime_cx: Cx,
    parent: Option<Arc<Self>>,
    state: crate::sync::pl::Mutex<NodeState>,
}

impl UnifiedNode {
    fn sync_runtime_budget(&self, st: &NodeState) {
        let mut inner = self.runtime_cx.inner.write();
        if st.finalized {
            inner.budget = Budget::ZERO;
            return;
        }
        let deadline = st
            .spendable_ms
            .checked_mul(NANOS_PER_MS)
            .and_then(|ns| st.anchor_now.as_nanos().checked_add(ns))
            .map(Time::from_nanos);
        inner.budget = Budget {
            deadline,
            poll_quota: st.poll_spendable,
            cost_quota: st.cost_spendable,
            priority: st.priority,
        };
    }

    /// Check ancestor nodes without holding `self.state` so two node locks are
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
                let mut st = self.state.lock();
                if st.cancel_lineage.is_none() {
                    st.cancel_lineage = Some(derived.clone());
                }
            }
            if !self.runtime_cx.is_cancel_requested() {
                self.runtime_cx
                    .cancel_with(CancelKind::ParentCancelled, None);
            }
            return Some(derived);
        }

        let mut st = self.state.lock();
        if st.cancel_lineage.is_none() && self.runtime_cx.is_cancel_requested() {
            let reason_code = self
                .runtime_cx
                .cancel_reason()
                .map_or_else(|| "cancelled".to_string(), |r| format!("{:?}", r.kind));
            st.cancel_lineage = Some(CancelLineage {
                origin_region: self.region,
                current_region: self.region,
                depth: self.depth,
                reason_code,
            });
        }
        st.cancel_lineage.clone()
    }

    fn snapshot_from_state(&self, st: &NodeState) -> BalanceSnapshot {
        BalanceSnapshot {
            owner: st.owner,
            region: self.region,
            parent_region: self.parent_region,
            task: self.task,
            trace_id: self.trace_id,
            depth: self.depth,
            initial_ms: st.initial_ms,
            spendable_ms: st.spendable_ms,
            spent_self_ms: st.spent_self_ms,
            spent_by_finalized_children_ms: st.spent_by_finalized_children_ms,
            reserved_by_active_children_ms: st.reserved_by_active_children_ms,
            cost_initial: st.cost_initial,
            cost_spendable: st.cost_spendable,
            cost_spent_self: st.cost_spent_self,
            cost_spent_by_finalized_children: st.cost_spent_by_finalized_children,
            cost_reserved_by_active_children: st.cost_reserved_by_active_children,
            poll_initial: st.poll_initial,
            poll_spendable: st.poll_spendable,
            poll_spent_self: st.poll_spent_self,
            poll_spent_by_finalized_children: st.poll_spent_by_finalized_children,
            poll_reserved_by_active_children: st.poll_reserved_by_active_children,
            cancelled: st.cancel_lineage.is_some(),
            finalized: st.finalized,
        }
    }

    fn propagate_cancel_subtree(
        &self,
        origin_region: KernelRegionId,
        reason: &CancelReason,
        reason_code: &str,
    ) {
        let children: Vec<Arc<Self>> = {
            let mut st = self.state.lock();
            if st.cancel_lineage.is_none() {
                st.cancel_lineage = Some(CancelLineage {
                    origin_region,
                    current_region: self.region,
                    depth: self.depth,
                    reason_code: reason_code.to_string(),
                });
            }
            st.active_children
                .iter()
                .filter_map(Weak::upgrade)
                .collect()
        };
        if !self.runtime_cx.is_cancel_requested() {
            self.runtime_cx.cancel_with_reason(reason.clone());
        }
        for child in children {
            child.propagate_cancel_subtree(origin_region, reason, reason_code);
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
pub struct UnifiedCx {
    node: Arc<UnifiedNode>,
}

impl UnifiedCx {
    /// Wrap a live runtime [`Cx`] in a single-owner [`UnifiedCx`] root ledger.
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

        let caps = runtime_capability_names(&runtime_cx);
        let state = NodeState {
            owner: BudgetOwner::RuntimeAuthoritative,
            anchor_now: now,
            priority: current_budget.priority,
            initial_ms,
            spendable_ms: initial_ms,
            spent_self_ms: 0,
            spent_by_finalized_children_ms: 0,
            reserved_by_active_children_ms: 0,
            cost_initial: cost_quota,
            cost_spendable: cost_quota,
            cost_spent_self: 0,
            cost_spent_by_finalized_children: 0,
            cost_reserved_by_active_children: 0,
            poll_initial: poll_quota,
            poll_spendable: poll_quota,
            poll_spent_self: 0,
            poll_spent_by_finalized_children: 0,
            poll_reserved_by_active_children: 0,
            cancel_lineage: None,
            finalized: false,
            active_children: Vec::new(),
        };
        let node = Arc::new(UnifiedNode {
            trace_id,
            region,
            parent_region: None,
            task,
            depth: 0,
            capabilities: caps,
            runtime_cx,
            parent: None,
            state: crate::sync::pl::Mutex::new(state),
        });
        {
            let st = node.state.lock();
            node.sync_runtime_budget(&st);
        }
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
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let st = self.node.state.lock();
        let budget = if st.finalized || st.cancel_lineage.is_some() {
            KernelBudget::new(0)
        } else {
            KernelBudget::new(st.spendable_ms)
        };
        KernelCx::snapshot_at_depth(
            self.node.trace_id,
            budget,
            UnifiedCapView::new(self.node.capabilities.clone()),
            self.node.depth,
        )
    }

    /// Carve a scoped child [`UnifiedCx`] backed by a fresh child runtime [`Cx`],
    /// escrowing `spec` out of `self`'s spendable balance so no parallel grant
    /// is created.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] on insufficient balance, authority/capability
    /// amplification, cancellation, or finalization.
    pub fn carve_child(&self, spec: ChildGrantSpec) -> Result<Self, BudgetError> {
        let child_region = next_bootstrap_region_id();
        let child_task = next_bootstrap_task_id();
        let child_cx = Cx::new_with_drivers(
            child_region,
            child_task,
            self.node.runtime_cx.budget(),
            None,
            None,
            None,
            self.node.runtime_cx.timer_driver(),
            None,
        );
        self.bind_child_cx(child_cx, spec)
    }

    /// Bind an already-allocated runtime child [`Cx`] (for example from a live
    /// `Runtime` / `Scope` child region) into this context's authoritative
    /// budget tree, escrowing `spec` from `self`'s spendable balance.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] on region collision (`child_cx.region_id() ==
    /// self.region_id()`), insufficient balance, authority/capability
    /// amplification, cancellation, or finalization.
    pub fn bind_child_cx(&self, child_cx: Cx, spec: ChildGrantSpec) -> Result<Self, BudgetError> {
        let child_region = region_id_to_kernel(child_cx.region_id());
        let child_task = task_id_to_kernel(child_cx.task_id());
        if child_region == self.node.region {
            return Err(BudgetError::RegionLineageMismatch {
                parent_region: self.node.region,
                child_region,
            });
        }
        if spec.ms == u64::MAX {
            return Err(BudgetError::UnlimitedSentinelCollision);
        }

        // Validate capability narrowing before taking any balance lock.
        let child_caps = match spec.capabilities {
            Some(requested) => {
                let mut missing = Vec::new();
                for cap in &requested {
                    if !self.node.capabilities.contains(cap) {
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
            None => self.node.capabilities.clone(),
        };

        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let mut parent_st = self.node.state.lock();
        if parent_st.finalized {
            return Err(BudgetError::ContextFinalized);
        }
        if let Some(lineage) = parent_st.cancel_lineage.clone() {
            return Err(BudgetError::ContextCancelled { lineage });
        }

        // Check nanosecond deadline representability for the child grant.
        let _ = kernel_budget_to_asupersync(KernelBudget::new(spec.ms), parent_st.anchor_now)?;

        // Check millisecond escrow availability.
        if spec.ms > parent_st.spendable_ms {
            return Err(BudgetError::InsufficientBalance {
                dimension: BudgetDimension::TimeMs,
                requested: spec.ms,
                available: parent_st.spendable_ms,
            });
        }

        // Check cost escrow availability and authority monotonicity.
        match (parent_st.cost_spendable, spec.cost_quota) {
            (Some(parent_cost), None) => {
                return Err(BudgetError::AuthorityAmplification {
                    dimension: BudgetDimension::CostQuota,
                    parent_limit: Some(parent_cost),
                    requested_limit: None,
                });
            }
            (Some(parent_cost), Some(req_cost)) if req_cost > parent_cost => {
                return Err(BudgetError::InsufficientBalance {
                    dimension: BudgetDimension::CostQuota,
                    requested: req_cost,
                    available: parent_cost,
                });
            }
            _ => {}
        }

        // Check poll escrow availability.
        if spec.poll_quota > parent_st.poll_spendable {
            return Err(BudgetError::InsufficientBalance {
                dimension: BudgetDimension::PollQuota,
                requested: u64::from(spec.poll_quota),
                available: u64::from(parent_st.poll_spendable),
            });
        }

        // Atomically escrow carved grants out of parent's spendable balance.
        parent_st.spendable_ms -= spec.ms;
        parent_st.reserved_by_active_children_ms += spec.ms;
        if let (Some(parent_cost), Some(req_cost)) =
            (parent_st.cost_spendable.as_mut(), spec.cost_quota)
        {
            *parent_cost -= req_cost;
            parent_st.cost_reserved_by_active_children += req_cost;
        }
        parent_st.poll_spendable -= spec.poll_quota;
        parent_st.poll_reserved_by_active_children += spec.poll_quota;

        let child_state = NodeState {
            owner: BudgetOwner::ChildEscrow,
            anchor_now: parent_st.anchor_now,
            priority: parent_st.priority,
            initial_ms: spec.ms,
            spendable_ms: spec.ms,
            spent_self_ms: 0,
            spent_by_finalized_children_ms: 0,
            reserved_by_active_children_ms: 0,
            cost_initial: spec.cost_quota,
            cost_spendable: spec.cost_quota,
            cost_spent_self: 0,
            cost_spent_by_finalized_children: 0,
            cost_reserved_by_active_children: 0,
            poll_initial: spec.poll_quota,
            poll_spendable: spec.poll_quota,
            poll_spent_self: 0,
            poll_spent_by_finalized_children: 0,
            poll_reserved_by_active_children: 0,
            cancel_lineage: None,
            finalized: false,
            active_children: Vec::new(),
        };

        let child_node = Arc::new(UnifiedNode {
            trace_id: self.node.trace_id,
            region: child_region,
            parent_region: Some(self.node.region),
            task: child_task,
            depth: self.node.depth.saturating_add(1),
            capabilities: child_caps,
            runtime_cx: child_cx,
            parent: Some(Arc::clone(&self.node)),
            state: crate::sync::pl::Mutex::new(child_state),
        });

        parent_st.active_children.push(Arc::downgrade(&child_node));
        self.node.sync_runtime_budget(&parent_st);
        drop(parent_st);

        {
            let child_st = child_node.state.lock();
            child_node.sync_runtime_budget(&child_st);
        }

        Ok(Self { node: child_node })
    }

    /// Atomically charge `(ms, cost, polls)` against this context's single
    /// authoritative balance (used by runtime-side callers). Either all three
    /// dimensions succeed together or none is mutated.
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
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let mut st = self.node.state.lock();
        if st.finalized {
            return Err(BudgetError::ContextFinalized);
        }
        if let Some(lineage) = st.cancel_lineage.clone() {
            return Err(BudgetError::ContextCancelled { lineage });
        }
        if ms > st.spendable_ms {
            return Err(BudgetError::InsufficientBalance {
                dimension: BudgetDimension::TimeMs,
                requested: ms,
                available: st.spendable_ms,
            });
        }
        if let Some(avail_cost) = st.cost_spendable {
            if cost > avail_cost {
                return Err(BudgetError::InsufficientBalance {
                    dimension: BudgetDimension::CostQuota,
                    requested: cost,
                    available: avail_cost,
                });
            }
        }
        if polls > st.poll_spendable {
            return Err(BudgetError::InsufficientBalance {
                dimension: BudgetDimension::PollQuota,
                requested: u64::from(polls),
                available: u64::from(st.poll_spendable),
            });
        }

        st.spendable_ms -= ms;
        st.spent_self_ms += ms;
        if let Some(avail_cost) = st.cost_spendable.as_mut() {
            *avail_cost -= cost;
        }
        st.cost_spent_self += cost;
        st.poll_spendable -= polls;
        st.poll_spent_self += polls;

        self.node.sync_runtime_budget(&st);
        Ok(self.node.snapshot_from_state(&st))
    }

    /// Reconcile a candidate [`franken_kernel::Budget`] returned from a
    /// kernel-side calculation back into this context, rejecting any authority
    /// amplification and debiting the exact delta once.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::AuthorityAmplification`] if `candidate` exceeds
    /// the current spendable balance (including `UNLIMITED`), or
    /// [`BudgetError::ContextCancelled`] / [`BudgetError::ContextFinalized`].
    pub fn reconcile_kernel_budget(
        &self,
        candidate: KernelBudget,
    ) -> Result<BalanceSnapshot, BudgetError> {
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let mut st = self.node.state.lock();
        if st.finalized {
            return Err(BudgetError::ContextFinalized);
        }
        if let Some(lineage) = st.cancel_lineage.clone() {
            return Err(BudgetError::ContextCancelled { lineage });
        }
        let current = KernelBudget::new(st.spendable_ms);
        let tightened = current.try_tighten(candidate)?;
        let delta = st.spendable_ms - tightened.remaining_ms();
        st.spendable_ms -= delta;
        st.spent_self_ms += delta;
        self.node.sync_runtime_budget(&st);
        Ok(self.node.snapshot_from_state(&st))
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

    /// Finalize this context and atomically settle any unspent escrow back to
    /// its parent without duplicating charges.
    ///
    /// # Errors
    ///
    /// - [`BudgetError::ContextFinalized`] if already finalized.
    /// - [`BudgetError::ActiveChildrenUnfinalized`] if any child context carved
    ///   from this node has not yet finalized.
    pub fn finalize(&self) -> Result<FinalizationReceipt, BudgetError> {
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let receipt = {
            let mut st = self.node.state.lock();
            if st.finalized {
                return Err(BudgetError::ContextFinalized);
            }
            let active_unfinalized = st
                .active_children
                .iter()
                .filter_map(Weak::upgrade)
                .filter(|child| !child.state.lock().finalized)
                .count();
            if active_unfinalized > 0 {
                return Err(BudgetError::ActiveChildrenUnfinalized {
                    active_children: active_unfinalized,
                });
            }

            let spent_ms = st.spent_self_ms + st.spent_by_finalized_children_ms;
            let returned_ms = st.initial_ms - spent_ms;
            let spent_cost = st.cost_spent_self + st.cost_spent_by_finalized_children;
            let returned_cost = st.cost_initial.map(|init| init - spent_cost);
            let spent_polls = st.poll_spent_self + st.poll_spent_by_finalized_children;
            let returned_polls = st.poll_initial - spent_polls;

            st.finalized = true;
            st.spendable_ms = 0;
            st.cost_spendable = st.cost_initial.map(|_| 0);
            st.poll_spendable = 0;
            st.active_children.clear();
            self.node.sync_runtime_budget(&st);

            FinalizationReceipt {
                region: self.node.region,
                parent_region: self.node.parent_region,
                carved_ms: st.initial_ms,
                spent_ms,
                returned_ms,
                carved_cost: st.cost_initial,
                spent_cost,
                returned_cost,
                carved_polls: st.poll_initial,
                spent_polls,
                returned_polls,
                was_cancelled: st.cancel_lineage.is_some(),
            }
        };

        if let Some(parent) = &self.node.parent {
            let mut p_st = parent.state.lock();
            p_st.reserved_by_active_children_ms -= receipt.carved_ms;
            p_st.spent_by_finalized_children_ms += receipt.spent_ms;
            p_st.spendable_ms += receipt.returned_ms;

            if let (Some(carved_cost), Some(returned_cost)) =
                (receipt.carved_cost, receipt.returned_cost)
            {
                if p_st.cost_spendable.is_some() {
                    if let Some(p_spendable_cost) = p_st.cost_spendable.as_mut() {
                        *p_spendable_cost += returned_cost;
                    }
                    p_st.cost_reserved_by_active_children -= carved_cost;
                    p_st.cost_spent_by_finalized_children += receipt.spent_cost;
                }
            } else {
                p_st.cost_spent_by_finalized_children += receipt.spent_cost;
            }

            p_st.poll_reserved_by_active_children -= receipt.carved_polls;
            p_st.poll_spent_by_finalized_children += receipt.spent_polls;
            p_st.poll_spendable += receipt.returned_polls;

            p_st.active_children
                .retain(|weak| weak.upgrade().is_some_and(|c| !Arc::ptr_eq(&c, &self.node)));
            parent.sync_runtime_budget(&p_st);
        }

        Ok(receipt)
    }

    /// Return the anchor timestamp associated with this context's deadline
    /// conversion.
    #[must_use]
    pub fn anchor_time(&self) -> Time {
        self.node.state.lock().anchor_now
    }

    /// Return the remaining millisecond duration computed directly from the
    /// live `asupersync::Cx` deadline at `anchor_time()`.
    #[must_use]
    pub fn runtime_remaining_duration(&self) -> Option<Duration> {
        let anchor = self.anchor_time();
        self.node.runtime_cx.budget().remaining_time(anchor)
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
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let st = self.node.state.lock();
        KernelBudget::new(st.spendable_ms)
    }

    fn balance_snapshot(&self) -> BalanceSnapshot {
        let _ = self.node.sync_cancellation_from_ancestors_and_runtime();
        let st = self.node.state.lock();
        self.node.snapshot_from_state(&st)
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
        self.node.state.lock().finalized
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
