//! FrankenOS UCR-04 (`asupersync#95`) integration tests:
//! Unify `Cx` and `Budget` with `franken_kernel` as the shared semantic
//! vocabulary with a single authoritative balance owner and zero parallel grants.
//!
//! A deadline and a priority are only narrowed, cost and polls are split and
//! returned (`asupersync_v4_formal_semantics.md` section 12, K1 to K7).

#![cfg(feature = "full-governance")]
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use asupersync::channel::{mpsc, oneshot};
use asupersync::cx::{ChildRegionSpec, Cx};
use asupersync::lab::{LabConfig, run_async_under_lab_with_config};
use asupersync::runtime::{Runtime, RuntimeBuilder, yield_now};
use asupersync::types::{Budget, CancelKind, CancelReason, Time};
use asupersync::{
    ChildGrantSpec, UnifiedCx, asupersync_budget_to_kernel_conservative,
    asupersync_budget_to_kernel_exact, kernel_budget_to_asupersync, region_id_to_kernel,
    task_id_to_kernel, tighten_asupersync_budget_from_kernel,
};
use franken_kernel::{
    BalanceSnapshot, Budget as KernelBudget, BudgetDimension, BudgetError, FinalizationReceipt,
    KernelContext, TraceId,
};
use proptest::prelude::{
    Just, ProptestConfig, Strategy, any, prop_assert, prop_assert_eq, prop_oneof,
};
use proptest::sample::Index;
use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

fn inspect_through_asupersync_interface(cx: &Cx, anchor: Time) -> (u64, Option<u64>, u32, bool) {
    let b = cx.budget();
    let rem_ms = b
        .remaining_time(anchor)
        .map_or(0, |d| u64::try_from(d.as_millis()).expect("ms fits u64"));
    (rem_ms, b.cost_quota, b.poll_quota, cx.is_cancel_requested())
}

fn inspect_through_kernel_interface(cx: &dyn KernelContext) -> (u64, Option<u64>, u32, bool) {
    let snap = cx.balance_snapshot();
    assert!(
        snap.conservation_holds(),
        "conservation law violated: {snap:?}"
    );
    (
        cx.budget().remaining_ms(),
        snap.cost_spendable,
        snap.poll_spendable,
        cx.is_cancelled(),
    )
}

#[test]
fn ucr04_single_context_carve_spend_cancel_finalize_matches_hand_computed_balances() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let now = Time::from_secs(100);
    let trace = TraceId::from_parts(1_700_000_000_000, 0x04_04);

    runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("runtime handle");
        handle
            .spawn(async move {
                let root_rt_cx = Cx::current().expect("runtime supplies Cx");
                let root =
                    UnifiedCx::from_runtime_cx(root_rt_cx, trace, 1_000, Some(500), 200, now)
                        .expect("wrap runtime Cx");

                // Both interfaces agree initially.
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (1_000, Some(500), 200, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (1_000, Some(500), 200, false)
                );
                assert_eq!(root.trace_id(), trace);
                assert_eq!(
                    root.region_id(),
                    region_id_to_kernel(root.asupersync_cx().region_id())
                );
                assert_eq!(
                    root.task_id(),
                    task_id_to_kernel(root.asupersync_cx().task_id())
                );

                // Step 1: Carve child (400 ms, 200 cost, 80 polls).
                // Hand-computed: parent keeps its 1000 ms, and its spendable cost and polls
                // = (300, 120), reserved = (200, 80).
                let child = root
                    .carve_child(ChildGrantSpec::new(400, Some(200), 80))
                    .expect("carve child");
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (1_000, Some(300), 120, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (1_000, Some(300), 120, false)
                );
                assert_eq!(
                    inspect_through_asupersync_interface(child.asupersync_cx(), now),
                    (400, Some(200), 80, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&child),
                    (400, Some(200), 80, false)
                );
                assert_eq!(child.parent_region_id(), Some(root.region_id()));
                assert_eq!(child.depth(), 1);
                assert_eq!(child.trace_id(), trace);

                // Parallel-grant attack MUST fail: requesting cost 301 when only 300 remain
                // spendable, or 121 polls of 120.
                assert_eq!(
                    root.carve_child(ChildGrantSpec::new(100, Some(301), 10))
                        .err(),
                    Some(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::CostQuota,
                        requested: 301,
                        available: 300,
                    })
                );
                assert_eq!(
                    root.carve_child(ChildGrantSpec::new(100, Some(100), 121))
                        .err(),
                    Some(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::PollQuota,
                        requested: 121,
                        available: 120,
                    })
                );

                // Step 2: Parent spends (100 ms, 50 cost, 10 polls) through runtime interface.
                root.charge_runtime(100, 50, 10).expect("parent charge");
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (900, Some(250), 110, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (900, Some(250), 110, false)
                );

                // Step 3: Child spends (150 ms, 70 cost, 25 polls) through franken_kernel::KernelContext.
                let k_child: &dyn KernelContext = &child;
                assert_eq!(k_child.charge_ms(150), Ok(KernelBudget::new(250)));
                assert_eq!(k_child.charge_cost(70), Ok(Some(130)));
                assert_eq!(k_child.charge_polls(25), Ok(55));
                assert_eq!(
                    inspect_through_asupersync_interface(child.asupersync_cx(), now),
                    (250, Some(130), 55, false)
                );
                // Parent is NOT double-charged while child holds escrow.
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (900, Some(250), 110, false)
                );

                // Over-budget spend on child MUST fail atomically with zero mutation.
                assert_eq!(
                    k_child.charge_ms(251),
                    Err(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::TimeMs,
                        requested: 251,
                        available: 250,
                    })
                );
                assert_eq!(
                    inspect_through_kernel_interface(&child),
                    (250, Some(130), 55, false)
                );

                // Step 4: Carve grandchild (100 ms, 50 cost, 20 polls), spend (40, 15, 5),
                // cancel child -> grandchild observes cancellation on BOTH interfaces while root stays active.
                let grandchild = child
                    .carve_child(ChildGrantSpec::new(100, Some(50), 20))
                    .expect("carve grandchild");
                assert_eq!(grandchild.parent_region_id(), Some(child.region_id()));
                assert_eq!(grandchild.depth(), 2);
                grandchild
                    .charge_runtime(40, 15, 5)
                    .expect("grandchild charge");

                child.cancel(CancelKind::User, Some("child-stop"));
                assert!(!root.is_cancelled());
                assert!(!root.asupersync_cx().is_cancel_requested());
                assert!(child.is_cancelled());
                assert!(child.asupersync_cx().is_cancel_requested());
                assert!(grandchild.is_cancelled());
                assert!(grandchild.asupersync_cx().is_cancel_requested());

                let gc_lineage = grandchild
                    .cancel_lineage()
                    .expect("grandchild preserves cancel lineage");
                assert_eq!(gc_lineage.origin_region, child.region_id());
                assert_eq!(gc_lineage.current_region, grandchild.region_id());
                assert_eq!(gc_lineage.depth, 2);

                // Cancelled grandchild cannot spend more.
                assert!(matches!(
                    grandchild.charge_ms(1),
                    Err(BudgetError::ContextCancelled { .. })
                ));

                // Finalizing child while grandchild is still active MUST fail closed.
                assert_eq!(
                    child.finalize(),
                    Err(BudgetError::ActiveChildrenUnfinalized { active_children: 1 })
                );

                // Step 5: Finalize grandchild -> returns cost 35 and 15 polls to child.
                let gc_receipt = grandchild.finalize().expect("finalize grandchild");
                assert_eq!(gc_receipt.granted_ms, 100);
                assert_eq!(gc_receipt.spent_ms, 40);
                assert_eq!(gc_receipt.spent_cost, 15);
                assert_eq!(gc_receipt.returned_cost, Some(35));
                assert_eq!(gc_receipt.spent_polls, 5);
                assert_eq!(gc_receipt.returned_polls, 15);
                assert!(gc_receipt.was_cancelled);

                // Step 6: Finalize child -> returns cost 115 and 50 polls to root.
                let child_receipt = child.finalize().expect("finalize child");
                assert_eq!(child_receipt.granted_ms, 400);
                assert_eq!(child_receipt.spent_ms, 150); // the grandchild's 40 moved its own deadline
                assert_eq!(child_receipt.spent_cost, 85); // 70 + 15
                assert_eq!(child_receipt.returned_cost, Some(115)); // 200 - 85
                assert_eq!(child_receipt.spent_polls, 30); // 25 + 5
                assert_eq!(child_receipt.returned_polls, 50); // 80 - 30
                assert!(child_receipt.was_cancelled);

                // Double finalization and post-finalization spend MUST fail closed.
                assert_eq!(child.finalize(), Err(BudgetError::ContextFinalized));
                assert_eq!(child.charge_ms(1), Err(BudgetError::ContextFinalized));
                assert_eq!(
                    inspect_through_asupersync_interface(child.asupersync_cx(), now),
                    (0, Some(0), 0, true)
                );

                // Compare final parent balances against exact hand-computed values:
                // ms: 1000 - 100 (root) = 900
                // cost: 500 - 50 - 70 - 15 = 365
                // polls: 200 - 10 - 25 - 5 = 160
                let root_snap = root.balance_snapshot();
                assert!(root_snap.conservation_holds());
                assert_eq!(root_snap.spendable_ms, 900);
                assert_eq!(root_snap.spent_self_ms, 100);
                assert_eq!(root_snap.cost_spendable, Some(365));
                assert_eq!(root_snap.cost_spent_self, 50);
                assert_eq!(root_snap.cost_spent_by_finalized_children, 85);
                assert_eq!(root_snap.poll_spendable, 160);
                assert_eq!(root_snap.poll_spent_self, 10);
                assert_eq!(root_snap.poll_spent_by_finalized_children, 30);
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (900, Some(365), 160, false)
                );
                assert_eq!(
                    root.runtime_remaining_duration(),
                    Some(Duration::from_millis(900))
                );
            })
            .await;
    });
}

#[test]
fn ucr04_direct_runtime_cx_cancel_propagates_to_kernel_child_lineage() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let now = Time::from_secs(50);
    let trace = TraceId::from_parts(1_700_000_000_000, 99);

    runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("runtime handle");
        handle
            .spawn(async move {
                let root = UnifiedCx::from_runtime_cx(
                    Cx::current().expect("runtime cx"),
                    trace,
                    500,
                    Some(100),
                    50,
                    now,
                )
                .expect("root");
                let child = root
                    .carve_child(ChildGrantSpec::new(200, Some(50), 20))
                    .expect("child");

                // Cancel directly via the `asupersync::Cx` API rather than `UnifiedCx::cancel`.
                root.asupersync_cx()
                    .cancel_with(CancelKind::Timeout, Some("direct-rt-cancel"));

                assert!(root.is_cancelled());
                assert!(child.is_cancelled());
                assert!(child.asupersync_cx().is_cancel_requested());
                let lineage = child.cancel_lineage().expect("propagated lineage");
                assert_eq!(lineage.origin_region, root.region_id());
                assert_eq!(lineage.current_region, child.region_id());
                assert_eq!(child.kernel_cx_snapshot().budget(), KernelBudget::new(0));
            })
            .await;
    });
}

#[test]
fn ucr04_conversions_reject_unrepresentable_values_and_authority_amplification() {
    let now = Time::from_secs(10);

    // 1. Sub-millisecond remainder: conservative floors (never rounds up); exact rejects.
    let sub_ms = Budget::new().with_deadline(Time::from_nanos(now.as_nanos() + 1_750_000));
    assert_eq!(
        asupersync_budget_to_kernel_conservative(&sub_ms, now),
        Ok(KernelBudget::new(1))
    );
    assert_eq!(
        asupersync_budget_to_kernel_exact(&sub_ms, now),
        Err(BudgetError::SubMillisecondPrecisionLoss {
            remaining_ns: 1_750_000
        })
    );

    // 2. Exhausted runtime poll/cost quota never amplifies into positive kernel time.
    let zero_polls = Budget::new()
        .with_deadline(Time::from_secs(60))
        .with_poll_quota(0);
    assert_eq!(
        asupersync_budget_to_kernel_conservative(&zero_polls, now),
        Ok(KernelBudget::new(0))
    );
    assert_eq!(
        asupersync_budget_to_kernel_exact(&zero_polls, now),
        Err(BudgetError::RuntimeDimensionExhausted {
            dimension: BudgetDimension::PollQuota
        })
    );
    assert!(matches!(
        tighten_asupersync_budget_from_kernel(&zero_polls, KernelBudget::new(100), now),
        Err(BudgetError::AuthorityAmplification {
            dimension: BudgetDimension::PollQuota,
            ..
        })
    ));

    // 3. Nanosecond deadline overflow fails closed instead of saturating to infinite.
    let huge_ms = KernelBudget::new(u64::MAX - 1);
    assert_eq!(
        kernel_budget_to_asupersync(huge_ms, now),
        Err(BudgetError::DeadlineOverflow {
            now_ns: now.as_nanos(),
            remaining_ms: u64::MAX - 1,
        })
    );

    // 4. Tightening against a finite parent rejects wider ms or UNLIMITED.
    let finite_parent = Budget::new()
        .with_deadline(Time::from_secs(15))
        .with_cost_quota(250)
        .with_poll_quota(40);
    assert!(matches!(
        tighten_asupersync_budget_from_kernel(&finite_parent, KernelBudget::new(5_001), now),
        Err(BudgetError::AuthorityAmplification {
            dimension: BudgetDimension::TimeMs,
            parent_limit: Some(5_000),
            requested_limit: Some(5_001),
        })
    ));
    assert!(matches!(
        tighten_asupersync_budget_from_kernel(&finite_parent, KernelBudget::UNLIMITED, now),
        Err(BudgetError::AuthorityAmplification {
            dimension: BudgetDimension::TimeMs,
            parent_limit: Some(5_000),
            requested_limit: None,
        })
    ));

    // Valid narrowing preserves parent's poll/cost/priority while tightening deadline.
    let narrowed =
        tighten_asupersync_budget_from_kernel(&finite_parent, KernelBudget::new(3_000), now)
            .expect("valid narrowing");
    assert_eq!(narrowed.deadline, Some(Time::from_secs(13)));
    assert_eq!(narrowed.cost_quota, Some(250));
    assert_eq!(narrowed.poll_quota, 40);

    // 5. Reconcile & capability amplification checks on a live runtime UnifiedCx.
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let trace = TraceId::from_parts(1_700_000_000_000, 7);
    runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("runtime handle");
        handle
            .spawn(async move {
                let cx = Cx::current().expect("runtime cx");
                let root =
                    UnifiedCx::from_runtime_cx(cx, trace, 500, Some(100), 40, now).expect("root");

                assert!(matches!(
                    root.reconcile_kernel_budget(KernelBudget::new(501)),
                    Err(BudgetError::AuthorityAmplification { .. })
                ));
                assert!(matches!(
                    root.reconcile_kernel_budget(KernelBudget::UNLIMITED),
                    Err(BudgetError::AuthorityAmplification { .. })
                ));
                let after = root
                    .reconcile_kernel_budget(KernelBudget::new(320))
                    .expect("valid narrowing reconciliation");
                assert_eq!(after.spendable_ms, 320);
                assert_eq!(after.spent_self_ms, 180);
                assert!(after.conservation_holds());

                // Capability amplification on child carve is rejected.
                assert!(matches!(
                    root.carve_child(
                        ChildGrantSpec::new(100, Some(50), 10)
                            .with_capabilities(vec!["admin_root".to_string()])
                    ),
                    Err(BudgetError::CapabilityAmplification { missing_in_parent })
                        if missing_in_parent == vec!["admin_root".to_string()]
                ));

                // Unbounded cost child under finite-cost parent is rejected.
                assert!(matches!(
                    root.carve_child(ChildGrantSpec::new(100, None, 10)),
                    Err(BudgetError::AuthorityAmplification {
                        dimension: BudgetDimension::CostQuota,
                        ..
                    })
                ));
            })
            .await;
    });
}

// Deadlines are narrowed, cost and polls are split (asupersync-bi2462.179).

/// The runtime's clock starts with the process, and a request context really is
/// cancelled at its deadline. So these tests calculate with times that no run
/// reaches.
const START_MS: u64 = 12 * 60 * 60 * 1_000;

fn at(ms: u64) -> Time {
    Time::from_millis(START_MS + ms)
}

fn trace() -> TraceId {
    TraceId::from_parts(1_700_000_000_000, 0x0179)
}

fn runtime() -> Runtime {
    RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime")
}

/// A root granted at `at(0)`, in the root region of the runtime like every
/// request context. A child that is bound to it needs another region, which
/// `Cx::for_request_with_budget` gives it without a running task.
fn root(runtime: &Runtime, ms: u64, cost: Option<u64>, polls: u32) -> UnifiedCx {
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    UnifiedCx::from_runtime_cx(cx, trace(), ms, cost, polls, at(0)).expect("root")
}

/// Deadline, cost and polls in the runtime context.
fn live(context: &UnifiedCx) -> (Option<Time>, Option<u64>, u32) {
    let budget = context.asupersync_cx().budget();
    (budget.deadline, budget.cost_quota, budget.poll_quota)
}

/// Runs `body` as a task of a native current-thread runtime.
fn on_native<T, F, Fut>(body: F) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    runtime().block_on(async move {
        Runtime::current_handle()
            .expect("runtime handle")
            .spawn(async move { body(Cx::current().expect("task context")).await })
            .await
    })
}

#[test]
fn a_grant_takes_no_time_from_its_parent() {
    let runtime = runtime();
    let root = root(&runtime, 1_000, Some(500), 200);
    let child = root
        .carve_child(ChildGrantSpec::new(600, Some(200), 80))
        .expect("600 of 1000 ms");
    assert_eq!(live(&root), (Some(at(1_000)), Some(300), 120));
    assert_eq!(live(&child), (Some(at(600)), Some(200), 80));

    // A second child may run beside the first for the whole time.
    let beside = root
        .carve_child(ChildGrantSpec::new(1_000, Some(100), 20))
        .expect("the same time once more");
    assert_eq!(live(&beside), (Some(at(1_000)), Some(100), 20));

    // What the children do with their time is no concern of the parent.
    child.charge_ms(600).expect("the child's whole window");
    let receipt = child.finalize().expect("finalize child");
    assert_eq!((receipt.granted_ms, receipt.spent_ms), (600, 600));
    beside.finalize().expect("finalize the second child");
    assert_eq!(live(&root), (Some(at(1_000)), Some(500), 200));
}

#[test]
fn a_late_grant_runs_from_the_instant_of_the_grant() {
    let runtime = runtime();
    let root = root(&runtime, 1_000, Some(500), 200);
    let late = root
        .carve_child_at(ChildGrantSpec::new(200, Some(10), 1), at(700))
        .expect("grant at 700 ms");
    assert_eq!(live(&late).0, Some(at(900)));
    assert_eq!(root.anchor_time(), at(700));
    assert_eq!(root.budget(), KernelBudget::new(300));

    // No child outlives its parent.
    let cut = root
        .carve_child_at(ChildGrantSpec::new(600, Some(10), 1), at(700))
        .expect("grant that the parent's deadline cuts");
    assert_eq!(live(&cut).0, Some(at(1_000)));
    assert_eq!(cut.balance_snapshot().initial_ms, 300);

    // Time does not run backwards: an instant in the past counts as 700 ms.
    let past = root
        .carve_child_at(ChildGrantSpec::new(200, Some(10), 1), at(100))
        .expect("grant with an old instant");
    assert_eq!(live(&past).0, Some(at(900)));

    // At the deadline nothing can be granted, and a refusal takes nothing.
    let before = root.balance_snapshot();
    assert_eq!(
        root.carve_child(ChildGrantSpec::new(0, Some(10), 1)).err(),
        Some(BudgetError::DeadlineElapsed {
            now_ns: at(700).as_nanos(),
            deadline_ns: at(700).as_nanos(),
        })
    );
    assert_eq!(root.balance_snapshot(), before);
    assert_eq!(
        root.carve_child_at(ChildGrantSpec::new(200, Some(10), 1), at(1_000))
            .err(),
        Some(BudgetError::DeadlineElapsed {
            now_ns: at(1_000).as_nanos(),
            deadline_ns: at(1_000).as_nanos(),
        })
    );
    assert_eq!(live(&root), (Some(at(1_000)), Some(470), 197));
}

#[test]
fn a_dropped_child_has_spent_what_it_spent() {
    let runtime = runtime();
    let root = root(&runtime, 1_000, Some(500), 200);
    let child = root
        .carve_child(ChildGrantSpec::new(600, Some(200), 80))
        .expect("child");
    child.charge_runtime(30, 50, 7).expect("charge");
    let abandoned = child.asupersync_cx().clone();
    drop(child);

    let after = root.balance_snapshot();
    assert_eq!(after.cost_spendable, Some(450));
    assert_eq!(after.cost_spent_by_finalized_children, 50);
    assert_eq!(after.cost_reserved_by_active_children, 0);
    assert_eq!(after.poll_spendable, 193);
    assert_eq!(after.poll_spent_by_finalized_children, 7);
    assert_eq!(after.poll_reserved_by_active_children, 0);
    assert_eq!(live(&root), (Some(at(1_000)), Some(450), 193));
    // Whoever still holds the child's runtime context cannot spend any more.
    assert_eq!(abandoned.budget(), Budget::ZERO);

    let receipt = root.finalize().expect("no child is live");
    assert_eq!((receipt.spent_cost, receipt.returned_cost), (50, Some(450)));
}

#[test]
fn a_dropped_child_settles_with_the_last_of_its_own_children() {
    for finalized in [true, false] {
        let runtime = runtime();
        let root = root(&runtime, 1_000, Some(500), 200);
        let child = root
            .carve_child(ChildGrantSpec::new(600, Some(200), 80))
            .expect("child");
        let grandchild = child
            .carve_child(ChildGrantSpec::new(600, Some(100), 40))
            .expect("grandchild");
        let last = grandchild
            .carve_child(ChildGrantSpec::new(600, Some(60), 30))
            .expect("great-grandchild");
        child.charge_cost(20).expect("charge the child");
        drop(child);
        drop(grandchild);

        // The last one can still spend its grant, so nothing has returned yet.
        last.charge_cost(25).expect("the grant still holds");
        let waiting = root.balance_snapshot();
        assert_eq!(waiting.cost_spendable, Some(300));
        assert_eq!(waiting.cost_reserved_by_active_children, 200);
        assert_eq!(waiting.cost_spent_by_finalized_children, 0);
        assert_eq!(
            root.finalize(),
            Err(BudgetError::ActiveChildrenUnfinalized { active_children: 1 })
        );

        if finalized {
            let receipt = last.finalize().expect("finalize the last one");
            assert_eq!(receipt.spent_cost, 25);
        } else {
            drop(last);
        }
        let settled = root.balance_snapshot();
        assert_eq!(settled.cost_spendable, Some(455), "finalized: {finalized}");
        assert_eq!(settled.cost_reserved_by_active_children, 0);
        assert_eq!(settled.cost_spent_by_finalized_children, 45);
        assert_eq!(settled.poll_spendable, 200);
        assert_eq!(live(&root), (Some(at(1_000)), Some(455), 200));
        root.finalize().expect("no child is live");
    }
}

#[test]
fn binding_keeps_the_limits_that_the_child_already_has() {
    let runtime = runtime();
    let parent = root(&runtime, 1_000, Some(500), 200);
    let own = Budget {
        deadline: Some(at(200)),
        poll_quota: 20,
        cost_quota: Some(30),
        priority: 0,
    };
    let child = parent
        .bind_child_cx(
            Cx::for_request_with_budget(own),
            ChildGrantSpec::new(500, Some(100), 50),
        )
        .expect("bind a tighter context");
    assert_eq!(child.asupersync_cx().budget(), own);
    // The next call on the account does not bring the wider grant back.
    child.charge_cost(1).expect("charge");
    assert_eq!(live(&child), (Some(at(200)), Some(29), 20));
    // The parent gave only what the child can use.
    assert_eq!(live(&parent), (Some(at(1_000)), Some(470), 180));
    child.finalize().expect("finalize");
    assert_eq!(live(&parent), (Some(at(1_000)), Some(499), 200));

    // A parent without a cost limit counts what such a child spends all the same.
    let unbounded = root(&runtime, 1_000, None, 200);
    let child = unbounded
        .bind_child_cx(
            Cx::for_request_with_budget(own),
            ChildGrantSpec::new(500, None, 50),
        )
        .expect("bind a context with a cost limit");
    assert_eq!(live(&child).1, Some(30));
    child.charge_cost(30).expect("the whole limit");
    drop(child);
    let after = unbounded.balance_snapshot();
    assert_eq!(after.cost_spendable, None);
    assert_eq!(after.cost_spent_by_finalized_children, 30);
}

#[test]
fn no_child_gets_a_higher_priority_than_its_parent() {
    let priority = |context: &UnifiedCx| context.asupersync_cx().budget().priority;
    let with_priority =
        |priority| Cx::for_request_with_budget(Budget::INFINITE.with_priority(priority));
    let grant = || ChildGrantSpec::new(500, None, 10);

    let root = UnifiedCx::from_runtime_cx(with_priority(50), trace(), 1_000, None, 200, at(0))
        .expect("root");
    let higher = root
        .bind_child_cx(with_priority(200), grant())
        .expect("a child that asks for more");
    assert_eq!(priority(&higher), 50);
    higher.charge_polls(1).expect("charge");
    assert_eq!(priority(&higher), 50);

    let lower = root
        .bind_child_cx(with_priority(3), grant())
        .expect("a child that asks for less");
    assert_eq!(priority(&lower), 3);
    let below = lower
        .bind_child_cx(with_priority(200), ChildGrantSpec::new(500, None, 1))
        .expect("grandchild");
    assert_eq!(priority(&below), 3);

    let carved = root.carve_child(grant()).expect("carved child");
    assert_eq!(priority(&carved), 50);
}

#[test]
fn an_earlier_deadline_reaches_every_child_that_would_outlive_it() {
    let runtime = runtime();
    let root = root(&runtime, 1_000, Some(500), 200);
    let child = root
        .carve_child(ChildGrantSpec::new(900, Some(100), 40))
        .expect("child");
    let grandchild = child
        .carve_child(ChildGrantSpec::new(800, Some(50), 20))
        .expect("grandchild");
    let short = root
        .carve_child(ChildGrantSpec::new(100, Some(100), 40))
        .expect("short child");
    let deadlines = || [&root, &child, &grandchild, &short].map(|context| live(context).0);

    root.charge_ms(300).expect("charge");
    assert_eq!(deadlines(), [at(700), at(700), at(700), at(100)].map(Some));
    root.reconcile_kernel_budget(KernelBudget::new(500))
        .expect("narrow");
    assert_eq!(deadlines(), [at(500), at(500), at(500), at(100)].map(Some));
    assert_eq!(grandchild.budget(), KernelBudget::new(500));
    assert!(matches!(
        grandchild.charge_ms(501),
        Err(BudgetError::InsufficientBalance { available: 500, .. })
    ));
    // A charge on a child stays with the child.
    child.charge_ms(100).expect("charge the child");
    assert_eq!(deadlines(), [at(500), at(400), at(400), at(100)].map(Some));
}

struct Waited {
    child_ran: Duration,
    child_ended_by: Option<CancelKind>,
    child: FinalizationReceipt,
    parent: BalanceSnapshot,
}

/// A root with 4 s grants 2.5 s and only waits. The child does nothing either,
/// so its deadline alone ends it.
async fn wait_for_a_child_that_uses_its_whole_grant(cx: Cx) -> Waited {
    let root = UnifiedCx::on_runtime_clock(cx.clone(), trace(), 4_000, Some(500), 10_000)
        .expect("root on the runtime's clock");
    let root = Arc::new(root);
    let region = cx
        .open_child_region(ChildRegionSpec::inherit())
        .await
        .expect("child region");
    let parent = Arc::clone(&root);
    let mut task = region
        .cx()
        .spawn(move |cx| async move {
            let child = parent
                .bind_child_cx(cx.clone(), ChildGrantSpec::new(2_500, Some(200), 1_000))
                .expect("grant");
            let start = cx.now();
            child.charge_cost(50).expect("charge");
            let (_open, mut never) = mpsc::channel::<()>(1);
            let waited = never.recv(&cx).await;
            assert_eq!(waited, Err(mpsc::RecvError::Cancelled));
            (
                Duration::from_nanos(cx.now().duration_since(start)),
                cx.cancel_reason().map(|reason| reason.kind),
                child.finalize().expect("finalize the child"),
            )
        })
        .expect("spawn the child");
    let (child_ran, child_ended_by, child) = task
        .join(&cx)
        .await
        .expect("the parent lives on and gets the child's result");
    cx.checkpoint().expect("the parent has time left");
    region.close().await.expect("close the child region");
    Waited {
        child_ran,
        child_ended_by,
        child,
        parent: root.balance_snapshot(),
    }
}

fn check_waited(waited: &Waited, latest: Duration) {
    assert!(
        waited.child_ran >= Duration::from_millis(2_490) && waited.child_ran < latest,
        "the child ran for {:?}",
        waited.child_ran
    );
    assert_eq!(waited.child_ended_by, Some(CancelKind::Deadline));
    assert_eq!(waited.child.granted_ms, 2_500);
    assert_eq!(waited.child.spent_cost, 50);
    let parent = &waited.parent;
    assert!(parent.conservation_holds(), "{parent:?}");
    assert!(!parent.cancelled, "{parent:?}");
    assert!(
        parent.spendable_ms > 0 && parent.spendable_ms <= 1_510,
        "{parent:?}"
    );
    assert_eq!(parent.cost_spendable, Some(450));
}

#[test]
fn a_parent_outlives_a_child_that_uses_its_whole_grant_on_real_time() {
    let waited = on_native(wait_for_a_child_that_uses_its_whole_grant);
    check_waited(&waited, Duration::from_millis(4_000));
}

#[test]
fn a_parent_outlives_a_child_that_uses_its_whole_grant_in_the_lab() {
    for seed in 0..32 {
        let config = LabConfig::new(seed).with_auto_advance();
        let (waited, report) =
            run_async_under_lab_with_config(config, wait_for_a_child_that_uses_its_whole_grant);
        assert!(report.quiescent, "seed {seed}");
        check_waited(&waited, Duration::from_millis(2_600));
    }
}

#[test]
fn a_parked_child_ends_at_a_deadline_that_moved_while_it_waited() {
    let (ran, ended_by, root_cancelled) = on_native(|cx| async move {
        let root = UnifiedCx::on_runtime_clock(cx.clone(), trace(), 60_000, None, 10_000)
            .expect("root on the runtime's clock");
        let middle = Arc::new(
            root.carve_child(ChildGrantSpec::new(50_000, None, 5_000))
                .expect("middle"),
        );
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region");
        let parent = Arc::clone(&middle);
        let (ready, mut waiting) = oneshot::channel();
        let mut task = region
            .cx()
            .spawn(move |cx| async move {
                let _child = parent
                    .bind_child_cx(cx.clone(), ChildGrantSpec::new(50_000, None, 1_000))
                    .expect("grant");
                let start = cx.now();
                let (_open, mut never) = mpsc::channel::<()>(1);
                ready.send(&cx, ()).expect("the parent waits for this");
                let waited = never.recv(&cx).await;
                assert_eq!(waited, Err(mpsc::RecvError::Cancelled));
                (
                    Duration::from_nanos(cx.now().duration_since(start)),
                    cx.cancel_reason().map(|reason| reason.kind),
                )
            })
            .expect("spawn the child");
        // One thread: this task runs again only after the child has parked.
        waiting.recv(&cx).await.expect("the child is parked");
        middle
            .reconcile_kernel_budget(KernelBudget::new(300))
            .expect("300 ms are less than it has");
        let (ran, ended_by) = task.join(&cx).await.expect("the child's result");
        region.close().await.expect("close the child region");
        (ran, ended_by, root.is_cancelled())
    });
    assert_eq!(ended_by, Some(CancelKind::Deadline));
    assert!(ran < Duration::from_secs(20), "the child ran for {ran:?}");
    assert!(!root_cancelled);
}

#[test]
fn polls_that_the_runtime_counted_are_not_given_back() {
    on_native(|cx| async move {
        let root = UnifiedCx::on_runtime_clock(cx.clone(), trace(), 60_000, Some(500), 200)
            .expect("root on the runtime's clock");
        for _ in 0..10 {
            yield_now().await;
        }
        let left = cx.budget().poll_quota;
        assert!(left <= 195, "the scheduler counts polls: {left} of 200");

        let charged = root.charge_runtime(0, 1, 0).expect("charge one cost unit");
        assert_eq!(cx.budget().poll_quota, left);
        assert_eq!(charged.poll_spendable, left);
        assert_eq!(charged.poll_spent_self, 200 - left);
        assert!(charged.conservation_holds(), "{charged:?}");

        // A child gets its polls out of what is really left.
        assert_eq!(
            root.carve_child(ChildGrantSpec::new(100, Some(1), 200))
                .err(),
            Some(BudgetError::InsufficientBalance {
                dimension: BudgetDimension::PollQuota,
                requested: 200,
                available: u64::from(left),
            })
        );
    });
}

#[test]
fn a_cancelled_task_keeps_its_cleanup_budget() {
    on_native(|cx| async move {
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region");
        let (ready, mut running) = oneshot::channel();
        let mut task = region
            .cx()
            .spawn(move |cx| async move {
                let context =
                    UnifiedCx::on_runtime_clock(cx.clone(), trace(), 60_000, Some(500), 10_000)
                        .expect("root on the runtime's clock");
                ready.send(&cx, ()).expect("the parent waits for this");
                while cx.checkpoint().is_ok() {
                    yield_now().await;
                }
                // The runtime installs its cleanup budget after the task has
                // acknowledged the cancellation. That one has no cost limit.
                for _ in 0..1_000 {
                    if cx.budget().cost_quota.is_none() {
                        break;
                    }
                    yield_now().await;
                }
                let cleanup = cx.budget();
                assert_eq!(cleanup.cost_quota, None, "the task is in its cleanup");
                let snapshot = context.balance_snapshot();
                assert_eq!(snapshot.cost_spendable, Some(500));
                assert_eq!(cx.budget(), cleanup, "after reading the account");
                let receipt = context.finalize().expect("finalize");
                assert_eq!(cx.budget(), cleanup, "after closing the account");
                receipt
            })
            .expect("spawn the child");
        running.recv(&cx).await.expect("the child runs");
        region
            .cancel(CancelReason::user("stop"))
            .expect("cancel the child region");
        let receipt = task.join(&cx).await.expect("the child's receipt");
        assert!(receipt.was_cancelled);
        region.close().await.expect("close the child region");
    });
}

#[test]
fn a_parent_that_closes_right_behind_its_child_has_its_spending() {
    let runtime = runtime();
    let root = root(&runtime, 1_000, None, 0);
    for round in 0..5_000 {
        let parent = root
            .carve_child(ChildGrantSpec::new(1_000, Some(10), 0))
            .expect("parent");
        let child = parent
            .carve_child(ChildGrantSpec::new(1_000, Some(10), 0))
            .expect("child");
        child.charge_cost(3).expect("charge");
        let receipt = std::thread::scope(|scope| {
            scope.spawn(|| child.finalize().expect("finalize the child"));
            loop {
                match parent.finalize() {
                    Ok(receipt) => break receipt,
                    Err(BudgetError::ActiveChildrenUnfinalized { .. }) => std::hint::spin_loop(),
                    Err(error) => panic!("round {round}: {error}"),
                }
            }
        });
        assert_eq!(receipt.spent_cost, 3, "round {round}");
    }
    assert_eq!(
        root.balance_snapshot().cost_spent_by_finalized_children,
        15_000
    );
}

/// The budget cases that FrankenOS computed by hand. `cost` is the cost quota,
/// `cpu` the poll quota, and one time unit of the file is a millisecond here.
#[test]
fn the_budget_cases_of_the_kernel_profile_hold_on_the_bridge() {
    const FILE: &str = include_str!("fixtures/kernel_profile/ucr21_cases.txt");
    const CASES: [&str; 3] = [
        "carve-refuse-spend-return",
        "vector-over-carve",
        "priority-increase-attempt",
    ];
    const LONG_MS: u64 = 1_000_000;

    fn field<'a>(words: &[&'a str], name: &str) -> Option<&'a str> {
        words
            .iter()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
    }
    fn number(words: &[&str], name: &str) -> u64 {
        let value = field(words, name).unwrap_or_else(|| panic!("no {name} in {words:?}"));
        value.parse().expect("a number")
    }
    fn polls(amount: u64) -> u32 {
        u32::try_from(amount).expect("small number of polls")
    }
    fn reply<T>(result: Result<T, BudgetError>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(BudgetError::InsufficientBalance { .. }) => "refused exhausted".to_string(),
            Err(BudgetError::ContextCancelled { .. }) => "refused closing".to_string(),
            Err(error) => error.to_string(),
        }
    }
    fn observed(context: &UnifiedCx, name: &str) -> String {
        let snapshot = context.balance_snapshot();
        assert!(snapshot.conservation_holds(), "{snapshot:?}");
        let budget = context.asupersync_cx().budget();
        match name {
            "free.cost" => snapshot.cost_spendable.expect("bounded cost").to_string(),
            "free.cpu" => snapshot.poll_spendable.to_string(),
            "spent.cost" => {
                (snapshot.cost_spent_self + snapshot.cost_spent_by_finalized_children).to_string()
            }
            "spent.cpu" => {
                (snapshot.poll_spent_self + snapshot.poll_spent_by_finalized_children).to_string()
            }
            "ceiling" => budget.priority.to_string(),
            "deadline" => {
                let deadline = budget.deadline.expect("a deadline");
                (deadline.as_millis() - START_MS).to_string()
            }
            "phase" if snapshot.finalized => "closed".to_string(),
            "phase" => "open".to_string(),
            other => panic!("unknown field {other}"),
        }
    }

    let runtime = runtime();
    let mut replayed = Vec::new();
    for case in FILE.split("\ncase ").skip(1) {
        let (head, steps) = case.split_once('\n').expect("a case has steps");
        let name = head.split(' ').next().expect("a case has a name");
        if !CASES.contains(&name) {
            continue;
        }
        let mut regions: Vec<UnifiedCx> = Vec::new();
        for line in steps.lines().filter(|line| !line.is_empty()) {
            let (step, expected) = line.split_once(" => ").unwrap_or((line, ""));
            let words: Vec<&str> = step.split_whitespace().collect();
            let own = Budget {
                deadline: field(&words, "deadline")
                    .filter(|value| *value != "inf")
                    .map(|value| at(value.parse().expect("a deadline"))),
                priority: field(&words, "ceiling")
                    .map_or(u8::MAX, |value| value.parse().expect("a ceiling")),
                ..Budget::INFINITE
            };
            let region = |regions: &[UnifiedCx]| -> usize {
                let index = words[1].parse().expect("a region");
                assert!(index < regions.len(), "{name}: {line}");
                index
            };
            let result = match words[0] {
                "root" => {
                    let window = own
                        .deadline
                        .map_or(LONG_MS, |deadline| deadline.as_millis() - START_MS);
                    let context = UnifiedCx::from_runtime_cx(
                        runtime.request_cx_with_budget(own),
                        trace(),
                        window,
                        Some(number(&words, "cost")),
                        polls(number(&words, "cpu")),
                        at(0),
                    );
                    regions.push(context.expect("root"));
                    String::new()
                }
                "carve" => {
                    let spec = ChildGrantSpec::new(
                        LONG_MS,
                        Some(number(&words, "cost")),
                        polls(number(&words, "cpu")),
                    );
                    let child_cx = Cx::for_request_with_budget(own);
                    match regions[region(&regions)].bind_child_cx(child_cx, spec) {
                        Ok(child) => {
                            regions.push(child);
                            format!("child {}", regions.len() - 1)
                        }
                        Err(error) => reply::<()>(Err(error)),
                    }
                }
                "spend" => {
                    let amount = words[3].parse().expect("an amount");
                    let context = &regions[region(&regions)];
                    match words[2] {
                        "cost" => reply(context.charge_cost(amount)),
                        "cpu" => reply(context.charge_polls(polls(amount))),
                        other => panic!("{name}: cannot spend {other}"),
                    }
                }
                "cancel" => {
                    regions[region(&regions)].cancel(CancelKind::User, None);
                    "ok".to_string()
                }
                // The bridge runs no members, so there is nothing to drain.
                "drain" => "ok".to_string(),
                "finalize" => reply(regions[region(&regions)].finalize()),
                // Finalizing closes an account on the bridge.
                "close" if regions[region(&regions)].is_finalized() => "ok".to_string(),
                "expect" => {
                    for word in &words[2..] {
                        let (field, value) = word.split_once('=').expect("field=value");
                        assert_eq!(
                            observed(&regions[region(&regions)], field),
                            value,
                            "{name}: {line}"
                        );
                    }
                    String::new()
                }
                other => panic!("{name}: unknown step {other}"),
            };
            assert_eq!(result, expected, "{name}: {line}");
        }
        replayed.push(name);
    }
    assert_eq!(replayed, CASES);
}

const PROGRAMS: u32 = 10_000;

/// The limits that a child's runtime context already has.
#[derive(Clone, Copy, Debug)]
struct Own {
    ms: Option<u64>,
    cost: Option<u64>,
    polls: u32,
    priority: u8,
}

/// Each `Index` picks one of the contexts that still have a handle.
#[derive(Clone, Debug)]
enum Step {
    Grant {
        from: Index,
        later: u64,
        ms: u64,
        cost: Option<u64>,
        polls: u32,
        own: Own,
    },
    Charge {
        on: Index,
        ms: u64,
        cost: u64,
        polls: u32,
    },
    Narrow {
        on: Index,
        ms: u64,
    },
    Cancel(Index),
    Finalize(Index),
    Drop(Index),
}

#[derive(Clone, Debug)]
struct Program {
    root_cost: Option<u64>,
    root_priority: u8,
    steps: Vec<Step>,
}

fn program() -> impl Strategy<Value = Program> {
    let cost = || proptest::option::weighted(0.8, 0_u64..300);
    let own = (
        proptest::option::of(0_u64..2_000),
        cost(),
        prop_oneof![Just(u32::MAX), 0_u32..300],
        any::<u8>(),
    )
        .prop_map(|(ms, cost, polls, priority)| Own {
            ms,
            cost,
            polls,
            priority,
        });
    let grant = (
        any::<Index>(),
        0_u64..200,
        0_u64..2_000,
        cost(),
        0_u32..300,
        own,
    )
        .prop_map(|(from, later, ms, cost, polls, own)| Step::Grant {
            from,
            later,
            ms,
            cost,
            polls,
            own,
        });
    let charge =
        (any::<Index>(), 0_u64..400, 0_u64..120, 0_u32..120).prop_map(|(on, ms, cost, polls)| {
            Step::Charge {
                on,
                ms,
                cost,
                polls,
            }
        });
    let step = prop_oneof![
        6 => grant,
        6 => charge,
        1 => (any::<Index>(), 0_u64..4_000).prop_map(|(on, ms)| Step::Narrow { on, ms }),
        1 => any::<Index>().prop_map(Step::Cancel),
        4 => any::<Index>().prop_map(Step::Finalize),
        3 => any::<Index>().prop_map(Step::Drop),
    ];
    (
        proptest::option::weighted(0.8, 0_u64..1_000),
        any::<u8>(),
        proptest::collection::vec(step, 1..40),
    )
        .prop_map(|(root_cost, root_priority, steps)| Program {
            root_cost,
            root_priority,
            steps,
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Live,
    Finalized,
    Dropped,
}

#[derive(Clone, Copy, Debug)]
struct Amount {
    limit: Option<u64>,
    spent: u64,
}

#[derive(Debug)]
struct Expected {
    parent: Option<usize>,
    now: u64,
    granted_ms: u64,
    deadline: u64,
    given_up: u64,
    priority: u8,
    /// Cost and polls.
    amounts: [Amount; 2],
    cancelled: bool,
    end: End,
}

/// What the contract says, computed anew from the whole tree for every question.
/// It keeps no running balance, so it cannot share a mistake with the account.
#[derive(Debug)]
struct Model(Vec<Expected>);

type Refusal = &'static str;

impl Model {
    fn children(&self, of: usize) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len()).filter(move |child| self.0[*child].parent == Some(of))
    }

    /// Nobody can spend from it any more, neither it nor a child.
    fn settled(&self, n: usize) -> bool {
        self.0[n].end != End::Live && self.children(n).all(|child| self.settled(child))
    }

    fn unsettled_children(&self, n: usize) -> usize {
        self.children(n)
            .filter(|child| !self.settled(*child))
            .count()
    }

    fn spent_by_children(&self, n: usize, dimension: usize) -> u64 {
        self.children(n)
            .filter(|child| self.settled(*child))
            .map(|child| {
                self.0[child].amounts[dimension].spent + self.spent_by_children(child, dimension)
            })
            .sum()
    }

    fn granted(&self, n: usize, dimension: usize) -> u64 {
        if self.0[n].amounts[dimension].limit.is_none() {
            return 0;
        }
        self.children(n)
            .filter(|child| !self.settled(*child))
            .map(|child| {
                self.0[child].amounts[dimension]
                    .limit
                    .expect("bounded like its parent")
            })
            .sum()
    }

    fn free(&self, n: usize, dimension: usize) -> Option<u64> {
        let amount = self.0[n].amounts[dimension];
        amount.limit.map(|limit| {
            limit - amount.spent - self.spent_by_children(n, dimension) - self.granted(n, dimension)
        })
    }

    fn cancelled(&self, n: usize) -> bool {
        let node = &self.0[n];
        node.cancelled || node.parent.is_some_and(|parent| self.cancelled(parent))
    }

    fn usable(&self, n: usize) -> Result<(), Refusal> {
        if self.0[n].end != End::Live {
            Err("finalized")
        } else if self.cancelled(n) {
            Err("cancelled")
        } else {
            Ok(())
        }
    }

    fn enough(&self, n: usize, dimension: usize, amount: Option<u64>) -> Result<(), Refusal> {
        match (self.free(n, dimension), amount) {
            (Some(_), None) => Err("amplification"),
            (Some(free), Some(amount)) if amount > free => Err("balance"),
            _ => Ok(()),
        }
    }

    fn time_left(&self, n: usize) -> u64 {
        self.0[n].deadline.saturating_sub(self.0[n].now)
    }

    fn give_up(&mut self, n: usize, ms: u64) {
        self.0[n].deadline -= ms;
        self.0[n].given_up += ms;
        self.narrow_children(n);
    }

    fn narrow_children(&mut self, n: usize) {
        let deadline = self.0[n].deadline;
        let children: Vec<usize> = self.children(n).collect();
        for child in children {
            self.0[child].deadline = self.0[child].deadline.min(deadline);
            self.narrow_children(child);
        }
    }
}

fn least(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn refusal<T>(result: &Result<T, BudgetError>) -> Result<(), Refusal> {
    match result {
        Ok(_) => Ok(()),
        Err(BudgetError::InsufficientBalance { .. }) => Err("balance"),
        Err(BudgetError::AuthorityAmplification { .. }) => Err("amplification"),
        Err(BudgetError::ContextCancelled { .. }) => Err("cancelled"),
        Err(BudgetError::ContextFinalized) => Err("finalized"),
        Err(BudgetError::ActiveChildrenUnfinalized { .. }) => Err("children"),
        Err(BudgetError::DeadlineElapsed { .. }) => Err("elapsed"),
        Err(_) => Err("other"),
    }
}

/// Compares every context that still has a handle with the model.
fn check_all(model: &Model, handles: &[Option<UnifiedCx>]) -> Result<(), TestCaseError> {
    for (n, handle) in handles.iter().enumerate() {
        let Some(context) = handle else {
            continue;
        };
        let expected = &model.0[n];
        let open = expected.end == End::Live;
        let left = |dimension| {
            let free = model.free(n, dimension);
            if open { free } else { free.map(|_| 0) }
        };
        let snapshot = context.balance_snapshot();
        prop_assert!(snapshot.conservation_holds(), "{n}: {snapshot:?}");
        prop_assert_eq!(snapshot.initial_ms, expected.granted_ms);
        prop_assert_eq!(snapshot.spent_self_ms, expected.given_up);
        prop_assert_eq!(
            snapshot.spendable_ms,
            if open { model.time_left(n) } else { 0 }
        );
        prop_assert_eq!(snapshot.cost_initial, expected.amounts[0].limit);
        prop_assert_eq!(snapshot.cost_spendable, left(0));
        prop_assert_eq!(snapshot.cost_spent_self, expected.amounts[0].spent);
        prop_assert_eq!(
            snapshot.cost_spent_by_finalized_children,
            model.spent_by_children(n, 0)
        );
        prop_assert_eq!(
            snapshot.cost_reserved_by_active_children,
            model.granted(n, 0)
        );
        prop_assert_eq!(Some(u64::from(snapshot.poll_spendable)), left(1));
        prop_assert_eq!(
            u64::from(snapshot.poll_spent_self),
            expected.amounts[1].spent
        );
        prop_assert_eq!(
            u64::from(snapshot.poll_spent_by_finalized_children),
            model.spent_by_children(n, 1)
        );
        prop_assert_eq!(
            u64::from(snapshot.poll_reserved_by_active_children),
            model.granted(n, 1)
        );
        prop_assert_eq!(snapshot.cancelled, model.cancelled(n));
        prop_assert_eq!(snapshot.finalized, !open);

        let budget = context.asupersync_cx().budget();
        if !open {
            prop_assert_eq!(budget, Budget::ZERO);
            continue;
        }
        prop_assert_eq!(budget.deadline, Some(at(expected.deadline)));
        prop_assert_eq!(budget.cost_quota, left(0));
        prop_assert_eq!(Some(u64::from(budget.poll_quota)), left(1));
        prop_assert_eq!(budget.priority, expected.priority);
        // kp.budget.attributes_monotone, read from the runtime contexts alone.
        let parent = expected.parent.and_then(|parent| handles[parent].as_ref());
        if let Some(parent) = parent.filter(|parent| !parent.is_finalized()) {
            let above = parent.asupersync_cx().budget();
            prop_assert!(budget.deadline <= above.deadline);
            prop_assert!(budget.priority <= above.priority);
        }
    }
    Ok(())
}

fn run_program(
    runtime: &Runtime,
    program: &Program,
    reached: &mut BTreeMap<&'static str, u64>,
) -> Result<(), TestCaseError> {
    const ROOT_MS: u64 = 4_000;
    const ROOT_POLLS: u32 = 2_000;
    let cx = runtime.request_cx_with_budget(Budget::INFINITE.with_priority(program.root_priority));
    let root =
        UnifiedCx::from_runtime_cx(cx, trace(), ROOT_MS, program.root_cost, ROOT_POLLS, at(0))
            .expect("root");
    let amount = |limit| Amount { limit, spent: 0 };
    let mut handles = vec![Some(root)];
    let mut model = Model(vec![Expected {
        parent: None,
        now: 0,
        granted_ms: ROOT_MS,
        deadline: ROOT_MS,
        given_up: 0,
        priority: program.root_priority,
        amounts: [
            amount(program.root_cost),
            amount(Some(u64::from(ROOT_POLLS))),
        ],
        cancelled: false,
        end: End::Live,
    }]);
    // Counted here, not in the model: what every accepted charge took.
    let mut charged = [0_u64; 2];

    for step in &program.steps {
        let with_handle: Vec<usize> = (0..handles.len())
            .filter(|n| handles[*n].is_some())
            .collect();
        let pick = |index: &Index| *index.get(&with_handle);
        let mut count = |what| *reached.entry(what).or_default() += 1;
        let outcome = match step {
            Step::Grant {
                from,
                later,
                ms,
                cost,
                polls,
                own,
            } => {
                let n = pick(from);
                model.0[n].now += later;
                let now = model.0[n].now;
                let deadline = (now + ms)
                    .min(own.ms.map_or(u64::MAX, |ms| now + ms))
                    .min(model.0[n].deadline);
                let in_time = if deadline <= now {
                    Err("elapsed")
                } else {
                    Ok(())
                };
                let expected = model
                    .usable(n)
                    .and(in_time)
                    .and(model.enough(n, 0, *cost))
                    .and(model.enough(n, 1, Some(u64::from(*polls))));
                let child_cx = Cx::for_request_with_budget(Budget {
                    deadline: own.ms.map(|ms| at(now + ms)),
                    poll_quota: own.polls,
                    cost_quota: own.cost,
                    priority: own.priority,
                });
                let context = handles[n].as_ref().expect("picked");
                let spec = ChildGrantSpec::new(*ms, *cost, *polls);
                let child = context.bind_child_cx_at(child_cx, spec, at(now));
                prop_assert_eq!(refusal(&child), expected, "{:?} from {}", step, n);
                if let Ok(child) = child {
                    handles.push(Some(child));
                    let priority = own.priority.min(model.0[n].priority);
                    model.0.push(Expected {
                        parent: Some(n),
                        now,
                        granted_ms: deadline - now,
                        deadline,
                        given_up: 0,
                        priority,
                        amounts: [
                            amount(least(*cost, own.cost)),
                            amount(Some(u64::from((*polls).min(own.polls)))),
                        ],
                        cancelled: false,
                        end: End::Live,
                    });
                    count("granted");
                }
                expected
            }
            Step::Charge {
                on,
                ms,
                cost,
                polls,
            } => {
                let n = pick(on);
                let in_time = if *ms > model.time_left(n) {
                    Err("balance")
                } else {
                    Ok(())
                };
                let expected = model
                    .usable(n)
                    .and(in_time)
                    .and(model.enough(n, 0, Some(*cost)))
                    .and(model.enough(n, 1, Some(u64::from(*polls))));
                let context = handles[n].as_ref().expect("picked");
                let result = context.charge_runtime(*ms, *cost, *polls);
                prop_assert_eq!(refusal(&result), expected, "{:?} on {}", step, n);
                if expected.is_ok() {
                    model.give_up(n, *ms);
                    for (dimension, amount) in [*cost, u64::from(*polls)].into_iter().enumerate() {
                        model.0[n].amounts[dimension].spent += amount;
                        charged[dimension] += amount;
                    }
                    count("charged");
                }
                expected
            }
            Step::Narrow { on, ms } => {
                let n = pick(on);
                let left = model.time_left(n);
                let wider = if *ms > left {
                    Err("amplification")
                } else {
                    Ok(())
                };
                let expected = model.usable(n).and(wider);
                let context = handles[n].as_ref().expect("picked");
                let result = context.reconcile_kernel_budget(KernelBudget::new(*ms));
                prop_assert_eq!(refusal(&result), expected, "{:?} on {}", step, n);
                if expected.is_ok() {
                    model.give_up(n, left - ms);
                    count("narrowed");
                }
                expected
            }
            Step::Cancel(index) => {
                let n = pick(index);
                model.0[n].cancelled = true;
                let context = handles[n].as_ref().expect("picked");
                context.cancel(CancelKind::User, None);
                count("cancelled a context");
                Ok(())
            }
            // The root stays until the end.
            Step::Finalize(index) if pick(index) != 0 || model.unsettled_children(0) > 0 => {
                let n = pick(index);
                let expected = if model.0[n].end != End::Live {
                    Err("finalized")
                } else if model.unsettled_children(n) > 0 {
                    Err("children")
                } else {
                    Ok(())
                };
                let context = handles[n].as_ref().expect("picked");
                let result = context.finalize();
                prop_assert_eq!(refusal(&result), expected, "{:?} of {}", step, n);
                if let Ok(receipt) = result {
                    let spent = model.0[n].amounts[0].spent + model.spent_by_children(n, 0);
                    prop_assert_eq!(receipt.spent_cost, spent);
                    prop_assert_eq!(receipt.returned_cost, model.free(n, 0));
                    prop_assert_eq!(receipt.was_cancelled, model.cancelled(n));
                    model.0[n].end = End::Finalized;
                    count("settled by finalize");
                }
                expected
            }
            Step::Drop(index) if pick(index) != 0 => {
                let n = pick(index);
                if model.0[n].end == End::Live {
                    model.0[n].end = End::Dropped;
                    count(if model.settled(n) {
                        "settled by drop"
                    } else {
                        "dropped before its children"
                    });
                }
                handles[n] = None;
                Ok(())
            }
            Step::Finalize(_) | Step::Drop(_) => Ok(()),
        };
        if let Err(refused) = outcome {
            count(refused);
        }
        check_all(&model, &handles)?;
    }

    // kp.budget.conservation over the whole tree: once everything has settled,
    // the root knows of every accepted charge, and the rest is free again.
    let root = handles[0].take().expect("the root is never dropped");
    drop(handles);
    let receipt = root.finalize().expect("all children have settled");
    prop_assert_eq!(receipt.spent_cost, charged[0]);
    prop_assert_eq!(
        receipt.returned_cost,
        program.root_cost.map(|cost| cost - charged[0])
    );
    prop_assert_eq!(u64::from(receipt.spent_polls), charged[1]);
    prop_assert_eq!(
        u64::from(receipt.returned_polls),
        u64::from(ROOT_POLLS) - charged[1]
    );
    Ok(())
}

/// `UCR04_SEED` chooses other programs. A failure prints the seed and the
/// shortest program that still fails.
#[test]
fn random_programs_keep_both_budget_laws() {
    let seed = std::env::var("UCR04_SEED").map_or(0x2462_0179, |seed| {
        seed.parse().expect("UCR04_SEED is a decimal number")
    });
    let mut config = ProptestConfig::with_cases(PROGRAMS);
    config.rng_seed = RngSeed::Fixed(seed);
    config.failure_persistence = None;
    let runtime = runtime();
    let reached = RefCell::new(BTreeMap::new());
    let result = TestRunner::new(config).run(&program(), |program| {
        run_program(&runtime, &program, &mut reached.borrow_mut())
    });
    if let Err(failure) = result {
        panic!("UCR04_SEED={seed}: {failure}");
    }
    let reached = reached.into_inner();
    println!("{PROGRAMS} programs, UCR04_SEED={seed}: {reached:?}");
    for what in [
        "granted",
        "charged",
        "narrowed",
        "cancelled a context",
        "settled by finalize",
        "settled by drop",
        "dropped before its children",
        "balance",
        "amplification",
        "elapsed",
        "cancelled",
        "finalized",
        "children",
    ] {
        assert!(
            reached.get(what).is_some_and(|count| *count >= 100),
            "too few programs reached {what:?}: {reached:?}"
        );
    }
}
