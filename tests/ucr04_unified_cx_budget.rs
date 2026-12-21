//! FrankenOS UCR-04 (`asupersync#95`) integration tests:
//! Unify `Cx` and `Budget` with `franken_kernel` as the shared semantic
//! vocabulary with a single authoritative balance owner and zero parallel grants.

#![cfg(feature = "full-governance")]
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use asupersync::cx::Cx;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::types::{Budget, CancelKind, Time};
use asupersync::{
    ChildGrantSpec, UnifiedCx, asupersync_budget_to_kernel_conservative,
    asupersync_budget_to_kernel_exact, kernel_budget_to_asupersync, region_id_to_kernel,
    task_id_to_kernel, tighten_asupersync_budget_from_kernel,
};
use franken_kernel::{
    Budget as KernelBudget, BudgetDimension, BudgetError, KernelContext, TraceId,
};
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
                // Hand-computed: parent spendable = (600, 300, 120), reserved = (400, 200, 80).
                let child = root
                    .carve_child(ChildGrantSpec::new(400, Some(200), 80))
                    .expect("carve child");
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (600, Some(300), 120, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (600, Some(300), 120, false)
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

                // Parallel-grant attack MUST fail: requesting 601 ms when only 600 remain spendable.
                assert_eq!(
                    root.carve_child(ChildGrantSpec::new(601, Some(100), 10))
                        .err(),
                    Some(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::TimeMs,
                        requested: 601,
                        available: 600,
                    })
                );

                // Step 2: Parent spends (100 ms, 50 cost, 10 polls) through runtime interface.
                root.charge_runtime(100, 50, 10).expect("parent charge");
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (500, Some(250), 110, false)
                );
                assert_eq!(
                    inspect_through_kernel_interface(&root),
                    (500, Some(250), 110, false)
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
                    (500, Some(250), 110, false)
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

                // Step 5: Finalize grandchild -> returns (60, 35, 15) to child.
                let gc_receipt = grandchild.finalize().expect("finalize grandchild");
                assert_eq!(gc_receipt.carved_ms, 100);
                assert_eq!(gc_receipt.spent_ms, 40);
                assert_eq!(gc_receipt.returned_ms, 60);
                assert_eq!(gc_receipt.spent_cost, 15);
                assert_eq!(gc_receipt.returned_cost, Some(35));
                assert_eq!(gc_receipt.spent_polls, 5);
                assert_eq!(gc_receipt.returned_polls, 15);
                assert!(gc_receipt.was_cancelled);

                // Step 6: Finalize child -> returns (210, 115, 50) to root.
                let child_receipt = child.finalize().expect("finalize child");
                assert_eq!(child_receipt.carved_ms, 400);
                assert_eq!(child_receipt.spent_ms, 190); // 150 + 40
                assert_eq!(child_receipt.returned_ms, 210); // 400 - 190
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
                // ms: 1000 - 100 (root) - 150 (child) - 40 (grandchild) = 710
                // cost: 500 - 50 - 70 - 15 = 365
                // polls: 200 - 10 - 25 - 5 = 160
                let root_snap = root.balance_snapshot();
                assert!(root_snap.conservation_holds());
                assert_eq!(root_snap.spendable_ms, 710);
                assert_eq!(root_snap.spent_self_ms, 100);
                assert_eq!(root_snap.spent_by_finalized_children_ms, 190);
                assert_eq!(root_snap.reserved_by_active_children_ms, 0);
                assert_eq!(root_snap.cost_spendable, Some(365));
                assert_eq!(root_snap.cost_spent_self, 50);
                assert_eq!(root_snap.cost_spent_by_finalized_children, 85);
                assert_eq!(root_snap.poll_spendable, 160);
                assert_eq!(root_snap.poll_spent_self, 10);
                assert_eq!(root_snap.poll_spent_by_finalized_children, 30);
                assert_eq!(
                    inspect_through_asupersync_interface(root.asupersync_cx(), now),
                    (710, Some(365), 160, false)
                );
                assert_eq!(
                    root.runtime_remaining_duration(),
                    Some(Duration::from_millis(710))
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
