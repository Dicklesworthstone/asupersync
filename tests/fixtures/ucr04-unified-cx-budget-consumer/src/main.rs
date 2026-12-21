//! Reproducible FrankenOS UCR-04 downstream consumer example.
//!
//! Compiles against BOTH `asupersync` and `franken_kernel` public interfaces,
//! passes one `UnifiedCx` through both entry points without parallel grants,
//! carves a child budget, spends through both interfaces, rejects over-budget
//! and authority-amplifying conversions, cancels a nested subtree, finalizes,
//! and verifies exact hand-computed parent/child balances.
//!
//! Pass `--failing-control` to run the independent failing control simulating
//! a naive parallel-grant double-spend and verify divergence detection.

#![forbid(unsafe_code)]

use asupersync::cx::Cx as RuntimeCx;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::types::{Budget as RuntimeBudget, CancelKind, Time};
use asupersync::{
    ChildGrantSpec, UnifiedCx, asupersync_budget_to_kernel_conservative,
    asupersync_budget_to_kernel_exact, kernel_budget_to_asupersync,
    tighten_asupersync_budget_from_kernel,
};
use franken_kernel::{
    Budget as KernelBudget, BudgetDimension, BudgetError, Cx as KernelCx, KernelContext, NoCaps,
    TraceId,
};

fn runtime_entry_point(cx: &RuntimeCx, anchor: Time) -> (u64, Option<u64>, u32, bool) {
    let b = cx.budget();
    let ms = b
        .remaining_time(anchor)
        .map_or(0, |d| u64::try_from(d.as_millis()).expect("ms fits u64"));
    (ms, b.cost_quota, b.poll_quota, cx.is_cancel_requested())
}

fn kernel_entry_point(cx: &dyn KernelContext) -> (u64, Option<u64>, u32, bool) {
    let snap = cx.balance_snapshot();
    assert!(snap.conservation_holds(), "conservation invariant failed");
    (
        cx.budget().remaining_ms(),
        snap.cost_spendable,
        snap.poll_spendable,
        cx.is_cancelled(),
    )
}

fn run_failing_control() -> ! {
    // Independent failing control: demonstrate why naive independent value
    // copies (`franken_kernel::Cx::child`) create parallel spendable grants
    // that violate conservation (root=1000, parent spends 600, child spends
    // 600 -> total spent 1200 > 1000).
    let trace = TraceId::from_parts(1_700_000_000_000, 0xBAD);
    let mut parent = KernelCx::new(trace, KernelBudget::new(1_000), NoCaps);
    let mut child = parent.child(NoCaps, KernelBudget::new(600));
    assert!(child.consume_budget(600));
    let child_remaining = child.budget().remaining_ms();
    // Because `KernelCx` is a value copy, `parent` still has 1000 ms spendable!
    assert!(parent.consume_budget(600));
    let parent_remaining = parent.budget().remaining_ms();
    let total_spent = (1_000 - parent_remaining) + (600 - child_remaining);
    if total_spent > 1_000 {
        eprintln!(
            "FIRST_DIVERGENCE: naive parallel grants allowed total_spent={total_spent}ms > initial=1000ms \
             (parent_remaining={parent_remaining}ms, child_remaining={child_remaining}ms)"
        );
        std::process::exit(1);
    }
    std::process::exit(0);
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--failing-control") {
        run_failing_control();
    }

    let anchor = Time::from_secs(100);
    let trace = TraceId::from_parts(1_700_000_000_000, 0x0004_0004);
    let runtime = RuntimeBuilder::current_thread().build()?;

    let json = runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("runtime handle");
        handle
            .spawn(async move {
                let root = UnifiedCx::from_runtime_cx(
                    RuntimeCx::current().expect("runtime cx"),
                    trace,
                    1_000,
                    Some(500),
                    200,
                    anchor,
                )
                .expect("build root UnifiedCx");

                // Carve child (400, 200, 80) -> parent=(600, 300, 120), child=(400, 200, 80).
                let child = root
                    .carve_child(ChildGrantSpec::new(400, Some(200), 80))
                    .expect("carve child");
                let parallel_overcarve_rejected = matches!(
                    root.carve_child(ChildGrantSpec::new(601, Some(10), 10)),
                    Err(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::TimeMs,
                        ..
                    })
                );

                // Spend on parent via runtime path: (100, 50, 10) -> (500, 250, 110).
                root.charge_runtime(100, 50, 10).expect("parent charge");

                // Spend on child via franken_kernel::KernelContext path: (150, 70, 25) -> (250, 130, 55).
                let k_child: &dyn KernelContext = &child;
                assert_eq!(k_child.charge_ms(150).expect("child ms"), KernelBudget::new(250));
                assert_eq!(k_child.charge_cost(70).expect("child cost"), Some(130));
                assert_eq!(k_child.charge_polls(25).expect("child polls"), 55);

                // Over-budget rejection leaves balances unchanged.
                let over_budget_rejected = matches!(
                    k_child.charge_ms(251),
                    Err(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::TimeMs,
                        requested: 251,
                        available: 250,
                    })
                );
                assert_eq!(
                    runtime_entry_point(child.asupersync_cx(), anchor),
                    (250, Some(130), 55, false)
                );
                assert_eq!(kernel_entry_point(&child), (250, Some(130), 55, false));

                // Carve grandchild (100, 50, 20), spend (40, 15, 5), cancel child, verify nested cancel.
                let grandchild = child
                    .carve_child(ChildGrantSpec::new(100, Some(50), 20))
                    .expect("carve grandchild");
                grandchild
                    .charge_runtime(40, 15, 5)
                    .expect("grandchild charge");
                child.cancel(CancelKind::User, Some("ucr04-nested-cancel"));

                let nested_cancel_propagated = child.is_cancelled()
                    && child.asupersync_cx().is_cancel_requested()
                    && grandchild.is_cancelled()
                    && grandchild.asupersync_cx().is_cancel_requested()
                    && !root.is_cancelled()
                    && !root.asupersync_cx().is_cancel_requested();

                let gc_receipt = grandchild.finalize().expect("finalize grandchild");
                let child_receipt = child.finalize().expect("finalize child");
                assert_eq!(gc_receipt.returned_ms, 60);
                assert_eq!(child_receipt.spent_ms, 190);
                assert_eq!(child_receipt.returned_ms, 210);

                // Hand-computed final root balance: (710, 365, 160), child: (0, 0, 0).
                let root_rt = runtime_entry_point(root.asupersync_cx(), anchor);
                let root_k = kernel_entry_point(&root);
                let child_rt = runtime_entry_point(child.asupersync_cx(), anchor);
                let child_k = kernel_entry_point(&child);
                assert_eq!(root_rt, (710, Some(365), 160, false));
                assert_eq!(root_k, (710, Some(365), 160, false));
                assert_eq!(child_rt, (0, Some(0), 0, true));
                assert_eq!(child_k, (0, Some(0), 0, true));

                // Authority-amplification & unrepresentable conversion rejections.
                let amplification_rejected = matches!(
                    root.reconcile_kernel_budget(KernelBudget::new(711)),
                    Err(BudgetError::AuthorityAmplification { .. })
                ) && matches!(
                    root.reconcile_kernel_budget(KernelBudget::UNLIMITED),
                    Err(BudgetError::AuthorityAmplification { .. })
                ) && matches!(
                    kernel_budget_to_asupersync(KernelBudget::new(u64::MAX - 1), anchor),
                    Err(BudgetError::DeadlineOverflow { .. })
                ) && matches!(
                    asupersync_budget_to_kernel_exact(
                        &RuntimeBudget::new().with_deadline(Time::from_nanos(anchor.as_nanos() + 1_500_000)),
                        anchor,
                    ),
                    Err(BudgetError::SubMillisecondPrecisionLoss { remaining_ns: 1_500_000 })
                ) && asupersync_budget_to_kernel_conservative(
                    &RuntimeBudget::new().with_deadline(Time::from_secs(200)).with_poll_quota(0),
                    anchor,
                ) == Ok(KernelBudget::new(0))
                    && matches!(
                        tighten_asupersync_budget_from_kernel(
                            &RuntimeBudget::new().with_deadline(Time::from_secs(105)),
                            KernelBudget::new(6_000),
                            anchor,
                        ),
                        Err(BudgetError::AuthorityAmplification { .. })
                    );

                assert!(parallel_overcarve_rejected);
                assert!(over_budget_rejected);
                assert!(nested_cancel_propagated);
                assert!(amplification_rejected);

                format!(
                    concat!(
                        "{{\"contract\":\"UCR-04\",\"parent_final_ms\":{},\"parent_final_cost\":{},",
                        "\"parent_final_polls\":{},\"child_final_ms\":{},",
                        "\"child_spent_total_ms\":{},\"child_returned_ms\":{},",
                        "\"parallel_overcarve_rejected\":{},\"over_budget_rejected\":{},",
                        "\"nested_cancel_propagated\":{},\"amplification_rejected\":{},",
                        "\"conservation_holds\":{}}}"
                    ),
                    root_k.0,
                    root_k.1.expect("finite cost"),
                    root_k.2,
                    child_k.0,
                    child_receipt.spent_ms,
                    child_receipt.returned_ms,
                    parallel_overcarve_rejected,
                    over_budget_rejected,
                    nested_cancel_propagated,
                    amplification_rejected,
                    root.balance_snapshot().conservation_holds()
                        && child.balance_snapshot().conservation_holds(),
                )
            })
            .await
    });

    println!("{json}");
    Ok(())
}
