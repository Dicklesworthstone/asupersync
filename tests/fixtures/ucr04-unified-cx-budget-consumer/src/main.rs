//! Reproducible FrankenOS UCR-04 downstream consumer example.
//!
//! Compiles against BOTH `asupersync` and `franken_kernel` public interfaces,
//! passes one `UnifiedCx` through both entry points without parallel grants,
//! carves a child budget, spends through both interfaces, rejects over-budget
//! and authority-amplifying conversions, cancels a nested subtree, finalizes,
//! and verifies exact hand-computed parent/child balances.
//!
//! Then it runs scenario E2E-RT-08 on real time: a root waits for a child that
//! uses most of its grant, gets back what a dropped child did not spend, and
//! makes a late grant. Each step prints one `E2E_ROW` line.
//!
//! Pass `--failing-control` to run the independent failing control simulating
//! a naive parallel-grant double-spend and verify divergence detection.

#![forbid(unsafe_code)]

use asupersync::channel::mpsc;
use asupersync::cx::{ChildRegionSpec, Cx as RuntimeCx};
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::time::sleep;
use asupersync::types::{Budget as RuntimeBudget, CancelKind, Time};
use asupersync::{
    ChildGrantSpec, UnifiedCx, asupersync_budget_to_kernel_conservative,
    asupersync_budget_to_kernel_exact, kernel_budget_to_asupersync,
    tighten_asupersync_budget_from_kernel,
};
use franken_kernel::{
    Budget as KernelBudget, BudgetDimension, BudgetError, KernelContext, TraceId,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    // copies of a budget create parallel spendable grants that violate
    // conservation (root=1000, parent spends 600, child spends 600 -> total
    // spent 1200 > 1000). Cost is the example, because two contexts may use the
    // same time side by side.
    let mut parent = RuntimeBudget::new().with_cost_quota(1_000);
    let mut child = parent.meet(RuntimeBudget::new().with_cost_quota(600));
    assert!(child.consume_cost(600));
    let child_remaining = child.cost_quota.expect("finite cost");
    // Because `Budget` is a value copy, `parent` still has 1000 units spendable!
    assert!(parent.consume_cost(600));
    let parent_remaining = parent.cost_quota.expect("finite cost");
    let total_spent = (1_000 - parent_remaining) + (600 - child_remaining);
    if total_spent > 1_000 {
        eprintln!(
            "FIRST_DIVERGENCE: naive parallel grants allowed total_spent={total_spent} > initial=1000 \
             (parent_remaining={parent_remaining}, child_remaining={child_remaining})"
        );
        std::process::exit(1);
    }
    std::process::exit(0);
}

/// Prints one step of E2E-RT-08 and stops the program if it went wrong.
fn row(step: &str, expected: &str, observed: &str, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    println!(
        "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.179\",\
         \"scenario_id\":\"E2E-RT-08\",\"step\":\"{step}\",\"commit\":\"{commit}\",\"seed\":0,\
         \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
         \"duration_ms\":{}}}",
        started.elapsed().as_millis()
    );
    assert_eq!(observed, expected, "{step}");
}

fn millis_since(cx: &RuntimeCx, start: Time) -> u64 {
    cx.now().duration_since(start) / 1_000_000
}

/// A root with 10 s and cost 500. Nothing in it is random.
async fn grants_on_real_time(cx: RuntimeCx) {
    let trace = TraceId::from_parts(1_700_000_000_000, 0x0179);
    let root = UnifiedCx::on_runtime_clock(cx.clone(), trace, 10_000, Some(500), 1_000_000)
        .expect("root on the runtime's clock");
    let root = Arc::new(root);
    let region = cx
        .open_child_region(ChildRegionSpec::inherit())
        .await
        .expect("child region");

    // The child works for 5.5 of its 6 seconds, and the root only waits.
    let started = Instant::now();
    let parent = Arc::clone(&root);
    let mut task = region
        .cx()
        .spawn(move |cx| async move {
            let start = cx.now();
            let child = parent
                .bind_child_cx(cx.clone(), ChildGrantSpec::new(6_000, Some(200), 10_000))
                .expect("grant 6 s and cost 200");
            while millis_since(&cx, start) < 5_500 {
                sleep(cx.now(), Duration::from_millis(50)).await;
                cx.checkpoint().expect("the child is within its grant");
                child.charge_cost(1).expect("charge one unit");
            }
            child.finalize().expect("finalize the child").spent_cost
        })
        .expect("spawn the child");
    let worked = task.join(&cx).await;
    let alive = cx.checkpoint().is_ok() && !root.is_cancelled();
    let first = worked.as_ref().copied().unwrap_or(0);
    let observed = match &worked {
        Ok(1..=200) if alive => "result received, root alive".to_owned(),
        Ok(units) => format!("result {units}, root alive: {alive}"),
        Err(error) => format!("no result: {error:?}"),
    };
    row(
        "the root waits while a child works for 5500 of its 6000 ms",
        "result received, root alive",
        &observed,
        started,
    );

    // Dropped, not finalized: what it spent is spent, and the rest returns.
    let started = Instant::now();
    let second = root
        .carve_child(ChildGrantSpec::new(1_000, Some(200), 10))
        .expect("grant cost 200");
    second.charge_cost(50).expect("charge 50 of 200");
    let free = |root: &UnifiedCx| {
        let snapshot = root.balance_snapshot();
        assert!(snapshot.conservation_holds(), "{snapshot:?}");
        snapshot.cost_spendable.expect("finite cost")
    };
    let before = free(&root);
    drop(second);
    row(
        "a child that spent 50 of 200 is dropped",
        "150 units returned",
        &format!("{} units returned", free(&root) - before),
        started,
    );

    // More than half of the root's time is over, but a grant starts now.
    let started = Instant::now();
    let parent = Arc::clone(&root);
    let mut task = region
        .cx()
        .spawn(move |cx| async move {
            let start = cx.now();
            let child = parent
                .bind_child_cx(cx.clone(), ChildGrantSpec::new(3_000, Some(100), 10_000))
                .expect("grant 3 s");
            let (_open, mut never) = mpsc::channel::<()>(1);
            let waited = never.recv(&cx).await;
            let kind = cx.cancel_reason().map(|reason| reason.kind);
            let receipt = child.finalize().expect("finalize the child");
            (millis_since(&cx, start), waited, kind, receipt.granted_ms)
        })
        .expect("spawn the child");
    let late = task.join(&cx).await.expect("the root gets the result");
    let observed = match late {
        (2_990..4_500, Err(mpsc::RecvError::Cancelled), Some(CancelKind::Deadline), 3_000) => {
            "waited 3000 ms, ended by its deadline".to_owned()
        }
        other => format!("{other:?}"),
    };
    row(
        "a late grant of 3000 ms lasts 3000 ms",
        "waited 3000 ms, ended by its deadline",
        &observed,
        started,
    );

    let started = Instant::now();
    region.close().await.expect("close the child region");
    let receipt = root.finalize().expect("no child is live");
    row(
        "the root closes its account",
        &format!("spent {}, returned {}", first + 50, 450 - first),
        &format!(
            "spent {}, returned {}",
            receipt.spent_cost,
            receipt.returned_cost.expect("finite cost")
        ),
        started,
    );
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

                // Carve child (400, 200, 80) -> parent=(1000, 300, 120), child=(400, 200, 80).
                let child = root
                    .carve_child(ChildGrantSpec::new(400, Some(200), 80))
                    .expect("carve child");
                let parallel_overcarve_rejected = matches!(
                    root.carve_child(ChildGrantSpec::new(100, Some(301), 10)),
                    Err(BudgetError::InsufficientBalance {
                        dimension: BudgetDimension::CostQuota,
                        requested: 301,
                        available: 300,
                    })
                );

                // Spend on parent via runtime path: (100, 50, 10) -> (900, 250, 110).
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
                assert_eq!(gc_receipt.returned_cost, Some(35));
                assert_eq!(child_receipt.spent_cost, 85);
                assert_eq!(child_receipt.returned_cost, Some(115));

                // Hand-computed final root balance: (900, 365, 160), child: (0, 0, 0).
                let root_rt = runtime_entry_point(root.asupersync_cx(), anchor);
                let root_k = kernel_entry_point(&root);
                let child_rt = runtime_entry_point(child.asupersync_cx(), anchor);
                let child_k = kernel_entry_point(&child);
                assert_eq!(root_rt, (900, Some(365), 160, false));
                assert_eq!(root_k, (900, Some(365), 160, false));
                assert_eq!(child_rt, (0, Some(0), 0, true));
                assert_eq!(child_k, (0, Some(0), 0, true));

                // Authority-amplification & unrepresentable conversion rejections.
                let amplification_rejected = matches!(
                    root.reconcile_kernel_budget(KernelBudget::new(901)),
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
                        "\"child_spent_ms\":{},\"child_spent_cost\":{},",
                        "\"parallel_overcarve_rejected\":{},\"over_budget_rejected\":{},",
                        "\"nested_cancel_propagated\":{},\"amplification_rejected\":{},",
                        "\"conservation_holds\":{}}}"
                    ),
                    root_k.0,
                    root_k.1.expect("finite cost"),
                    root_k.2,
                    child_k.0,
                    child_receipt.spent_ms,
                    child_receipt.spent_cost,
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

    // Two workers: the root waits on one while its child works on the other.
    let runtime = RuntimeBuilder::new().worker_threads(2).build()?;
    runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("runtime handle");
        handle
            .spawn(async move {
                grants_on_real_time(RuntimeCx::current().expect("runtime cx")).await;
            })
            .await;
    });
    println!("UCR04_E2E_RT_08_PASS");
    Ok(())
}
