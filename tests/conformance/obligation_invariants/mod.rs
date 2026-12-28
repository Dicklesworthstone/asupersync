//! Obligations and the close of a region, at the public API of the native runtime.
//!
//! `ChildRegion::close` must not return while a permit, a lease or an unacknowledged delivery of
//! that region is open. Each test holds what the public API hands out, on a current-thread runtime
//! and on one with two workers, and reads the runtime's own record in the moment in which `close`
//! returns.
//!
//! What becomes of a single permit that is sent, dropped, forgotten or cancelled is tested in
//! `tests/channel_permit_runtime_obligations_e2e.rs`, there also with generated programs and on
//! the lab.

use asupersync::Cx;
use asupersync::cx::{ChildRegion, ChildRegionSpec};
use asupersync::record::ObligationKind;
use asupersync::runtime::obligation_conservation::ObligationLifetimeCounts;
use asupersync::runtime::{Runtime, RuntimeBuilder, yield_now};
use std::time::Duration;

pub mod no_leak_tests;
pub mod region_quiescence;

/// Runs `body` as the root task of the native runtime in both shapes. A leak panics there, which is
/// the default.
fn on_native(body: impl AsyncFn(Cx, &Runtime)) {
    for (shape, builder) in [
        ("current-thread", RuntimeBuilder::current_thread()),
        (
            "two workers",
            RuntimeBuilder::multi_thread().worker_threads(2),
        ),
    ] {
        let runtime = builder.build().expect("build a native runtime");
        runtime.enable_obligation_conservation_checks();
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let limit = Duration::from_secs(30);
            asupersync::time::timeout(cx.now(), limit, Box::pin(body(cx.clone(), &runtime)))
                .await
                .unwrap_or_else(|_| panic!("{shape}: the test did not end within {limit:?}"));
        });
    }
}

async fn open_region(cx: &Cx) -> ChildRegion {
    cx.open_child_region(ChildRegionSpec::inherit())
        .await
        .expect("open a child region")
}

/// What the runtime has on record for `kind` right now, counted from the start of the test.
fn on_record(runtime: &Runtime, kind: ObligationKind) -> ObligationLifetimeCounts {
    // Enabling the checks again inspects the records anew and keeps the counts.
    runtime.enable_obligation_conservation_checks();
    let report = runtime
        .obligation_conservation_report()
        .expect("the checks are enabled");
    assert!(report.violation.is_none(), "{report:?}");
    assert!(report.untracked.is_empty(), "{report:?}");
    let lifetime = report.lifetime.as_ref().expect("a lifetime ledger");
    lifetime
        .by_kind
        .iter()
        .find(|entry| entry.kind == kind)
        .map(|entry| entry.counts)
        .unwrap_or_default()
}

async fn until_cancelled(cx: &Cx) {
    while cx.checkpoint().is_ok() {
        yield_now().await;
    }
}
