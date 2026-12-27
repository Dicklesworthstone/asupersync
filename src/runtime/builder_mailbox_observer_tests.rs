//! Current-thread and caller-polled retirement observer boundaries.
use super::*;
use crate::observability::metrics::OutcomeKind;
use crate::runtime::state::mailbox_observer_test_support::{
    MailboxLifecycleMetrics, assert_settled, post_work,
};
use crate::types::{CancelKind, RegionId, TaskId};

/// Notes each region hook, and whether another thread could take the runtime
/// lock during it. That thread is not waited for without end, so a hook under
/// the lock fails an assertion instead of hanging the suite.
#[derive(Default)]
struct RegionHooks {
    state: Mutex<Weak<crate::sync::ContendedMutex<RuntimeState>>>,
    seen: Mutex<Vec<(&'static str, RegionId, bool)>>,
    panics: bool,
}

impl RegionHooks {
    fn sees(&self, hook: &'static str, region: RegionId) {
        let state = self.state.lock().upgrade();
        let Some(state) = state else {
            return;
        };
        let (taken, was_taken) = std::sync::mpsc::channel();
        let helper = std::thread::spawn(move || {
            drop(state.lock());
            let _ = taken.send(());
        });
        let free = was_taken.recv_timeout(Duration::from_secs(5)).is_ok();
        if free {
            helper.join().unwrap();
        }
        self.seen.lock().push((hook, region, free));
        assert!(!self.panics, "planned panic of a region hook");
    }
}

impl MetricsProvider for RegionHooks {
    fn task_spawned(&self, _: RegionId, _: TaskId) {}
    fn task_completed(&self, _: TaskId, _: OutcomeKind, _: Duration) {}
    fn region_created(&self, region: RegionId, _: Option<RegionId>) {
        self.sees("created", region);
    }
    fn region_closed(&self, region: RegionId, _: Duration) {
        self.sees("closed", region);
    }
    fn cancellation_requested(&self, _: RegionId, _: CancelKind) {}
    fn drain_completed(&self, _: RegionId, _: Duration) {}
    fn deadline_set(&self, _: RegionId, _: Duration) {}
    fn deadline_exceeded(&self, _: RegionId) {}
    fn deadline_warning(&self, _: &str, _: &'static str, _: Duration) {}
    fn deadline_violation(&self, _: &str, _: Duration) {}
    fn deadline_remaining(&self, _: &str, _: Duration) {}
    fn checkpoint_interval(&self, _: &str, _: Duration) {}
    fn task_stuck_detected(&self, _: &str) {}
    fn obligation_created(&self, _: RegionId) {}
    fn obligation_discharged(&self, _: RegionId) {}
    fn obligation_leaked(&self, _: RegionId) {}
    fn scheduler_tick(&self, _: usize, _: Duration) {}
}

/// A child region and the two branch regions of a race. Before the repair
/// (asupersync-bi2462.281) the provider heard of each new region under the
/// runtime lock, so one that asked the runtime anything hung it. A hook that
/// panics must not lose the tasks that were admitted with the region.
#[test]
fn region_hooks_run_after_the_runtime_lock_and_in_order() {
    for (workers, panics) in [(1, false), (1, true), (2, false), (2, true)] {
        let hooks = Arc::new(RegionHooks {
            panics,
            ..RegionHooks::default()
        });
        let mut builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::multi_thread().worker_threads(workers)
        };
        builder.config.metrics_provider = hooks.clone();
        let runtime = builder.build().unwrap();
        *hooks.state.lock() = Arc::downgrade(&runtime.inner.state);
        runtime.block_on(async {
            let cx = crate::cx::Cx::current().unwrap();
            let opening = cx.open_child_region(crate::cx::ChildRegionSpec::inherit());
            opening.await.unwrap().close().await.unwrap();
            let first = cx
                .race_drained(vec![
                    Box::pin(async { 7 }),
                    // The race returns after the loser has ended.
                    Box::pin(async {
                        while crate::cx::Cx::current().unwrap().checkpoint().is_ok() {
                            crate::runtime::yield_now().await;
                        }
                        0
                    }),
                ])
                .await;
            assert_eq!(first.unwrap(), 7);
        });
        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        // Joins the workers, so every hook has returned.
        drop(runtime);

        let seen = hooks.seen.lock().clone();
        let created = seen.iter().filter(|(hook, ..)| *hook == "created");
        let created: Vec<_> = created.map(|(_, region, _)| *region).collect();
        assert_eq!(created.len(), 3, "{workers} workers: {seen:?}");
        for region in created {
            let at = |wanted| {
                seen.iter()
                    .position(|&(hook, id, _)| hook == wanted && id == region)
            };
            assert!(
                at("created") < at("closed"),
                "{workers} workers, {region:?}: {seen:?}"
            );
        }
        assert!(
            seen.iter().all(|&(.., free)| free),
            "a hook ran under the runtime lock, {workers} workers: {seen:?}"
        );
    }
}

#[test]
fn block_on_and_caller_retirement_deliver_mailbox_observers_after_unlock() {
    for sharded in [false, true] {
        for caller_polled in [false, true] {
            for panic_callbacks in [false, true] {
                let metrics = MailboxLifecycleMetrics::new(panic_callbacks);
                let mut builder = RuntimeBuilder::current_thread().with_sharded_state(sharded);
                builder.config.metrics_provider = metrics.clone();
                let runtime = builder.build().unwrap();
                let mailbox = runtime
                    .inner
                    .state
                    .lock()
                    .unwrap()
                    .obligation_gateway()
                    .unwrap()
                    .mailbox()
                    .clone();
                metrics.arm(&runtime.inner.state, &mailbox);
                if caller_polled {
                    // Hold the worker loan in the outer drive so the
                    // background worker cannot drain the mailbox before this
                    // actual caller-polled registration/retirement guard.
                    runtime.block_on(async {
                        let parent = runtime.request_cx_with_budget(Budget::INFINITE);
                        let registration =
                            CallerTaskRegistration::new(&runtime.inner, &parent).unwrap();
                        {
                            let _cx = crate::cx::Cx::set_current(Some(registration.cx.clone()));
                            assert_eq!(futures_lite::future::block_on(post_work(None, false)), 73);
                        }
                        drop(registration);
                    });
                } else {
                    assert_eq!(runtime.block_on(post_work(None, false)), 73);
                }
                metrics.assert_observed(&["created", "discharged", "created", "discharged"]);
                assert_settled(&mailbox);
                assert_eq!(
                    runtime
                        .inner
                        .state
                        .lock()
                        .unwrap()
                        .pending_obligation_count(),
                    0
                );
                assert_eq!(runtime.block_on(async { 19_u8 }), 19);
            }
        }
    }
}
