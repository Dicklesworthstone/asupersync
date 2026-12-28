use super::*;
use crate::cx::Cx;
use crate::runtime::RuntimeBuilder;
use crate::types::Budget;

/// A budget whose deadline is `secs` seconds from now on the runtime
/// clock. That clock's zero is the first time the process reads it, so an
/// absolute deadline such as `with_deadline_at_secs(10)` has usually
/// passed by the time a test in a full lib run gets here, and budget
/// deadlines are enforced by a timer (br-asupersync-pev2xi): work spawned
/// under a passed deadline is cancelled (br-asupersync-r7vhmw).
fn deadline_budget_in(secs: u64) -> Budget {
    let deadline = crate::time::wall_now() + std::time::Duration::from_secs(secs);
    Budget::with_deadline_at_ns(deadline.as_nanos())
}

#[test]
fn inherit_spec_has_no_budget_override() {
    let spec = ChildRegionSpec::inherit();
    assert!(spec.budget.is_none());
    assert!(spec.capability_budget.is_none());
    assert_eq!(spec.requirements, CapabilityBudgetRequirements::NONE);
}

#[test]
fn display_names_each_failure_mode() {
    assert!(
        ChildRegionError::NoRuntimeGateway
            .to_string()
            .contains("no runtime gateway")
    );
    assert!(
        ChildRegionError::RuntimeUnavailable
            .to_string()
            .contains("no longer")
    );
}

#[test]
fn detached_context_fails_closed_without_runtime_gateway() {
    let cx = Cx::detached_cancel_context();
    let mut opening = cx.open_child_region(ChildRegionSpec::inherit());
    let waker = std::task::Waker::noop();
    let mut task_context = std::task::Context::from_waker(waker);
    match std::pin::Pin::new(&mut opening).poll(&mut task_context) {
        std::task::Poll::Ready(Err(ChildRegionError::NoRuntimeGateway)) => {}
        other => panic!("expected NoRuntimeGateway, got {other:?}"),
    }
}

/// A restricted opener's child keeps the opener's compile-time capability
/// set (asupersync-cwxavr). The type annotations are the assertion: before
/// the fix, the child's context was always `Cx<cap::All>`.
#[test]
fn a_restricted_opener_keeps_its_capability_set_in_the_child() {
    use crate::cx::cap;
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    let restricted: Cx<cap::None> = parent.restrict();
    runtime.block_on_with_cx(parent.clone(), async move {
        let opening: ChildRegionOpening<cap::None> =
            restricted.open_child_region(ChildRegionSpec::inherit());
        let child: ChildRegion<cap::None> = opening
            .await
            .expect("a restricted context still mints a child region");
        let child_cx: &Cx<cap::None> = child.cx();
        assert_eq!(child_cx.region_id(), child.region_id());
        assert!(
            restricted.runtime_mask.contains(child_cx.runtime_mask),
            "the child's runtime mask never exceeds the opener's"
        );
        child.close().await.expect("child region closes");
    });
}

fn child_region_pool_runtime(workers: usize) -> crate::runtime::Runtime {
    if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::new()
            .worker_threads(workers)
            .build()
            .unwrap()
    }
}

#[test]
fn child_region_inherits_scoped_services_through_nested_regions_and_tasks() {
    use crate::cx::cap::{CapSet, CapSetRuntimeMask};
    use crate::cx::registry::RegistryHandle;
    use crate::io::cap::IoStats;
    use crate::io::{IoCap, LabIoCap};
    use crate::runtime::RootDrainOutcome;
    use crate::types::SystemPressure;

    fn assert_services(
        cx: &Cx,
        registry: &RegistryHandle,
        io: &Arc<dyn IoCap>,
        pressure: &Arc<SystemPressure>,
    ) {
        assert!(Arc::ptr_eq(
            &cx.registry_handle()
                .expect("caller's scoped registry")
                .as_arc(),
            &registry.as_arc(),
        ));
        assert!(Arc::ptr_eq(
            &cx.io_cap_handle().expect("caller's I/O capability"),
            io,
        ));
        assert_eq!(
            cx.io().expect("I/O authority remains available").stats(),
            IoStats {
                submitted: 1,
                completed: 1,
            }
        );
        assert!(Arc::ptr_eq(
            &cx.pressure_handle().expect("caller's pressure override"),
            pressure,
        ));
        assert_eq!(cx.pressure().unwrap().headroom(), 0.75);
    }

    for (workers, sharded) in [(1, false), (2, true)] {
        let builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::new().worker_threads(workers)
        };
        let runtime = builder.with_sharded_state(sharded).build().unwrap();
        runtime.block_on(async {
            let base = Cx::current().expect("native root context");
            let registry = RegistryHandle::new(Arc::new(crate::cx::NameRegistry::new()));
            let io = Arc::new(LabIoCap::new_for_tests());
            let io_cap: Arc<dyn IoCap> = io.clone();
            let pressure = Arc::new(SystemPressure::with_headroom(0.25));
            let parent: Cx = Cx::new_with_drivers(
                base.region_id(),
                base.task_id(),
                base.budget(),
                None,
                base.io_driver_handle(),
                Some(Arc::clone(&io_cap)),
                base.timer_driver(),
                None,
            )
            .with_spawn_gateway(base.spawn_gateway_handle())
            .with_pending_spawn_counter(base.pending_spawn_counter_handle())
            .with_registry_handle(Some(registry.clone()))
            .with_pressure(Arc::clone(&pressure));

            let child = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let grandchild = child
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            // Updates after both mints must remain visible through the exact
            // caller-owned services, rather than fresh runtime defaults.
            io.record_submit();
            io.record_complete();
            pressure.set_headroom(0.75);
            assert_services(child.cx(), &registry, &io_cap, &pressure);
            assert_services(grandchild.cx(), &registry, &io_cap, &pressure);
            assert_ne!(child.region_id(), parent.region_id());
            assert_ne!(grandchild.region_id(), child.region_id());
            let expected_region = grandchild.region_id();
            let task_registry = registry.clone();
            let task_io = Arc::clone(&io_cap);
            let task_pressure = Arc::clone(&pressure);
            let mut task = grandchild
                .cx()
                .spawn(move |cx| async move {
                    assert_services(&cx, &task_registry, &task_io, &task_pressure);
                    let ambient = Cx::current().expect("admitted descendant task context");
                    assert_services(&ambient, &task_registry, &task_io, &task_pressure);
                    assert_eq!(ambient.region_id(), expected_region);
                    assert_eq!(ambient.task_id(), cx.task_id());
                })
                .unwrap();
            task.join(&parent).await.unwrap();
            grandchild.close().await.unwrap();
            child.close().await.unwrap();

            let mut restricted = parent.clone();
            restricted.runtime_mask = CapSet::<true, false, false, false, false>::MASK;
            let child = restricted
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            assert!(child.cx().io_cap_handle().is_some());
            assert!(
                child.cx().io().is_none(),
                "inheritance cannot restore masked I/O authority"
            );
            assert_eq!(child.cx().runtime_mask, restricted.runtime_mask);
            child.close().await.unwrap();
        });
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            RootDrainOutcome::Quiescent
        );
        assert!(runtime.is_quiescent());
    }
}

#[cfg(feature = "full-runtime")]
#[test]
fn child_region_inherits_verifiable_macaroons_and_the_callers_evidence_sink() {
    use crate::cx::macaroon::{MacaroonToken, VerificationContext};
    use crate::evidence_sink::{CollectorSink, EvidenceSink};
    use crate::runtime::RootDrainOutcome;
    use crate::security::key::AuthKey;

    fn verify(cx: &Cx, key: &AuthKey, sink: &Arc<dyn EvidenceSink>) {
        assert!(Arc::ptr_eq(
            &cx.evidence_sink_handle().expect("caller's evidence sink"),
            sink
        ));
        cx.verify_capability(key, "region-service-test", &VerificationContext::new())
            .expect("the caller's grant remains verifiable");
    }

    for workers in [1, 2] {
        let runtime = child_region_pool_runtime(workers);
        let sink = Arc::new(CollectorSink::new());
        let sink_handle: Arc<dyn EvidenceSink> = sink.clone();
        runtime.block_on(async {
            let key = AuthKey::from_seed(7);
            let parent = Cx::current()
                .unwrap()
                .with_macaroon(MacaroonToken::mint(
                    &key,
                    "region-service-test",
                    "child-region",
                ))
                .with_evidence_sink(Some(Arc::clone(&sink_handle)));
            let child = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let grandchild = child
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            verify(child.cx(), &key, &sink_handle);
            verify(grandchild.cx(), &key, &sink_handle);
            let task_sink = Arc::clone(&sink_handle);
            let mut task = grandchild
                .cx()
                .spawn(move |cx| async move {
                    verify(&cx, &key, &task_sink);
                    verify(&Cx::current().unwrap(), &key, &task_sink);
                })
                .unwrap();
            task.join(&parent).await.unwrap();
            grandchild.close().await.unwrap();
            child.close().await.unwrap();
        });
        assert_eq!(
            sink.entries()
                .iter()
                .filter(|entry| {
                    entry.component == "cx_macaroon" && entry.action == "verify_success"
                })
                .count(),
            4
        );
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            RootDrainOutcome::Quiescent
        );
        assert!(runtime.is_quiescent());
    }
}

#[test]
fn child_region_blocking_pool_dispatch_preserves_the_explicit_pool() {
    use crate::runtime::{BlockingPool, BlockingPoolOptions, RootDrainOutcome};

    for workers in [1, 2] {
        let pool = BlockingPool::with_config(
            1,
            1,
            BlockingPoolOptions {
                thread_name_prefix: "child-region-explicit".to_owned(),
                ..BlockingPoolOptions::default()
            },
        );
        let runtime = child_region_pool_runtime(workers);
        let parent = runtime
            .request_cx_with_budget(deadline_budget_in(600))
            .with_blocking_pool_handle(Some(pool.handle()));
        runtime.block_on_with_cx(parent.clone(), async move {
            let child = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let grandchild = child
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            for cx in [child.cx(), grandchild.cx()] {
                assert!(cx.blocking_pool_handle().is_some());
                let mut ordinary = cx
                    .spawn_blocking(|task_cx| {
                        assert!(task_cx.blocking_pool_handle().is_some());
                        std::thread::current().name().unwrap().to_owned()
                    })
                    .unwrap();
                let thread_name = ordinary.join(cx).await.unwrap();
                assert!(
                    thread_name.starts_with("child-region-explicit-blocking-"),
                    "child blocking work escaped its explicit pool: {thread_name}"
                );
                let mut drained = cx
                    .spawn_blocking_drained(|task_cx| {
                        assert!(task_cx.blocking_pool_handle().is_some());
                        std::thread::current().name().unwrap().to_owned()
                    })
                    .unwrap();
                let thread_name = drained.join().await.unwrap();
                assert!(
                    thread_name.starts_with("child-region-explicit-blocking-"),
                    "child drained work escaped its explicit pool: {thread_name}"
                );
            }
            grandchild.close().await.unwrap();
            child.close().await.unwrap();
        });
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            RootDrainOutcome::Quiescent
        );
        assert!(runtime.is_quiescent());
        assert!(pool.shutdown_and_wait(Duration::from_secs(3)));
    }
}

#[test]
fn child_region_blocking_pool_preserves_forbidden_admission() {
    use crate::runtime::{
        BlockingAdmissionPolicy, BlockingPool, BlockingPoolOptions, BlockingQueuePolicy,
        RootDrainOutcome, SpawnError,
    };

    for workers in [1, 2] {
        let pool = BlockingPool::with_config_and_policies(
            0,
            1,
            BlockingPoolOptions::default(),
            BlockingQueuePolicy::Fifo,
            BlockingAdmissionPolicy::Forbidden,
        );
        let runtime = child_region_pool_runtime(workers);
        let parent = runtime
            .request_cx_with_budget(deadline_budget_in(600))
            .with_blocking_pool_handle(Some(pool.handle()));
        runtime.block_on_with_cx(parent.clone(), async move {
            let child = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let grandchild = child
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            for cx in [child.cx(), grandchild.cx()] {
                // Losing the handle would run this work inline instead of
                // enforcing the caller-owned pool's admission policy.
                assert!(matches!(
                    cx.spawn_blocking(|_| 7_u32),
                    Err(SpawnError::RuntimeUnavailable)
                ));
            }
            grandchild.close().await.unwrap();
            child.close().await.unwrap();
        });
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            RootDrainOutcome::Quiescent
        );
        assert!(runtime.is_quiescent());
        assert!(pool.shutdown_and_wait(Duration::from_secs(3)));
    }
}

#[test]
fn child_region_blocking_pool_preserves_absence_and_runtime_restriction() {
    use crate::cx::cap::{CapMask, CapSet, CapSetRuntimeMask};
    use crate::runtime::{RootDrainOutcome, SpawnError};

    let spawn_only = CapSet::<true, false, false, false, false>::MASK;
    for workers in [1, 2] {
        for attached in [false, true] {
            for mask in [CapMask::all(), spawn_only] {
                let runtime = child_region_pool_runtime(workers);
                let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
                let pool = parent.blocking_pool_handle_for_inheritance();
                assert!(pool.is_some());
                let inherited_pool = if attached { pool } else { None };
                let mut opener = parent.clone().with_blocking_pool_handle(inherited_pool);
                opener.runtime_mask = mask;
                runtime.block_on_with_cx(parent, async move {
                    let child = opener
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    let grandchild = child
                        .cx()
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    for cx in [child.cx(), grandchild.cx()] {
                        assert_eq!(
                            cx.blocking_pool_handle_for_inheritance().is_some(),
                            attached
                        );
                        assert_eq!(cx.blocking_pool_handle().is_some(), attached);
                        assert_eq!(cx.runtime_mask, mask);
                        if !attached {
                            assert!(matches!(
                                cx.spawn_blocking_drained(|_| 7_u32),
                                Err(SpawnError::RuntimeUnavailable)
                            ));
                        }
                        let mut denied = (*cx).clone();
                        denied.runtime_mask = CapMask::none();
                        assert!(denied.blocking_pool_handle().is_none());
                        assert!(matches!(
                            denied.spawn_blocking_drained(|_| 7_u32),
                            Err(SpawnError::RuntimeUnavailable)
                        ));
                        assert!(matches!(
                            denied.open_child_region(ChildRegionSpec::inherit()).await,
                            Err(ChildRegionError::RuntimeUnavailable)
                        ));
                    }
                    grandchild.close().await.unwrap();
                    child.close().await.unwrap();
                });
                assert_eq!(
                    runtime.drain_root_region(Duration::from_secs(5)),
                    RootDrainOutcome::Quiescent
                );
                assert!(runtime.is_quiescent());
            }
        }
    }
}

/// Yields until the scheduler has published the slot's mint outcome.
async fn await_publication(slot: &AdmittedRegionSlot) {
    for _ in 0..10_000 {
        if !slot.is_pending() {
            return;
        }
        crate::runtime::yield_now().await;
    }
    panic!("the scheduler never minted the region");
}

/// An opening dropped before it resolves (a timeout, a lost race, an
/// aborted task) must not leave the region the scheduler mints for it
/// open with no owner until some ancestor closes. That holds whether the
/// opening is dropped before the region is minted or after it was
/// published but never taken: either way the slot ends up empty because
/// the region was handed to its close backstop.
#[test]
fn a_dropped_opening_never_leaves_its_minted_region_to_nobody() {
    for published_before_drop in [false, true] {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime builds");
        let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
        runtime.block_on_with_cx(parent.clone(), async move {
            let owner = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("the owner region opens");
            // Queue the Create command, keeping a view of its slot.
            let opening = owner.cx().open_child_region(ChildRegionSpec::inherit());
            let slot = Arc::clone(&opening.pending.as_ref().expect("a queued opening").0);
            if published_before_drop {
                // Minted and published, but never polled or taken.
                await_publication(&slot).await;
            }
            drop(opening);
            await_publication(&slot).await;
            assert!(
                slot.take().is_none(),
                "published_before_drop={published_before_drop}: \
                     the minted region was left in the slot for nobody"
            );
            owner.close().await.expect("the owner region closes");
        });
    }
}

#[test]
fn open_child_region_mints_distinct_region_and_spawns_body() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    let parent_region = parent.region_id();
    runtime.block_on_with_cx(parent.clone(), async move {
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("ambient Cx mints an owned child region");
        assert_ne!(
            child.region_id(),
            parent_region,
            "child must be minted as a distinct region"
        );
        assert_eq!(child.cx().region_id(), child.region_id());

        let mut body = child
            .cx()
            .spawn(|_task_cx| async move { 7_u32 })
            .expect("child principal context spawns through the gateway");
        let value = body.join(child.cx()).await.expect("body joins");
        assert_eq!(value, 7);

        child.close().await.expect("close reaches quiescence");
    });
}

#[test]
fn child_region_preserves_caller_budget_attenuation_on_native_workers() {
    for workers in [1, 4] {
        let runtime = if workers == 1 {
            RuntimeBuilder::current_thread().build().unwrap()
        } else {
            RuntimeBuilder::new()
                .worker_threads(workers)
                .build()
                .unwrap()
        };
        let parent_budget = deadline_budget_in(600)
            .with_poll_quota(4096)
            .with_cost_quota(512);
        // Request contexts share the runtime root region. Their private
        // limits are deliberately stricter than that region's record.
        let parent = runtime.request_cx_with_budget(parent_budget);
        let envelope = CapabilityBudget::new()
            .with_io_bytes(128)
            .with_memory_bytes(256)
            .with_cpu_units(64)
            .with_artifact_bytes(32)
            .with_cleanup_budget(Budget::new().with_poll_quota(128));
        parent
            .apply_child_capability_budget(envelope, CapabilityBudgetRequirements::NONE)
            .unwrap();
        runtime.block_on_with_cx(parent.clone(), async move {
            let mut relaxed = ChildRegionSpec::inherit().with_budget(Budget::INFINITE);
            relaxed.capability_budget = Some(
                CapabilityBudget::new()
                    .with_io_bytes(4096)
                    .with_memory_bytes(8192)
                    .with_cpu_units(4096)
                    .with_artifact_bytes(4096)
                    .with_cleanup_budget(Budget::INFINITE),
            );
            for spec in [ChildRegionSpec::inherit(), relaxed] {
                // Since 7b7e852f9 the driver behind block_on_with_cx charges
                // `parent` one poll-quota unit per root poll, and a child
                // inherits the caller's remaining budget. Sample that live
                // budget in the same poll that opens the child.
                let caller_budget = parent.budget();
                assert!(caller_budget.poll_quota < parent_budget.poll_quota);
                assert_eq!(
                    caller_budget,
                    parent_budget.with_poll_quota(caller_budget.poll_quota)
                );
                let child = parent.open_child_region(spec).await.unwrap();
                assert_eq!(child.cx().budget(), caller_budget);
                assert_eq!(child.cx().capability_budget(), envelope);
                let mut body = child
                    .cx()
                    .spawn(move |cx| async move {
                        assert_eq!(cx.capability_budget(), envelope);
                        assert_eq!(cx.budget().deadline, parent_budget.deadline);
                        assert_eq!(cx.budget().cost_quota, parent_budget.cost_quota);
                        assert!(cx.budget().poll_quota <= parent_budget.poll_quota);
                        crate::runtime::yield_now().await;
                        assert_eq!(cx.capability_budget(), envelope);
                        let ambient = Cx::current().expect("native task context");
                        assert_eq!(ambient.capability_budget(), envelope);
                        7_u32
                    })
                    .unwrap();
                assert_eq!(body.join(child.cx()).await.unwrap(), 7);
                child.close().await.unwrap();
                assert_eq!(parent.capability_budget(), envelope);
                // Root polls (7b7e852f9) are the only spend: the child
                // neither replenishes the quota nor replaces another limit.
                let after_close = parent.budget();
                assert!(after_close.poll_quota <= caller_budget.poll_quota);
                assert_eq!(
                    after_close,
                    parent_budget.with_poll_quota(after_close.poll_quota)
                );
            }
            let tighter_budget = deadline_budget_in(300)
                .with_poll_quota(2048)
                .with_cost_quota(256);
            assert!(tighter_budget.deadline < parent_budget.deadline);
            let mut tighter = ChildRegionSpec::inherit().with_budget(tighter_budget);
            tighter.capability_budget = Some(CapabilityBudget::new().with_io_bytes(64));
            let child = parent.open_child_region(tighter).await.unwrap();
            assert_eq!(child.cx().budget().deadline, tighter_budget.deadline);
            assert_eq!(child.cx().budget().poll_quota, 2048);
            assert_eq!(child.cx().budget().cost_quota, Some(256));
            assert_eq!(child.cx().capability_budget(), envelope.with_io_bytes(64));
            child.close().await.unwrap();
            assert_eq!(parent.capability_budget(), envelope);
        });
        assert!(runtime.shutdown_timeout(std::time::Duration::from_secs(3)));
    }
}

#[test]
fn child_region_cannot_replenish_an_exhausted_caller_envelope() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let parent = runtime.request_cx_with_budget(Budget::INFINITE);
    parent
        .apply_child_capability_budget(
            CapabilityBudget::new().with_io_bytes(0),
            CapabilityBudgetRequirements::NONE,
        )
        .unwrap();
    runtime.block_on_with_cx(parent.clone(), async move {
        let mut spec = ChildRegionSpec::inherit();
        spec.capability_budget = Some(CapabilityBudget::new().with_io_bytes(4096));
        spec.requirements = CapabilityBudgetRequirements::NONE.require_io_bytes();
        assert!(matches!(
            parent.open_child_region(spec).await,
            Err(ChildRegionError::Create(
                RegionCreateError::CapabilityBudgetRefused {
                    reason: crate::types::CapabilityBudgetRefusal::Exhausted(
                        crate::types::CapabilityBudgetDimension::IoBytes
                    ),
                    ..
                }
            ))
        ));
        // A refusal must not poison the parent or silently replenish it.
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        assert_eq!(child.cx().capability_budget().io_bytes, Some(0));
        child.close().await.unwrap();
        assert_eq!(parent.capability_budget().io_bytes, Some(0));
    });
    assert!(runtime.shutdown_timeout(std::time::Duration::from_secs(3)));
}

#[test]
fn child_region_work_runs_under_the_planned_capability_budget() {
    // asupersync-mkybj0: the region record carried the planned envelope
    // but its principal (and so every task spawned through it) did not.
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    runtime.block_on_with_cx(parent.clone(), async move {
        let mut planned = CapabilityBudget::UNSPECIFIED;
        planned.io_bytes = Some(128);
        planned.memory_bytes = Some(256);
        let mut spec = ChildRegionSpec::inherit();
        spec.capability_budget = Some(planned);
        let child = parent
            .open_child_region(spec)
            .await
            .expect("owned child region mints");
        assert_eq!(child.cx().capability_budget(), planned);

        let mut body = child
            .cx()
            .spawn(|task_cx| async move { task_cx.capability_budget() })
            .expect("child principal context spawns through the gateway");
        let seen = body.join(child.cx()).await.expect("body joins");
        assert_eq!(seen, planned, "spawned work must run under the envelope");

        // A nested request can only tighten: a looser ask stays clamped.
        let mut looser = CapabilityBudget::UNSPECIFIED;
        looser.io_bytes = Some(512);
        looser.memory_bytes = Some(64);
        let mut nested_spec = ChildRegionSpec::inherit();
        nested_spec.capability_budget = Some(looser);
        let nested = child
            .cx()
            .open_child_region(nested_spec)
            .await
            .expect("nested child region mints");
        let mut nested_body = nested
            .cx()
            .spawn(|task_cx| async move { task_cx.capability_budget() })
            .expect("nested principal spawns");
        let nested_seen = nested_body
            .join(nested.cx())
            .await
            .expect("nested body joins");
        assert_eq!(nested_seen.io_bytes, Some(128));
        assert_eq!(nested_seen.memory_bytes, Some(64));

        nested
            .close()
            .await
            .expect("nested close reaches quiescence");
        child.close().await.expect("close reaches quiescence");
    });
}

#[test]
fn close_resolves_only_at_true_quiescence_draining_an_oblivious_body() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    runtime.block_on_with_cx(parent.clone(), async move {
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("owned child region mints");
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let body_done = std::sync::Arc::clone(&done);
        // Deliberately cancellation-oblivious: no checkpoints. The close
        // protocol MAY cancel this work; what this test pins is that
        // close() cannot RESOLVE until the region truly reaches Closed —
        // an in-flight body is drained, never silently dropped, and the
        // waiter observes completion of whatever the body actually ran.
        let body = child
            .cx()
            .spawn(move |_task_cx| async move {
                for _ in 0..64 {
                    crate::runtime::yield_now().await;
                }
                body_done.store(true, std::sync::atomic::Ordering::Release);
            })
            .expect("body spawns into the child");

        child.close().await.expect("quiescent close resolves");
        assert!(
            done.load(std::sync::atomic::Ordering::Acquire),
            "close resolved before the drained body finished its stores"
        );
        let _ = body;
    });
}

#[test]
fn early_close_cancels_checkpoint_aware_body_and_still_quiesces() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    runtime.block_on_with_cx(parent.clone(), async move {
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("owned child region mints");
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The handle stays bound (underscore-prefixed) so the body task
        // is not dropped mid-test; quiescence, not the handle, ends it.
        let _body = child
            .cx()
            .spawn(move |task_cx| async move {
                loop {
                    task_cx.checkpoint()?;
                    crate::runtime::yield_now().await;
                }
                #[allow(unreachable_code)]
                Ok::<(), crate::error::Error>(())
            })
            .expect("aware body spawns");

        // Close while the body is still looping: the documented contract
        // is that remaining children are CANCELLED, so the aware body
        // must abort without ever setting done — and the close must then
        // still reach true quiescence (which implies every task, this
        // body included, reached a terminal state before close resolved).
        child.close().await.expect("close reaches quiescence");
        assert!(
            !done.load(std::sync::atomic::Ordering::Acquire),
            "an aborted checkpoint-aware body must not run to completion"
        );
    });
}

#[test]
fn independent_cancel_stops_child_body_and_parent_keeps_working() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let parent = runtime.request_cx_with_budget(deadline_budget_in(600));
    runtime.block_on_with_cx(parent.clone(), async move {
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("owned child region mints");
        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let body_running = std::sync::Arc::clone(&running);
        let mut body = child
            .cx()
            .spawn(move |task_cx| async move {
                loop {
                    task_cx.checkpoint()?;
                    body_running.store(true, std::sync::atomic::Ordering::Release);
                    crate::runtime::yield_now().await;
                }
                #[allow(unreachable_code)]
                Ok::<(), crate::error::Error>(())
            })
            .expect("cancellable body spawns");
        // A cancellation before the first poll ends in the join error, one
        // after it in what the body returns. Only the second stops a body.
        while !running.load(std::sync::atomic::Ordering::Acquire) {
            crate::runtime::yield_now().await;
        }
        child
            .cancel(CancelReason::user("independent cancel"))
            .expect("cancel enqueues while the runtime is live");
        let ended = body.join(child.cx()).await;
        assert!(
            matches!(&ended, Ok(Err(error)) if error.is_cancelled()),
            "the body ends with the error of its cancelled checkpoint: {ended:?}"
        );

        // The parent context remains fully operational afterwards.
        let mut sibling = parent
            .spawn(|_task_cx| async move { 11_u16 })
            .expect("parent still spawns after child cancel");
        assert_eq!(
            sibling.join(&parent).await.expect("sibling joins"),
            11,
            "independent child cancellation must not disturb the parent"
        );

        child
            .close()
            .await
            .expect("post-cancel close still reaches quiescence");
    });
}

#[test]
fn lab_runtime_drains_region_commands_deterministically() {
    let _report = crate::lab::run_async_under_lab(0x5EED_u64, |root_cx: Cx| async move {
        let child = root_cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("lab runtime drains the mint command");
        let mut body = child
            .cx()
            .spawn(|_task_cx| async move { 3_u8 })
            .expect("child spawn works under lab admission");
        assert_eq!(body.join(child.cx()).await.expect("body joins"), 3);
        child.close().await.expect("lab quiescence reached");
    });
}

/// Parks until released and ignores cancellation: a task that never
/// reaches a checkpoint or a cancel-aware await.
struct Released(
    Arc<(
        std::sync::atomic::AtomicBool,
        Mutex<Option<std::task::Waker>>,
    )>,
);

impl Future for Released {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let (released, waker) = &*self.0;
        *waker.lock() = Some(cx.waker().clone());
        if released.load(std::sync::atomic::Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[test]
fn close_within_times_out_on_lab_time_and_names_the_straggler() {
    use crate::lab::{LabConfig, LabRuntime};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let bound = Duration::from_millis(50);
    let mut observed = Vec::new();
    for seed in [0x34_C400_u64, 0x34_C401, 0x34_C402] {
        let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(100_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let result = Arc::new(Mutex::new(None));
        let result_slot = Arc::clone(&result);
        let (owner, _join) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("lab task cx");
                let child = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .expect("child region");
                let gate = Arc::new((AtomicBool::new(false), Mutex::new(None)));
                let gate_for_task = Arc::clone(&gate);
                let started = Arc::new(AtomicBool::new(false));
                let started_flag = Arc::clone(&started);
                let straggler_id = Arc::new(Mutex::new(None));
                let id_slot = Arc::clone(&straggler_id);
                let mut straggler = child
                    .cx()
                    .spawn(move |task_cx| async move {
                        *id_slot.lock() = Some(task_cx.task_id());
                        started_flag.store(true, Ordering::SeqCst);
                        Released(gate_for_task).await;
                    })
                    .expect("spawn straggler");
                while !started.load(Ordering::SeqCst) {
                    crate::runtime::yield_now().await;
                }
                let report = child.close_within(bound).await.expect("close report");
                let named = report.stragglers == vec![(*straggler_id.lock()).expect("ran")];
                // Still owned by the closing region: releasing it lets
                // the region close normally.
                gate.0.store(true, Ordering::SeqCst);
                if let Some(waker) = gate.1.lock().take() {
                    waker.wake();
                }
                // It ignored the cancellation, so it joins as Cancelled.
                let _ = straggler.join(&cx).await;
                *result_slot.lock() = Some((report.outcome, report.elapsed, named));
            })
            .expect("create owner");
        lab.scheduler.lock().schedule(owner, 0);
        let run = lab.run_with_auto_advance();
        let (outcome, elapsed, named) = result
            .lock()
            .take()
            .unwrap_or_else(|| panic!("seed {seed:#x}: the owner did not finish ({run:?})"));
        assert_eq!(outcome, ChildRegionCloseOutcome::TimedOut, "seed {seed:#x}");
        assert!(
            named,
            "seed {seed:#x}: the report names exactly the straggler"
        );
        assert!(
            elapsed >= bound,
            "seed {seed:#x}: elapsed {elapsed:?} < {bound:?}"
        );
        assert_eq!(lab.state.live_task_count(), 0, "seed {seed:#x}");
        observed.push(elapsed);
    }
    assert!(
        observed.windows(2).all(|pair| pair[0] == pair[1]),
        "virtual-time elapsed differs across seeds: {observed:?}"
    );
}

struct CountWakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for CountWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn quiescence_registration_retains_distinct_observers_and_deduplicates_repolls() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = Arc::new(Mutex::new(RegionCloseState {
        closed: false,
        waiters: Vec::new(),
    }));
    let mut first = Box::pin(RegionQuiescence::watch(&state, None));
    let mut second = Box::pin(RegionQuiescence::watch(&state, None));
    let first_wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let second_wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let first_waker = std::task::Waker::from(Arc::clone(&first_wakes));
    let second_waker = std::task::Waker::from(Arc::clone(&second_wakes));
    let mut first_context = Context::from_waker(&first_waker);
    let mut second_context = Context::from_waker(&second_waker);

    assert!(first.as_mut().poll(&mut first_context).is_pending());
    assert!(first.as_mut().poll(&mut first_context).is_pending());
    assert!(second.as_mut().poll(&mut second_context).is_pending());
    assert_eq!(state.lock().waiters.len(), 2);
    drop(first);
    state.lock().closed = true;
    state.wake_for_teardown();
    assert_eq!(first_wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        second.as_mut().poll(&mut second_context),
        Poll::Ready(Ok(()))
    ));
    assert!(state.lock().waiters.is_empty());
}

#[test]
fn teardown_notifies_every_quiescence_observer_after_a_callback_panics() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Observations {
        wakes: AtomicUsize,
        drops: AtomicUsize,
        locked_callbacks: AtomicUsize,
    }

    struct Probe {
        state: Weak<Mutex<RegionCloseState>>,
        observations: Arc<Observations>,
        panic_on_wake: bool,
        panic_on_drop: bool,
    }

    impl Probe {
        fn observe_lock(&self) {
            if self
                .state
                .upgrade()
                .is_some_and(|state| state.try_lock().is_none())
            {
                self.observations
                    .locked_callbacks
                    .fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.observe_lock();
            self.observations.wakes.fetch_add(1, Ordering::SeqCst);
            assert!(!self.panic_on_wake, "injected close observer wake panic");
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.observe_lock();
            self.observations.drops.fetch_add(1, Ordering::SeqCst);
            assert!(!self.panic_on_drop, "injected close observer drop panic");
        }
    }

    // Separate wake and destructor failures keep the regression safe to run
    // against the old consuming-wake implementation as well.
    for (panic_on_wake, panic_on_drop) in [(true, false), (false, true)] {
        let state = Arc::new(Mutex::new(RegionCloseState {
            closed: false,
            waiters: Vec::new(),
        }));
        let first = Arc::new(Observations::default());
        let second = Arc::new(Observations::default());
        let mut observers = Vec::new();
        for (observations, wake_panic, drop_panic) in [
            (Arc::clone(&first), panic_on_wake, panic_on_drop),
            (Arc::clone(&second), false, false),
        ] {
            let waker = Waker::from(Arc::new(Probe {
                state: Arc::downgrade(&state),
                observations,
                panic_on_wake: wake_panic,
                panic_on_drop: drop_panic,
            }));
            let mut observer = Box::pin(RegionQuiescence::watch(&state, None));
            assert!(
                observer
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            observers.push(observer);
            // The queued registration now owns the final waker handle.
            drop(waker);
        }
        let dispatch = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state.wake_for_teardown();
        }));
        assert!(dispatch.is_ok(), "a callback must not escape teardown");
        for observations in [&first, &second] {
            assert_eq!(observations.wakes.load(Ordering::SeqCst), 1);
            assert_eq!(observations.drops.load(Ordering::SeqCst), 1);
            assert_eq!(observations.locked_callbacks.load(Ordering::SeqCst), 0);
        }
        assert!(state.lock().waiters.is_empty());
        assert!(!state.lock().closed, "teardown does not invent quiescence");
        state.wake_for_teardown();
        assert_eq!(second.wakes.load(Ordering::SeqCst), 1);
    }
}

/// A close awaited outside the runtime is woken by the runtime's teardown
/// and fails closed, instead of pending forever on a region that can no
/// longer finish closing (the monitor-watch teardown shape, werypv).
#[test]
fn teardown_wakes_a_close_awaited_outside_the_runtime() {
    use crate::lab::{LabConfig, LabRuntime};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut lab = LabRuntime::new(LabConfig::new(0x0C1_05E0).max_steps(4096));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let slot = Arc::new(Mutex::new(None));
    let slot_for_owner = Arc::clone(&slot);
    let (owner, _join) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task cx");
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("child region");
            // Never finishes, so the region cannot reach Closed.
            let _parked = child
                .cx()
                .spawn(|_task_cx| std::future::pending::<()>())
                .expect("spawn parked task");
            *slot_for_owner.lock() = Some(child);
        })
        .expect("create owner");
    lab.scheduler.lock().schedule(owner, 0);
    lab.run_until_idle();
    let child = slot
        .lock()
        .take()
        .expect("the owner opened the child region");

    let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(Arc::clone(&wakes));
    let mut context = Context::from_waker(&waker);
    let mut closing = Box::pin(child.close());
    assert!(closing.as_mut().poll(&mut context).is_pending());
    lab.run_until_idle();
    assert!(
        closing.as_mut().poll(&mut context).is_pending(),
        "the parked task keeps the region closing"
    );
    let before = wakes.0.load(Ordering::SeqCst);

    drop(lab);
    assert!(
        wakes.0.load(Ordering::SeqCst) > before,
        "teardown wakes the waiting close"
    );
    assert!(matches!(
        closing.as_mut().poll(&mut context),
        Poll::Ready(Err(ChildRegionError::RuntimeUnavailable))
    ));
}

/// `close_within` reports a region that reached `Closed` before its bound
/// as quiescent, even when it is first polled after the deadline: the
/// timeout checks the deadline before it polls the region.
#[test]
fn close_within_reports_an_already_closed_region_as_quiescent() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region");
        // An empty region closes as soon as the cancel is applied.
        child
            .cancel(CancelReason::user("closed before the bounded close"))
            .expect("cancel");
        let close_state = Arc::clone(&child.close_notify);
        let mut turns = 0_u32;
        while !close_state.lock().closed {
            turns += 1;
            assert!(turns < 100_000, "the cancelled region never closed");
            crate::runtime::yield_now().await;
        }

        let report = child
            .close_within(Duration::ZERO)
            .await
            .expect("close report");
        assert_eq!(
            report.outcome,
            ChildRegionCloseOutcome::Quiescent,
            "{report:?}"
        );
        assert!(report.stragglers.is_empty(), "{report:?}");
    });
}

/// The runtime owns this future, including its retirement. Counting actual
/// polls and Drop distinguishes refusal from silently skipping cleanup.
struct ShutdownProbe {
    polls: Arc<std::sync::atomic::AtomicUsize>,
    drops: Arc<std::sync::atomic::AtomicUsize>,
    wake_again: bool,
}

impl Future for ShutdownProbe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.wake_again {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for ShutdownProbe {
    fn drop(&mut self) {
        self.drops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn managed_shutdown_enforces_actual_finalizers_and_retains_reclaimed_receipts() {
    use crate::error::ErrorKind;
    use crate::lab::{LabConfig, LabRuntime};
    use crate::types::{Outcome, Time};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // First two cases enforce exact zero/two polls. Third uses a real timer
    // to wake cleanup that never wakes itself. Fourth activates an expired
    // ceiling after legacy cleanup has already parked without a timer.
    for case in 0..4 {
        let mut lab = LabRuntime::new(LabConfig::new(0x34_C100 + case).max_steps(4096));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let opened = Arc::new(Mutex::new(None));
        let child_slot = Arc::clone(&opened);
        let result = Arc::new(Mutex::new(None));
        let result_slot = Arc::clone(&result);
        let (release, mut wait) = crate::channel::oneshot::channel();
        let (begin_legacy, mut legacy_wait) = crate::channel::oneshot::channel();
        let budget = match case {
            0 => Budget::INFINITE.with_poll_quota(0),
            1 => Budget::INFINITE.with_poll_quota(2),
            2 => Budget::INFINITE.with_deadline(Time::from_nanos(100)),
            _ => Budget::INFINITE.with_deadline(Time::ZERO),
        };
        let (owner, mut join) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("registered owner");
                let child = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                *child_slot.lock() = Some(child.region_id());
                if case == 3 {
                    legacy_wait.recv_uninterruptible().await.unwrap();
                    child
                        .cancel(CancelReason::user("legacy close first"))
                        .unwrap();
                }
                wait.recv_uninterruptible().await.unwrap();
                child
                    .cancel_with_budget(CancelReason::user("bounded cleanup test"), budget)
                    .unwrap();
                *result_slot.lock() = Some(child.close_with_outcome().await.unwrap());
            })
            .unwrap();
        lab.scheduler.lock().schedule(owner, 0);
        lab.run_until_idle();
        let child = opened.lock().expect("actual child region opened");
        let receipt = lab.state.region(child).unwrap().close_receipt_handle();
        let polls = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        assert!(lab.state.register_async_finalizer(
            child,
            ShutdownProbe {
                polls: Arc::clone(&polls),
                drops: Arc::clone(&drops),
                wake_again: case == 1,
            }
        ));
        let owner_cx = lab.state.task(owner).unwrap().cx.clone().unwrap();
        if case == 3 {
            // Drive the real registered owner's command. Mutating state
            // directly while the scheduler is idle does not admit a
            // finalizer task through run_until_idle.
            begin_legacy.send(&owner_cx, ()).unwrap();
            lab.run_until_idle();
            assert_eq!(polls.load(Ordering::SeqCst), 1);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            assert!(lab.state.region(child).unwrap().shutdown_budget().is_none());
            assert!(receipt.lock().is_none());
        }
        release.send(&owner_cx, ()).unwrap();
        lab.run_until_idle();
        if case == 2 {
            assert_eq!(polls.load(Ordering::SeqCst), 1);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            assert!(result.lock().is_none());
            assert!(join.try_join().unwrap().is_none());
            assert!(receipt.lock().is_none());
            assert_eq!(lab.advance_to_next_timer(), 1);
            lab.run_until_idle();
        }
        assert!(
            join.try_join().unwrap().is_some(),
            "case {case} owner awaits real close"
        );
        let outcome = result
            .lock()
            .take()
            .expect("actual close receipt published");
        let expected = if case < 2 {
            ErrorKind::PollQuotaExhausted
        } else {
            ErrorKind::DeadlineExceeded
        };
        assert!(
            matches!(&outcome.cleanup_outcome, Some(Outcome::Err(error)) if error.kind() == expected)
        );
        if case == 3 {
            assert!(matches!(outcome.outcome, Outcome::Cancelled(ref reason)
                    if *reason == CancelReason::user("bounded cleanup test")));
        } else {
            assert!(
                outcome.outcome.is_err(),
                "canonical scheduler error remains unit-derived"
            );
        }
        assert_eq!(polls.load(Ordering::SeqCst), [0, 2, 1, 1][case as usize]);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(
            lab.state.region(child).is_none(),
            "close reclaims original generation"
        );
        assert!(
            matches!(&receipt.lock().as_ref().unwrap().cleanup_outcome, Some(Outcome::Err(error)) if error.kind() == expected)
        );
        assert_eq!(lab.state.live_task_count(), 0);
        assert_eq!(lab.state.pending_obligation_count(), 0);
        assert!(lab.run_until_quiescent_with_report().lab_test_passed());
        lab.state
            .close_region_command(root, &CancelReason::user("test complete"));
        lab.run_until_idle();
        assert!(lab.state.region(root).is_none());
        assert!(lab.run_until_quiescent_with_report().lab_test_passed());
    }
}

#[test]
fn ordinary_ancestor_cancel_preserves_descendant_shutdown_ceiling_and_unbounded_sibling() {
    use crate::error::ErrorKind;
    use crate::lab::{LabConfig, LabRuntime};
    use crate::types::Outcome;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct CleanupRetirement(Arc<AtomicUsize>);

    impl Drop for CleanupRetirement {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // br-asupersync-jrdfmh: None at the cancellation root must not hide
    // a descendant's existing ceiling from that descendant's children.
    let mut lab = LabRuntime::new(LabConfig::new(0x34_C300).max_steps(4096));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let opened = Arc::new(Mutex::new(None));
    let opened_slot = Arc::clone(&opened);
    let result = Arc::new(Mutex::new(None));
    let result_slot = Arc::clone(&result);
    let (begin_cancel, mut wait_cancel) = crate::channel::oneshot::channel();
    let reason = CancelReason::user("ordinary ancestor cancellation");
    let owner_reason = reason.clone();
    let (owner, mut join) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().unwrap();
            let ancestor = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let bounded = ancestor
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let grandchild = bounded
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let sibling = ancestor
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            *opened_slot.lock() = Some((
                ancestor.region_id(),
                bounded.region_id(),
                grandchild.region_id(),
                sibling.region_id(),
            ));
            wait_cancel.recv_uninterruptible().await.unwrap();
            ancestor.cancel(owner_reason).unwrap();
            *result_slot.lock() = Some(ancestor.close_with_outcome().await.unwrap());
            drop((bounded, grandchild, sibling));
        })
        .unwrap();
    lab.scheduler.lock().schedule(owner, 0);
    lab.run_until_idle();
    let (ancestor, bounded, grandchild, sibling) = opened.lock().unwrap();
    let budgets = [ancestor, bounded, grandchild, sibling].map(|region| {
        let record = lab.state.region(region).unwrap();
        assert!(record.shutdown_budget().is_none());
        record.shutdown_budget_handle()
    });
    let receipts = [bounded, grandchild, sibling]
        .map(|region| lab.state.region(region).unwrap().close_receipt_handle());
    let ceiling = Budget::INFINITE.with_poll_quota(2);
    assert!(
        lab.state
            .region(bounded)
            .unwrap()
            .tighten_shutdown_budget(ceiling)
    );
    assert!(budgets[2].read().is_none());

    let polls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    assert!(lab.state.register_async_finalizer(
        grandchild,
        ShutdownProbe {
            polls: Arc::clone(&polls),
            drops: Arc::clone(&drops),
            wake_again: true,
        }
    ));
    let sibling_started = Arc::new(AtomicBool::new(false));
    let started = Arc::clone(&sibling_started);
    let sibling_drops = Arc::new(AtomicUsize::new(0));
    let retired = Arc::clone(&sibling_drops);
    let (finish_sibling, mut wait_sibling) = crate::channel::oneshot::channel();
    assert!(lab.state.register_async_finalizer(sibling, async move {
        let _retirement = CleanupRetirement(retired);
        started.store(true, Ordering::SeqCst);
        wait_sibling.recv_uninterruptible().await.unwrap();
    }));

    let owner_cx = lab.state.task(owner).unwrap().cx.clone().unwrap();
    begin_cancel.send(&owner_cx, ()).unwrap();
    lab.run_until_idle();
    assert_eq!(*budgets[1].read(), Some(ceiling));
    assert_eq!(*budgets[2].read(), Some(ceiling));
    assert!(budgets[0].read().is_none());
    assert!(budgets[3].read().is_none());
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    for receipt in &receipts[..2] {
        assert!(matches!(
            receipt.lock().as_ref().unwrap().cleanup_outcome,
            Some(Outcome::Err(ref error)) if error.kind() == ErrorKind::PollQuotaExhausted
        ));
    }
    // The lab admits finalizer tasks after draining both lifecycle commands.
    // Their scheduler outcomes retain the unit-error mapping; the separate
    // cleanup receipts above preserve the exact exhausted quota.
    {
        let grandchild_receipt = receipts[1].lock();
        let outcome = &grandchild_receipt.as_ref().unwrap().outcome;
        assert!(
            matches!(outcome, Outcome::Err(error) if error.kind() == ErrorKind::Internal),
            "canonical grandchild outcome: {outcome:?}"
        );
    }
    assert!(lab.state.region(bounded).is_none());
    assert!(lab.state.region(grandchild).is_none());
    assert!(sibling_started.load(Ordering::SeqCst));
    assert_eq!(sibling_drops.load(Ordering::SeqCst), 0);
    assert!(receipts[2].lock().is_none());
    assert!(result.lock().is_none());
    assert!(join.try_join().unwrap().is_none());

    // The sibling completes through its real wake and success path, without
    // ever receiving an explicit ceiling to make it retire.
    finish_sibling.send(&owner_cx, ()).unwrap();
    lab.run_until_idle();
    assert!(join.try_join().unwrap().is_some());
    assert_eq!(sibling_drops.load(Ordering::SeqCst), 1);
    assert!(budgets[3].read().is_none());
    {
        let sibling_receipt = receipts[2].lock();
        let sibling_receipt = sibling_receipt.as_ref().unwrap();
        assert!(
            matches!(&sibling_receipt.outcome, Outcome::Ok(())),
            "canonical sibling outcome: {:?}",
            sibling_receipt.outcome
        );
        assert!(matches!(
            sibling_receipt.cleanup_outcome,
            Some(Outcome::Ok(()))
        ));
    }
    let outcome = result.lock().take().unwrap();
    assert!(matches!(outcome.outcome, Outcome::Cancelled(ref actual) if *actual == reason));
    assert!(matches!(
        outcome.cleanup_outcome,
        Some(Outcome::Err(ref error)) if error.kind() == ErrorKind::PollQuotaExhausted
    ));
    assert!(lab.state.region(ancestor).is_none());
    assert!(lab.state.region(sibling).is_none());
    assert_eq!(lab.state.live_task_count(), 0);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert!(lab.run_until_quiescent_with_report().lab_test_passed());
    lab.state
        .close_region_command(root, &CancelReason::user("test complete"));
    lab.run_until_idle();
    assert!(lab.state.region(root).is_none());
    assert!(lab.run_until_quiescent_with_report().lab_test_passed());
}

#[test]
fn managed_close_distinguishes_cancelled_body_from_descendant_cleanup_failure() {
    use crate::lab::{LabConfig, LabRuntime};
    use crate::types::Outcome;

    for failing_cleanup in [false, true] {
        let mut lab = LabRuntime::new(LabConfig::new(0x34_C200).max_steps(4096));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let opened = Arc::new(Mutex::new(None));
        let opened_slot = Arc::clone(&opened);
        let result = Arc::new(Mutex::new(None));
        let result_slot = Arc::clone(&result);
        let (release, mut wait) = crate::channel::oneshot::channel();
        let (owner, mut join) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().unwrap();
                let child = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let grandchild = child
                    .cx()
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let mut body = child
                    .cx()
                    .spawn(|body_cx| async move {
                        loop {
                            if body_cx.is_cancel_requested() {
                                return;
                            }
                            crate::runtime::yield_now().await;
                        }
                    })
                    .unwrap();
                *opened_slot.lock() = Some((child.region_id(), grandchild.region_id()));
                wait.recv_uninterruptible().await.unwrap();
                child
                    .cancel_with_budget(
                        CancelReason::user("subtree cleanup"),
                        Budget::INFINITE.with_poll_quota(2),
                    )
                    .unwrap();
                // Observe real task cancellation; its terminal must not enter
                // the separate cleanup-failure field.
                let _ = body.join(&cx).await;
                *result_slot.lock() = Some(child.close_with_outcome().await.unwrap());
                drop(grandchild);
            })
            .unwrap();
        lab.scheduler.lock().schedule(owner, 0);
        // The body yields continuously: use a bounded scheduler prefix to
        // obtain the actual admitted subtree, then request cancellation.
        for _ in 0..256 {
            if opened.lock().is_some() {
                break;
            }
            lab.step_for_test();
        }
        let (child, grandchild) = opened.lock().expect("actual subtree admitted");
        assert!(lab.state.register_sync_finalizer(grandchild, move || {
            assert!(!failing_cleanup, "actual descendant cleanup panic");
        }));
        let owner_cx = lab.state.task(owner).unwrap().cx.clone().unwrap();
        release.send(&owner_cx, ()).unwrap();
        lab.run_until_idle();
        assert!(join.try_join().unwrap().is_some());
        let outcome = result.lock().take().unwrap();
        assert!(
            outcome.outcome.is_cancelled(),
            "legacy canonical child outcome preserved"
        );
        if failing_cleanup {
            assert!(
                matches!(outcome.cleanup_outcome, Some(Outcome::Panicked(ref payload)) if payload.message() == "actual descendant cleanup panic")
            );
        } else {
            assert!(matches!(outcome.cleanup_outcome, Some(Outcome::Ok(()))));
        }
        assert!(lab.state.region(child).is_none());
        assert!(lab.state.region(grandchild).is_none());
        assert_eq!(lab.state.live_task_count(), 0);
        assert!(lab.run_until_quiescent_with_report().lab_test_passed());
        lab.state
            .close_region_command(root, &CancelReason::user("test complete"));
        lab.run_until_idle();
        assert!(lab.state.region(root).is_none());
    }
}

/// Bounded close follows the owning region's clock even when a monitor
/// polls it outside that runtime (br-asupersync-issue65-criticisms-kpmoy5.2.4).
#[cfg(not(target_arch = "wasm32"))]
mod close_clock_tests {
    use super::*;
    use crate::lab::{LabConfig, LabRuntime};
    use crate::runtime::TaskHandle;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::Time;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Waker;

    type ReleaseGate = Arc<(AtomicBool, Mutex<Option<Waker>>)>;

    fn parked_child(
        seed: u64,
        start: Time,
    ) -> (LabRuntime, ChildRegion, TaskHandle<()>, ReleaseGate) {
        let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(4096));
        lab.advance_time_to(start);
        let root = lab.state.create_root_region(Budget::INFINITE);
        let gate = Arc::new((AtomicBool::new(false), Mutex::new(None)));
        let task_gate = Arc::clone(&gate);
        let slot = Arc::new(Mutex::new(None));
        let owner_slot = Arc::clone(&slot);
        let (owner, _join) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let child = Cx::current()
                    .expect("lab owner context")
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .expect("child region");
                let body = child
                    .cx()
                    .spawn(move |_task_cx| Released(task_gate))
                    .expect("spawn cancellation-blind straggler");
                // Keep the handle alive until the test finishes so its
                // drop cannot cancel admission before the body's first poll.
                *owner_slot.lock() = Some((child, body));
            })
            .expect("create owner");
        lab.scheduler.lock().schedule(owner, 0);
        lab.run_until_idle();
        let (child, body) = slot.lock().take().expect("owner published child");
        assert!(gate.1.lock().is_some(), "the straggler actually parked");
        (lab, child, body, gate)
    }

    fn foreign_context(start: Time) -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::new());
        clock.advance_to(start);
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        cx.set_cancel_reason(CancelReason::shutdown());
        (cx, clock, driver)
    }

    fn poll_under<F: Future>(
        future: Pin<&mut F>,
        context: &mut Context<'_>,
        ambient: Option<&Cx>,
    ) -> Poll<F::Output> {
        let _ambient = ambient.map(|cx| Cx::set_current(Some(cx.clone())));
        if ambient.is_none() {
            assert!(Cx::current().is_none(), "polling outside every runtime");
        }
        future.poll(context)
    }

    fn ready_report<F>(
        future: Pin<&mut F>,
        context: &mut Context<'_>,
        ambient: Option<&Cx>,
    ) -> ChildRegionCloseReport
    where
        F: Future<Output = Result<ChildRegionCloseReport, ChildRegionError>>,
    {
        match poll_under(future, context, ambient) {
            Poll::Ready(Ok(report)) => report,
            other => panic!("expected a completed bounded close, got {other:?}"),
        }
    }

    fn release_and_drain(
        lab: &mut LabRuntime,
        gate: &ReleaseGate,
        close_state: &Arc<Mutex<RegionCloseState>>,
    ) {
        gate.0.store(true, Ordering::SeqCst);
        let waker = gate.1.lock().take().expect("parked straggler's waker");
        waker.wake();
        lab.run_until_idle();
        assert!(close_state.lock().closed, "the owned straggler drains");
        assert_eq!(lab.state.live_task_count(), 0);
    }

    #[test]
    fn bounded_close_uses_owner_timer_outside_ambient_runtime() {
        for (seed, ambient_start, advance_ambient) in [
            (0x34_C500, None, false),
            (0x34_C501, Some(Time::ZERO), false),
            (0x34_C502, Some(Time::from_secs(10_000)), true),
        ] {
            let start = Time::from_secs(5_000);
            let bound = Duration::from_millis(50);
            let deadline = start + bound;
            let (mut lab, child, straggler, gate) = parked_child(seed, start);
            let owner_timer = child.cx().timer_driver().expect("owner timer");
            let close_state = Arc::clone(&child.close_notify);
            let straggler_id = straggler.task_id();
            // A cleanup deadline must not become a cancellation checkpoint.
            child.cx().set_cancel_reason(CancelReason::shutdown());
            let ambient = ambient_start.map(foreign_context);
            let ambient_cx = ambient.as_ref().map(|(cx, _, _)| cx);
            let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut context = Context::from_waker(&waker);
            let mut closing = Box::pin(child.close_within(bound));

            assert!(poll_under(closing.as_mut(), &mut context, ambient_cx).is_pending());
            assert_eq!(owner_timer.next_deadline(), Some(deadline));
            assert_eq!(owner_timer.pending_count(), 1);
            lab.run_until_idle();
            assert!(!close_state.lock().closed);
            let before_foreign = wakes.0.load(Ordering::SeqCst);
            if let Some((_, clock, driver)) = &ambient {
                assert!(driver.is_empty(), "no timer belongs to the foreign runtime");
                if advance_ambient {
                    clock.advance_to(Time::from_secs(20_000));
                }
                assert_eq!(driver.process_timers(), 0);
                assert_eq!(wakes.0.load(Ordering::SeqCst), before_foreign);
            }
            assert!(poll_under(closing.as_mut(), &mut context, ambient_cx).is_pending());

            lab.advance_time_to(deadline.saturating_sub_nanos(1));
            assert_eq!(owner_timer.process_timers(), 0);
            assert!(poll_under(closing.as_mut(), &mut context, ambient_cx).is_pending());
            let before_expiry = wakes.0.load(Ordering::SeqCst);
            lab.advance_time_to(deadline);
            assert_eq!(owner_timer.process_timers(), 1);
            assert!(wakes.0.load(Ordering::SeqCst) > before_expiry);
            // Expiry asks the owning scheduler for its live-task snapshot.
            assert!(poll_under(closing.as_mut(), &mut context, ambient_cx).is_pending());
            lab.run_until_idle();
            let report = ready_report(closing.as_mut(), &mut context, ambient_cx);
            assert_eq!(report.outcome, ChildRegionCloseOutcome::TimedOut);
            assert_eq!(report.elapsed, bound);
            assert_eq!(report.stragglers, vec![straggler_id]);
            assert!(
                owner_timer.is_empty(),
                "completion disarms before future drop"
            );
            if let Some((_, _, driver)) = &ambient {
                assert!(driver.is_empty());
            }
            release_and_drain(&mut lab, &gate, &close_state);
        }
    }

    #[test]
    fn bounded_close_cleans_timer_when_quiescence_wins() {
        let start = Time::from_secs(5_000);
        let (mut lab, child, _straggler, gate) = parked_child(0x34_C503, start);
        let timer = child.cx().timer_driver().unwrap();
        let close_state = Arc::clone(&child.close_notify);
        let mut context = Context::from_waker(Waker::noop());
        let mut closing = Box::pin(child.close_within(Duration::from_millis(50)));
        assert!(poll_under(closing.as_mut(), &mut context, None).is_pending());
        assert_eq!(timer.pending_count(), 1);
        lab.run_until_idle();
        lab.advance_time_to(start + Duration::from_millis(25));
        release_and_drain(&mut lab, &gate, &close_state);
        let report = ready_report(closing.as_mut(), &mut context, None);
        assert_eq!(report.outcome, ChildRegionCloseOutcome::Quiescent);
        assert_eq!(report.elapsed, Duration::from_millis(25));
        assert!(report.stragglers.is_empty());
        assert!(timer.is_empty(), "quiescence disarms before future drop");
    }

    #[test]
    fn dropping_bounded_close_disarms_timer_but_retains_straggler() {
        let (mut lab, child, _straggler, gate) = parked_child(0x34_C504, Time::from_secs(5_000));
        let timer = child.cx().timer_driver().unwrap();
        let close_state = Arc::clone(&child.close_notify);
        let mut context = Context::from_waker(Waker::noop());
        let mut closing = Box::pin(child.close_within(Duration::from_secs(3_600)));
        assert!(poll_under(closing.as_mut(), &mut context, None).is_pending());
        assert_eq!(timer.pending_count(), 1);
        drop(closing);
        assert!(timer.is_empty());
        lab.run_until_idle();
        assert!(
            !close_state.lock().closed,
            "dropping the wait does not detach the task"
        );
        assert_eq!(lab.state.live_task_count(), 1);
        release_and_drain(&mut lab, &gate, &close_state);
    }

    #[test]
    fn bounded_close_handles_zero_and_saturated_bounds() {
        for (seed, start, bound, expected_elapsed) in [
            (
                0x34_C505,
                Time::from_secs(5_000),
                Duration::ZERO,
                Duration::ZERO,
            ),
            (
                0x34_C506,
                Time::MAX.saturating_sub_nanos(1_000_000),
                Duration::MAX,
                Duration::from_millis(1),
            ),
        ] {
            let (mut lab, child, straggler, gate) = parked_child(seed, start);
            let timer = child.cx().timer_driver().unwrap();
            let close_state = Arc::clone(&child.close_notify);
            let mut context = Context::from_waker(Waker::noop());
            let mut closing = Box::pin(child.close_within(bound));
            assert!(poll_under(closing.as_mut(), &mut context, None).is_pending());
            if bound.is_zero() {
                assert!(timer.is_empty(), "zero bound never arms a timer");
            } else {
                // Start inside the timer wheel's horizon while overflowing
                // the requested duration, so the saturated deadline is exact.
                assert_eq!(timer.next_deadline(), Some(Time::MAX));
                lab.advance_time_to(Time::MAX);
                assert_eq!(timer.process_timers(), 1);
                assert!(poll_under(closing.as_mut(), &mut context, None).is_pending());
            }
            lab.run_until_idle();
            let report = ready_report(closing.as_mut(), &mut context, None);
            assert_eq!(report.outcome, ChildRegionCloseOutcome::TimedOut);
            assert_eq!(report.elapsed, expected_elapsed);
            assert_eq!(report.stragglers, vec![straggler.task_id()]);
            assert!(timer.is_empty());
            release_and_drain(&mut lab, &gate, &close_state);
        }
    }

    #[test]
    fn bounded_close_refuses_denied_time_but_still_requests_cleanup() {
        let (mut lab, mut child, _straggler, gate) =
            parked_child(0x34_C507, Time::from_secs(5_000));
        let timer = child.cx().timer_driver().unwrap();
        let close_state = Arc::clone(&child.close_notify);
        child.cx.runtime_mask = crate::cx::cap::CapMask::none();
        let (ambient, _, foreign_timer) = foreign_context(Time::from_secs(10_000));
        let mut context = Context::from_waker(Waker::noop());
        let mut closing = Box::pin(child.close_within(Duration::from_millis(50)));
        assert!(matches!(
            poll_under(closing.as_mut(), &mut context, Some(&ambient)),
            Poll::Ready(Err(ChildRegionError::RuntimeUnavailable))
        ));
        assert!(timer.is_empty());
        assert!(foreign_timer.is_empty());
        drop(closing);
        lab.run_until_idle();
        release_and_drain(&mut lab, &gate, &close_state);
    }

    #[test]
    fn bounded_close_without_driver_uses_explicit_wall_clock() {
        let (mut lab, mut child, _straggler, gate) =
            parked_child(0x34_C508, Time::from_secs(5_000));
        let owner_timer = child.cx().timer_driver().unwrap();
        let close_state = Arc::clone(&child.close_notify);
        // Preserve the real admitted region and gateway, but model a
        // principal whose authorized context has no timer driver.
        child.cx = Cx::new_with_drivers(
            child.region_id(),
            child.cx().task_id(),
            Budget::INFINITE,
            None,
            None,
            None,
            None,
            None,
        );
        let (ambient, _, foreign_timer) = foreign_context(Time::MAX);
        let mut context = Context::from_waker(Waker::noop());
        let mut closing = Box::pin(child.close_within(Duration::from_secs(3_600)));
        assert!(poll_under(closing.as_mut(), &mut context, Some(&ambient)).is_pending());
        lab.run_until_idle();
        assert!(
            poll_under(closing.as_mut(), &mut context, Some(&ambient)).is_pending(),
            "a saturated foreign clock cannot expire a wall-clock bound"
        );
        assert!(owner_timer.is_empty());
        assert!(foreign_timer.is_empty());
        drop(closing);
        release_and_drain(&mut lab, &gate, &close_state);
    }
}

mod registered_context_tests {
    use super::*;
    use crate::channel::mpsc;
    use crate::cx::{RegisterRegionContextError, RegisteredRegionContext, cap};
    use crate::lab::{LabConfig, LabRuntime};
    use crate::record::region::RegionLimits;
    use crate::record::{ObligationAbortReason, ObligationKind};
    use crate::runtime::JoinError;
    use crate::runtime::obligation_mailbox::ObligationAdmissionError;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::runtime::{RootDrainOutcome, Runtime};
    use crate::sync::Semaphore;
    use crate::sync::semaphore::CheckedAcquireError;

    #[cfg(not(target_arch = "wasm32"))]
    fn bounded(test: impl FnOnce() + Send + 'static) {
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
            let _ = send.send(result);
        });
        let result = receive
            .recv_timeout(Duration::from_secs(45))
            .expect("registered-context native scenario terminates");
        worker.join().unwrap();
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn native_builder(workers: usize, sharded: bool) -> RuntimeBuilder {
        let builder = if workers == 1 {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::new().worker_threads(workers)
        };
        builder.with_sharded_state(sharded)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn native_runtime(workers: usize, sharded: bool) -> Runtime {
        native_builder(workers, sharded).build().unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn drained(runtime: &Runtime) {
        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.pending_spawns, 0);
        assert_eq!(report.pending_obligations, 0);
        assert!(!report.has_pending_obligation_posts);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_registered_context_owns_checked_primitives_and_revokes_clones() {
        bounded(|| {
            for (workers, sharded) in [(1, false), (2, false), (2, true)] {
                let runtime = native_runtime(workers, sharded);
                runtime.block_on(async {
                    let parent = Cx::current().unwrap();
                    let child = parent
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    let semaphore = Semaphore::new(2);
                    assert!(matches!(
                        semaphore.try_acquire_checked(child.cx(), 1),
                        Err(CheckedAcquireError::Admission(
                            ObligationAdmissionError::HolderNotLive
                        ))
                    ));
                    let owner = child.register_context().await.unwrap();
                    let cx = owner.cx();
                    assert_eq!(cx.region_id(), child.region_id());
                    assert_ne!(cx.task_id(), child.cx().task_id());
                    assert_eq!(cx.runtime_mask, child.cx().runtime_mask);
                    assert_eq!(cx.capability_budget(), child.cx().capability_budget());
                    let token = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .unwrap()
                        .expect("registration carries tracked holder authority");
                    assert_eq!(token.holder(), cx.task_id());
                    assert_eq!(token.region(), child.region_id());
                    assert!(token.abort(ObligationAbortReason::Explicit));
                    let permit = semaphore.try_acquire_checked(cx, 1).unwrap();
                    assert_eq!(semaphore.available_permits(), 1);
                    drop(permit);
                    assert_eq!(semaphore.available_permits(), 2);
                    let (send, mut receive) = mpsc::channel(1);
                    send.try_reserve_checked(cx).unwrap().try_send(73_u8).unwrap();
                    assert_eq!(receive.try_recv().unwrap(), 73);
                    let retained = cx.clone();
                    owner.close().await.unwrap();
                    assert!(matches!(
                        semaphore.try_acquire_checked(&retained, 1),
                        Err(CheckedAcquireError::Admission(
                            ObligationAdmissionError::HolderNotLive
                        ))
                    ));
                    assert_eq!(semaphore.available_permits(), 2);
                    child.close().await.unwrap();

                    // The same API preserves compile-time and runtime
                    // restrictions, while generic checked primitives remain
                    // available to the admitted holder.
                    type SpawnOnly = cap::CapSet<true, false, false, false, false>;
                    let mut restricted: Cx<SpawnOnly> = parent.restrict();
                    restricted.runtime_mask = <SpawnOnly as cap::CapSetRuntimeMask>::MASK;
                    let child = restricted
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    let owner: RegisteredRegionContext<'_, SpawnOnly> =
                        child.register_context().await.unwrap();
                    let cx: &Cx<SpawnOnly> = owner.cx();
                    assert_eq!(cx.runtime_mask, restricted.runtime_mask);
                    assert!(!cx.runtime_mask.has(cap::CapMask::IO));
                    drop(semaphore.try_acquire_checked(cx, 1).unwrap());
                    owner.close().await.unwrap();
                    child.close().await.unwrap();
                });
                drained(&runtime);
            }
        });
    }

    /// Every public way to change a copy of a context (`attenuate_*` go
    /// through `attenuate`). A changed copy gets its own handles, and must
    /// still share its task's clock, diagnostics and obligation admission.
    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    const CHANGES: [(&str, fn(&Cx) -> Cx); 5] = [
        ("with_pressure", |cx| {
            cx.clone()
                .with_pressure(Arc::new(crate::types::SystemPressure::new()))
        }),
        ("with_macaroon", |cx| {
            cx.clone().with_macaroon(changed_copy_macaroon())
        }),
        ("with_remote_cap", |cx| {
            cx.clone().with_remote_cap(crate::remote::RemoteCap::new())
        }),
        ("with_evidence_sink", |cx| {
            cx.clone().with_evidence_sink(None)
        }),
        ("attenuate", |cx| {
            cx.attenuate(crate::cx::CaveatPredicate::MaxUses(5))
                .expect("the context carries a macaroon")
        }),
    ];

    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    fn changed_copy_macaroon() -> crate::cx::MacaroonToken {
        let key = crate::security::key::AuthKey::from_seed(7);
        crate::cx::MacaroonToken::mint(&key, "changed-copy", "child-region")
    }

    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    fn register_lease(
        cx: &Cx,
    ) -> Result<Option<crate::runtime::obligation_mailbox::ObligationToken>, ObligationAdmissionError>
    {
        cx.try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
    }

    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    fn thousand_ticks(cx: Cx) -> std::thread::JoinHandle<Vec<u64>> {
        std::thread::spawn(move || {
            (0..1_000)
                .map(|_| match cx.logical_tick() {
                    crate::trace::distributed::LogicalTime::Lamport(time) => time.raw(),
                    other => panic!("the test sets a Lamport clock, got {other:?}"),
                })
                .collect()
        })
    }

    /// Returns the original, its changed copy and a copy that was changed only
    /// after the holder had ended, all of them after their region has closed.
    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    async fn changed_copies_outlive_their_holder(
        change: fn(&Cx) -> Cx,
        used_before: bool,
        row: &str,
    ) -> [Cx; 3] {
        let parent = Cx::current()
            .unwrap()
            .with_macaroon(changed_copy_macaroon());
        let child = parent
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let owner = child.register_context().await.unwrap();
        let original = owner.cx().clone();
        if used_before {
            let token = register_lease(&original).unwrap().unwrap();
            assert!(token.abort(ObligationAbortReason::Explicit));
            original.set_request_id("before");
            let _ = original.logical_tick();
        }
        let copy = change(&original);

        original.set_request_id("from the original");
        assert_eq!(
            copy.request_id().as_deref(),
            Some("from the original"),
            "{row}"
        );
        copy.set_request_id("from the copy");
        assert_eq!(
            original.request_id().as_deref(),
            Some("from the copy"),
            "{row}"
        );

        let first = thousand_ticks(original.clone());
        let second = thousand_ticks(copy.clone());
        let mut times = first.join().unwrap();
        times.extend(second.join().unwrap());
        times.sort_unstable();
        times.dedup();
        assert_eq!(times.len(), 2_000, "{row}: a logical time occurred twice");

        let token = register_lease(&copy)
            .unwrap()
            .expect("a live holder admits through its copies");
        assert!(token.abort(ObligationAbortReason::Explicit));

        owner.close().await.unwrap();
        let late = change(&original);
        let copies = [original, copy, late];
        for cx in &copies {
            let refused = register_lease(cx);
            assert!(
                matches!(refused, Err(ObligationAdmissionError::HolderNotLive)),
                "{row}: {refused:?}"
            );
        }
        child.close().await.unwrap();
        for cx in &copies {
            let refused = register_lease(cx);
            assert!(
                matches!(refused, Err(ObligationAdmissionError::RegionClosed)),
                "{row}: {refused:?}"
            );
        }
        copies
    }

    /// br-asupersync-bi2462.270. The refusal names the outermost reason:
    /// runtime gone, then region closed, then holder ended.
    #[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
    #[test]
    fn native_changed_copies_share_clock_diagnostics_and_revocation() {
        for (name, change) in CHANGES {
            bounded(move || {
                for used_before in [false, true] {
                    for (workers, sharded) in [(1, false), (2, false), (2, true)] {
                        let row = format!(
                            "{name}, used before: {used_before}, workers: {workers}, sharded: {sharded}"
                        );
                        // Two separate Lamport clocks count the same numbers.
                        // The native default, a hybrid clock, would hide that.
                        let runtime = native_builder(workers, sharded)
                            .logical_clock_mode(
                                crate::trace::distributed::LogicalClockMode::Lamport,
                            )
                            .build()
                            .unwrap();
                        let copies = runtime.block_on(changed_copies_outlive_their_holder(
                            change,
                            used_before,
                            &row,
                        ));
                        drained(&runtime);
                        drop(runtime);
                        for cx in &copies {
                            let refused = register_lease(cx);
                            assert!(
                                matches!(
                                    refused,
                                    Err(ObligationAdmissionError::RuntimeUnavailable)
                                ),
                                "{row}: {refused:?}"
                            );
                        }
                    }
                }
            });
        }
    }

    /// The parent never touches its diagnostics before it spawns, so the child
    /// must not depend on them (br-asupersync-bi2462.270).
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_child_knows_the_span_of_an_untouched_parent() {
        bounded(|| {
            for (workers, sharded) in [(1, false), (2, false), (2, true)] {
                let runtime = native_runtime(workers, sharded);
                runtime.block_on(async {
                    let cx = Cx::current().unwrap();
                    let mut parent = cx
                        .spawn(|parent| async move {
                            let mut child = parent
                                .spawn(|child| async move { child.diagnostic_context() })
                                .unwrap();
                            let seen = child.join(&parent).await.unwrap();
                            (seen, parent.diagnostic_context())
                        })
                        .unwrap();
                    let (child, parent) = parent.join(&cx).await.unwrap();
                    assert!(parent.span_id().is_some());
                    assert_eq!(child.parent_span_id(), parent.span_id());
                    assert_ne!(child.span_id(), parent.span_id());
                });
                drained(&runtime);
            }
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn ancestor_cancel_keeps_the_registered_holder_parked_until_release() {
        bounded(|| {
            for (workers, sharded) in [(1, false), (2, false), (2, true)] {
                let runtime = native_runtime(workers, sharded);
                let child = runtime.block_on(async {
                    Cx::current()
                        .unwrap()
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap()
                });
                let owner = runtime.block_on(child.register_context()).unwrap();
                let cx = owner.cx().clone();
                let holder = cx.task_id();
                let semaphore = Semaphore::new(1);
                let permit = semaphore.try_acquire_checked(&cx, 1).unwrap();
                let inspector =
                    runtime.task_inspector(crate::observability::TaskInspectorConfig::default());
                runtime.block_on(async {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while inspector.inspect_task(holder).unwrap().poll_count == 0 {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "holder must actually return Pending before cancellation"
                        );
                        crate::runtime::yield_now().await;
                    }
                });
                let report = runtime.shutdown_drained(Duration::from_millis(20));
                assert_eq!(report.outcome, RootDrainOutcome::TimedOut, "{report:?}");
                assert_eq!(report.live_tasks, 1);
                assert_eq!(report.pending_obligations, 1);
                // The shutdown cancels the root region. The holder lives in a
                // descendant region: it sees `ParentCancelled` and its cause.
                let reason = cx.cancel_reason().unwrap();
                assert_eq!(reason.kind, crate::types::CancelKind::ParentCancelled);
                assert_eq!(reason.root_cause().kind, crate::types::CancelKind::Shutdown);
                let before = inspector.inspect_task(holder).unwrap().poll_count;
                let second = runtime.shutdown_drained(Duration::from_millis(20));
                let after = inspector.inspect_task(holder).unwrap().poll_count;
                assert_eq!(second.outcome, RootDrainOutcome::TimedOut, "{second:?}");
                assert_eq!(second.live_tasks, 1);
                assert_eq!(second.pending_obligations, 1);
                assert!(
                    after.saturating_sub(before) <= 8,
                    "acknowledged holder cancellation must park: {before} -> {after}"
                );
                assert_eq!(semaphore.available_permits(), 0);
                drop(permit);
                drop(owner);
                drop(child);
                drained(&runtime);
                assert_eq!(semaphore.available_permits(), 1);
            }
        });
    }

    fn opened_child(seed: u64) -> (LabRuntime, RegionId, ChildRegion) {
        let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(4096));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let opened = Arc::new(Mutex::new(None));
        let publication = Arc::clone(&opened);
        let (opener, mut joined) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().unwrap();
                let child = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                *publication.lock() = Some(child);
            })
            .unwrap();
        lab.scheduler.lock().schedule(opener, 0);
        lab.run_until_idle();
        assert!(joined.try_join().unwrap().is_some());
        let child = opened.lock().take().expect("real child region admitted");
        assert_eq!(lab.state.live_task_count(), 0);
        (lab, root, child)
    }

    fn register<'a>(lab: &mut LabRuntime, child: &'a ChildRegion) -> RegisteredRegionContext<'a> {
        let mut registration = Box::pin(child.register_context());
        let mut task = Context::from_waker(std::task::Waker::noop());
        assert!(registration.as_mut().poll(&mut task).is_pending());
        lab.run_until_idle();
        match registration.as_mut().poll(&mut task) {
            Poll::Ready(Ok(owner)) => owner,
            other => panic!("holder admission must publish its context: {other:?}"),
        }
    }

    fn close_child(lab: &mut LabRuntime, root: RegionId, child: ChildRegion) {
        let mut closing = Box::pin(child.close());
        let mut task = Context::from_waker(std::task::Waker::noop());
        assert!(closing.as_mut().poll(&mut task).is_pending());
        lab.run_until_idle();
        assert!(matches!(
            closing.as_mut().poll(&mut task),
            Poll::Ready(Ok(()))
        ));
        drop(closing);
        lab.state
            .close_region_command(root, &CancelReason::user("registered context test done"));
        lab.run_until_idle();
        assert_eq!(lab.state.live_task_count(), 0);
        assert_eq!(lab.state.pending_obligation_count(), 0);
        assert!(lab.state.region(root).is_none());
    }

    #[test]
    fn registration_uses_real_task_and_obligation_quotas_and_revokes_before_retirement() {
        let (mut lab, root, child) = opened_child(0x34_C601);
        let region = child.region_id();
        assert!(lab.state.set_region_limits(
            region,
            RegionLimits {
                max_tasks: Some(1),
                max_obligations: Some(1),
                ..RegionLimits::UNLIMITED
            }
        ));
        let owner = register(&mut lab, &child);
        let holder = owner.cx().task_id();
        assert_eq!(lab.state.region(region).unwrap().task_ids(), vec![holder]);
        let mut rejected = Box::pin(child.register_context());
        let mut task = Context::from_waker(std::task::Waker::noop());
        assert!(rejected.as_mut().poll(&mut task).is_pending());
        lab.run_until_idle();
        assert!(matches!(
            rejected.as_mut().poll(&mut task),
            Poll::Ready(Err(RegisterRegionContextError::Task(JoinError::Cancelled(
                _
            ))))
        ));
        drop(rejected);
        assert_eq!(lab.state.region(region).unwrap().task_count(), 1);
        let semaphore = Semaphore::new(1);
        let permit = semaphore.try_acquire_checked(owner.cx(), 1).unwrap();
        let (send, mut receive) = mpsc::channel(1);
        assert!(matches!(
            send.try_reserve_checked(owner.cx()),
            Err(mpsc::CheckedSendError::Admission {
                error: ObligationAdmissionError::LimitReached { limit: 1, live: 1 },
                ..
            })
        ));
        drop(permit);
        send.try_reserve_checked(owner.cx())
            .unwrap()
            .try_send(91_u8)
            .unwrap();
        assert_eq!(receive.try_recv().unwrap(), 91);
        let retained = owner.cx().clone();
        let restricted: Cx<cap::None> = retained.restrict();
        drop(owner);
        assert_eq!(
            lab.state.live_task_count(),
            1,
            "holder has not been polled yet"
        );
        for refused in [
            retained.try_register_obligation_checked(ObligationKind::Lease, holder),
            restricted.try_register_obligation_checked(ObligationKind::Lease, holder),
        ] {
            assert!(matches!(refused, Err(ObligationAdmissionError::HolderNotLive)));
        }
        lab.run_until_idle();
        assert_eq!(lab.state.live_task_count(), 0);
        assert_eq!(lab.state.pending_obligation_count(), 0);
        assert_eq!(lab.state.leak_count(), 0);
        close_child(&mut lab, root, child);
        assert!(lab.run_until_quiescent_with_report().lab_test_passed());
    }

    #[test]
    fn dropping_registration_before_or_after_context_publication_retires_the_holder() {
        for after_publication in [false, true] {
            let (mut lab, root, child) = opened_child(0x34_C602);
            let region = child.region_id();
            let mut registration = Box::pin(child.register_context());
            let mut task = Context::from_waker(std::task::Waker::noop());
            assert!(registration.as_mut().poll(&mut task).is_pending());
            assert_eq!(lab.state.region(region).unwrap().pending_spawn_count(), 1);
            if after_publication {
                lab.run_until_idle();
                assert_eq!(lab.state.live_task_count(), 1);
                let holder = lab.state.region(region).unwrap().task_ids()[0];
                assert!(lab.state.task(holder).unwrap().total_polls > 0);
                // The caller has not polled its admission receiver again: its
                // real Cx remains buffered while the holder is parked.
            }
            drop(registration);
            lab.run_until_idle();
            assert_eq!(lab.state.live_task_count(), 0);
            assert_eq!(lab.state.region(region).unwrap().pending_spawn_count(), 0);
            assert_eq!(lab.state.pending_obligation_count(), 0);
            assert_eq!(lab.state.leak_count(), 0);
            close_child(&mut lab, root, child);
            assert!(lab.run_until_quiescent_with_report().lab_test_passed());
        }
    }

    #[test]
    fn releasing_with_a_live_obligation_preserves_the_existing_leak_policy() {
        let (mut lab, root, child) = opened_child(0x34_C603);
        lab.state
            .set_obligation_leak_response(crate::runtime::config::ObligationLeakResponse::Log);
        let owner = register(&mut lab, &child);
        let token = owner
            .cx()
            .try_register_obligation_checked(ObligationKind::Lease, owner.cx().task_id())
            .unwrap()
            .unwrap();
        drop(owner);
        lab.run_until_idle();
        assert_eq!(lab.state.live_task_count(), 0);
        assert_eq!(
            lab.state.leak_count(),
            1,
            "release must not manufacture a commit or abort"
        );
        assert!(
            !token.commit(),
            "the completion audit already settled this leaked credit"
        );
        lab.run_until_idle();
        assert_eq!(lab.state.leak_count(), 1);
        close_child(&mut lab, root, child);
    }
}

// Native per-child admission integration for asupersync-bi2462.28/.29.
mod resource_limit_tests {
    use super::*;
    use crate::lab::{LabConfig, LabRuntime};
    use crate::record::RegionLimits;

    #[cfg(not(target_arch = "wasm32"))]
    use crate::channel::{mpsc, oneshot};
    #[cfg(not(target_arch = "wasm32"))]
    use crate::runtime::obligation_mailbox::ObligationAdmissionError;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::runtime::{JoinError, RootDrainOutcome, Runtime};
    #[cfg(not(target_arch = "wasm32"))]
    use crate::sync::Semaphore;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::sync::semaphore::CheckedAcquireError;
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(not(target_arch = "wasm32"))]
    fn on_native_shapes(test: impl Fn(&Runtime) + Send + 'static) {
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                for (workers, sharded) in [(1, false), (2, false), (2, true)] {
                    let builder = if workers == 1 {
                        RuntimeBuilder::current_thread()
                    } else {
                        RuntimeBuilder::new().worker_threads(workers)
                    };
                    let runtime = builder.with_sharded_state(sharded).build().unwrap();
                    test(&runtime);
                    let report = runtime.shutdown_drained(Duration::from_secs(5));
                    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                    assert_eq!(report.live_tasks, 0);
                    assert_eq!(report.pending_spawns, 0);
                    assert_eq!(report.pending_obligations, 0);
                    assert!(!report.has_pending_obligation_posts);
                }
            }));
            let _ = send.send(result);
        });
        let result = receive
            .recv_timeout(Duration::from_secs(45))
            .expect("native child-limit scenario terminates");
        worker.join().unwrap();
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_zero_limits_refuse_the_first_task_child_and_checked_obligation() {
        on_native_shapes(|runtime| {
            runtime.block_on(async {
                let parent = Cx::current().unwrap();
                let child = parent
                    .open_child_region_with_limits(
                        ChildRegionSpec::inherit(),
                        RegionLimits {
                            max_tasks: Some(0),
                            max_children: Some(0),
                            ..RegionLimits::UNLIMITED
                        },
                    )
                    .await
                    .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&calls);
                let mut denied = child
                    .cx()
                    .spawn(move |_| {
                        called.fetch_add(1, Ordering::SeqCst);
                        async {}
                    })
                    .unwrap();
                assert!(matches!(
                    denied.join(&parent).await,
                    Err(JoinError::Cancelled(_))
                ));
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    0,
                    "no factory before admission"
                );
                assert!(matches!(
                    child
                        .cx()
                        .open_child_region(ChildRegionSpec::inherit())
                        .await,
                    Err(ChildRegionError::Create(
                        RegionCreateError::ParentAtCapacity {
                            limit: 0,
                            live: 0,
                            ..
                        }
                    ))
                ));
                child.close().await.unwrap();

                let child = parent
                    .open_child_region_with_limits(
                        ChildRegionSpec::inherit(),
                        RegionLimits {
                            max_tasks: Some(1),
                            max_obligations: Some(0),
                            ..RegionLimits::UNLIMITED
                        },
                    )
                    .await
                    .unwrap();
                let owner = child.register_context().await.unwrap();
                let semaphore = Semaphore::new(1);
                assert!(matches!(
                    semaphore.try_acquire_checked(owner.cx(), 1),
                    Err(CheckedAcquireError::Admission(
                        ObligationAdmissionError::LimitReached { limit: 0, live: 0 }
                    ))
                ));
                assert_eq!(
                    semaphore.available_permits(),
                    1,
                    "refusal returns physical capacity"
                );
                owner.close().await.unwrap();
                child.close().await.unwrap();
            });
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_child_limits_reuse_settled_credits_and_leave_nested_defaults_unlimited() {
        on_native_shapes(|runtime| {
            runtime.block_on(async {
                let parent = Cx::current().unwrap();
                let child = parent
                    .open_child_region_with_limits(
                        ChildRegionSpec::inherit(),
                        RegionLimits {
                            max_tasks: Some(1),
                            max_children: Some(1),
                            max_obligations: Some(1),
                            ..RegionLimits::UNLIMITED
                        },
                    )
                    .await
                    .unwrap();
                let owner = child.register_context().await.unwrap();
                let mut denied = child.cx().spawn(|_| async { 99_u8 }).unwrap();
                assert!(matches!(
                    denied.join(&parent).await,
                    Err(JoinError::Cancelled(_))
                ));

                let semaphore = Semaphore::new(1);
                let permit = semaphore.try_acquire_checked(owner.cx(), 1).unwrap();
                let (send, mut receive) = mpsc::channel(1);
                assert!(matches!(
                    send.try_reserve_checked(owner.cx()),
                    Err(mpsc::CheckedSendError::Admission {
                        error: ObligationAdmissionError::LimitReached { limit: 1, live: 1 },
                        ..
                    })
                ));
                drop(permit);
                send.try_reserve_checked(owner.cx())
                    .unwrap()
                    .try_send(73_u8)
                    .unwrap();
                assert_eq!(receive.try_recv().unwrap(), 73);

                let nested = child
                    .cx()
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                assert!(matches!(
                    child
                        .cx()
                        .open_child_region(ChildRegionSpec::inherit())
                        .await,
                    Err(ChildRegionError::Create(
                        RegionCreateError::ParentAtCapacity {
                            limit: 1,
                            live: 1,
                            ..
                        }
                    ))
                ));
                // Limits count direct members. The legacy nested opening does
                // not inherit its parent's task or obligation ceiling.
                let first = nested.register_context().await.unwrap();
                let second = nested.register_context().await.unwrap();
                assert_ne!(first.cx().task_id(), second.cx().task_id());
                let nested_semaphore = Semaphore::new(2);
                let one = nested_semaphore.try_acquire_checked(first.cx(), 1).unwrap();
                let two = nested_semaphore.try_acquire_checked(first.cx(), 1).unwrap();
                drop((one, two));
                second.close().await.unwrap();
                first.close().await.unwrap();
                nested.close().await.unwrap();

                let replacement = child
                    .cx()
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .expect("quiescent child returns the parent's child slot");
                replacement.close().await.unwrap();
                owner.close().await.unwrap();
                let mut replacement = child.cx().spawn(|_| async { 41_u8 }).unwrap();
                assert_eq!(replacement.join(&parent).await.unwrap(), 41);
                child.close().await.unwrap();
            });
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn cancellation_keeps_the_child_task_slot_until_async_cleanup_retires() {
        on_native_shapes(|runtime| {
            runtime.block_on(async {
                let parent = Cx::current().unwrap();
                let child = parent
                    .open_child_region_with_limits(
                        ChildRegionSpec::inherit(),
                        RegionLimits {
                            max_tasks: Some(1),
                            ..RegionLimits::UNLIMITED
                        },
                    )
                    .await
                    .unwrap();
                let (idle_sender, mut idle_receiver) = mpsc::channel::<()>(1);
                let (started, mut start) = oneshot::channel();
                let (cleanup, mut cleaning) = oneshot::channel();
                let (release, mut released) = oneshot::channel();
                let mut body = child
                    .cx()
                    .spawn(move |cx| async move {
                        started.send_blocking(cx.task_id()).unwrap();
                        assert!(matches!(
                            idle_receiver.recv(&cx).await,
                            Err(mpsc::RecvError::Cancelled)
                        ));
                        cleanup.send_blocking(()).unwrap();
                        released.recv_uninterruptible().await.unwrap();
                        19_u8
                    })
                    .unwrap();
                let holder = start.recv(&parent).await.unwrap();
                let inspector =
                    runtime.task_inspector(crate::observability::TaskInspectorConfig::default());
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while inspector.inspect_task(holder).unwrap().poll_count == 0 {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "receive must return Pending"
                    );
                    crate::runtime::yield_now().await;
                }
                body.abort();
                cleaning.recv(&parent).await.unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&calls);
                let mut premature = child
                    .cx()
                    .spawn(move |_| {
                        called.fetch_add(1, Ordering::SeqCst);
                        async {}
                    })
                    .unwrap();
                assert!(matches!(
                    premature.join(&parent).await,
                    Err(JoinError::Cancelled(_))
                ));
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                release.send_blocking(()).unwrap();
                assert_eq!(body.join(&parent).await.unwrap(), 19);
                let mut replacement = child.cx().spawn(|_| async { 23_u8 }).unwrap();
                assert_eq!(replacement.join(&parent).await.unwrap(), 23);
                drop(idle_sender);
                child.close().await.unwrap();
            });
        });
    }

    fn lab_owner(seed: u64) -> (LabRuntime, RegionId, ChildRegion) {
        let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(4096));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let opened = Arc::new(Mutex::new(None));
        let publication = Arc::clone(&opened);
        let (opener, mut joined) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let owner = Cx::current()
                    .unwrap()
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                *publication.lock() = Some(owner);
            })
            .unwrap();
        lab.scheduler.lock().schedule(opener, 0);
        lab.run_until_idle();
        assert!(joined.try_join().unwrap().is_some());
        let owner = opened.lock().take().unwrap();
        (lab, root, owner)
    }

    fn close_in_lab(lab: &mut LabRuntime, child: ChildRegion) {
        let mut close = Box::pin(child.close());
        let mut task = Context::from_waker(std::task::Waker::noop());
        match close.as_mut().poll(&mut task) {
            Poll::Ready(result) => result.unwrap(),
            Poll::Pending => {
                lab.run_until_idle();
                assert!(matches!(
                    close.as_mut().poll(&mut task),
                    Poll::Ready(Ok(()))
                ));
            }
        }
    }

    fn finish_lab(lab: &mut LabRuntime, root: RegionId, owner: ChildRegion) {
        close_in_lab(lab, owner);
        lab.state
            .close_region_command(root, &CancelReason::user("child limits test done"));
        lab.run_until_idle();
        assert_eq!(lab.state.live_task_count(), 0);
        assert_eq!(lab.state.pending_obligation_count(), 0);
        assert_eq!(lab.state.leak_count(), 0);
        assert!(lab.state.regions_is_empty());
        assert!(lab.run_until_quiescent_with_report().lab_test_passed());
    }

    #[test]
    fn lab_child_limits_are_installed_before_the_admission_slot_is_published() {
        let (mut lab, root, owner) = lab_owner(0x34_C701);
        let limits = RegionLimits {
            max_tasks: Some(3),
            max_children: Some(2),
            max_obligations: Some(5),
            max_heap_bytes: Some(4096),
            ..RegionLimits::UNLIMITED
        };
        let mut opening = Box::pin(
            owner
                .cx()
                .open_child_region_with_limits(ChildRegionSpec::inherit(), limits.clone()),
        );
        let mut task = Context::from_waker(std::task::Waker::noop());
        assert!(opening.as_mut().poll(&mut task).is_pending());
        let gateway = owner.cx().spawn_gateway_handle().unwrap();
        let mut commands = Vec::new();
        assert_eq!(
            gateway
                .mailbox()
                .dequeue_region_commands_into(2, &mut commands),
            1
        );
        let RegionCommand::Create(request) = commands.pop().unwrap() else {
            panic!("the public opening enqueues a mint command");
        };
        let (slot, outcome) = lab.state.open_child_region_command(request);
        let region = outcome.as_ref().unwrap().region_id;
        assert!(
            slot.is_pending(),
            "the caller has not received its child yet"
        );
        assert_eq!(lab.state.region(region).unwrap().limits(), limits);
        assert_eq!(lab.state.region(region).unwrap().task_count(), 0);
        assert!(
            gateway.mailbox().region_commands_are_empty(),
            "no delayed quota command"
        );
        slot.publish(outcome);
        let child = match opening.as_mut().poll(&mut task) {
            Poll::Ready(Ok(child)) => child,
            other => panic!("child publication must resolve the opening: {other:?}"),
        };
        drop(opening);
        close_in_lab(&mut lab, child);
        finish_lab(&mut lab, root, owner);
    }

    #[test]
    fn dropped_limited_openings_return_parent_capacity_before_and_after_publication() {
        for published in [false, true] {
            let (mut lab, root, owner) = lab_owner(0x34_C702);
            let parent = owner.region_id();
            let opening = owner.cx().open_child_region_with_limits(
                ChildRegionSpec::inherit(),
                RegionLimits {
                    max_tasks: Some(0),
                    max_children: Some(0),
                    max_obligations: Some(0),
                    ..RegionLimits::UNLIMITED
                },
            );
            let slot = Arc::clone(&opening.pending.as_ref().unwrap().0);
            if published {
                lab.run_until_idle();
                assert!(!slot.is_pending());
                assert_eq!(lab.state.region(parent).unwrap().child_count(), 1);
            }
            drop(opening);
            lab.run_until_idle();
            assert!(slot.take().is_none());
            assert_eq!(lab.state.region(parent).unwrap().child_count(), 0);
            assert_eq!(lab.state.regions_len(), 2, "only the root and owner remain");
            finish_lab(&mut lab, root, owner);
        }
    }

    #[test]
    fn parent_close_refuses_a_queued_limited_opening_without_an_orphan() {
        let (mut lab, root, owner) = lab_owner(0x34_C703);
        let mut opening = Box::pin(owner.cx().open_child_region_with_limits(
            ChildRegionSpec::inherit(),
            RegionLimits {
                max_tasks: Some(1),
                max_obligations: Some(1),
                ..RegionLimits::UNLIMITED
            },
        ));
        lab.state.close_region_command(
            owner.region_id(),
            &CancelReason::user("parent closes before child admission"),
        );
        lab.run_until_idle();
        let mut task = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            opening.as_mut().poll(&mut task),
            Poll::Ready(Err(ChildRegionError::Create(
                RegionCreateError::ParentClosed { .. } | RegionCreateError::ParentNotFound(_)
            )))
        ));
        drop(opening);
        assert_eq!(lab.state.regions_len(), 1, "the closed parent minted no child");
        finish_lab(&mut lab, root, owner);
    }

    #[test]
    fn principal_cx_observes_direct_cancel_close_within_and_parent_cancel() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime builds");
        runtime.block_on(async {
            let root_cx = Cx::current().expect("root task context");

            // 1. Direct ChildRegion::cancel wakes an observer on child.cx()
            //    without cancelling the parent task.
            let direct = root_cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("mint direct child");
            let direct_cx = direct.cx().clone();
            let direct_parked = Arc::new(AtomicBool::new(false));
            let direct_parked_flag = Arc::clone(&direct_parked);
            let mut direct_waiter = root_cx
                .spawn(move |_task_cx| async move {
                    let mut cancelled = std::pin::pin!(direct_cx.cancelled());
                    std::future::poll_fn(|cx| {
                        let res = cancelled.as_mut().poll(cx);
                        if res.is_pending() {
                            direct_parked_flag.store(true, Ordering::Release);
                        }
                        res
                    })
                    .await;
                    direct_cx.cancel_reason()
                })
                .expect("spawn direct observer");
            while !direct_parked.load(Ordering::Acquire) {
                crate::runtime::yield_now().await;
            }
            let direct_reason = CancelReason::user("direct child cancel");
            direct.cancel(direct_reason.clone()).unwrap();
            let observed = crate::time::timeout(
                root_cx.now(),
                Duration::from_secs(3),
                direct_waiter.join(&root_cx),
            )
            .await
            .expect("direct cancel wakes principal observer")
            .expect("observer completes");
            assert_eq!(observed, Some(direct_reason));
            assert!(!root_cx.is_cancel_requested());
            direct.close().await.unwrap();

            // 2. ChildRegion::close_within marks child.cx() cancelled and wakes
            //    a parked observer even while a descendant straggler keeps the
            //    region open past the close_within bound.
            let closing = root_cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("mint closing child");
            let closing_cx = closing.cx().clone();
            let release_straggler = Arc::new(AtomicBool::new(false));
            let release_flag = Arc::clone(&release_straggler);
            let _straggler = closing
                .cx()
                .spawn(move |_task_cx| async move {
                    while !release_flag.load(Ordering::Acquire) {
                        crate::runtime::yield_now().await;
                    }
                })
                .expect("spawn straggler");
            let closing_parked = Arc::new(AtomicBool::new(false));
            let closing_parked_flag = Arc::clone(&closing_parked);
            let mut closing_waiter = root_cx
                .spawn(move |_task_cx| async move {
                    let mut cancelled = std::pin::pin!(closing_cx.cancelled());
                    std::future::poll_fn(|cx| {
                        let res = cancelled.as_mut().poll(cx);
                        if res.is_pending() {
                            closing_parked_flag.store(true, Ordering::Release);
                        }
                        res
                    })
                    .await;
                    closing_cx.is_cancel_requested()
                })
                .expect("spawn close observer");
            while !closing_parked.load(Ordering::Acquire) {
                crate::runtime::yield_now().await;
            }
            let report = closing.close_within(Duration::from_millis(20)).await.unwrap();
            assert_eq!(report.outcome, ChildRegionCloseOutcome::TimedOut);
            let saw_cancel = crate::time::timeout(
                root_cx.now(),
                Duration::from_secs(3),
                closing_waiter.join(&root_cx),
            )
            .await
            .expect("close_within wakes principal observer")
            .expect("close observer completes");
            assert!(saw_cancel);
            release_straggler.store(true, Ordering::Release);

            // 3. Ancestor region cancel propagates ParentCancelled to a nested
            //    ChildRegion::cx() and wakes its observer.
            let parent = root_cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("mint parent child");
            let grandchild = parent
                .cx()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("mint grandchild");
            let grandchild_cx = grandchild.cx().clone();
            let gc_parked = Arc::new(AtomicBool::new(false));
            let gc_parked_flag = Arc::clone(&gc_parked);
            let mut gc_waiter = root_cx
                .spawn(move |_task_cx| async move {
                    let mut cancelled = std::pin::pin!(grandchild_cx.cancelled());
                    std::future::poll_fn(|cx| {
                        let res = cancelled.as_mut().poll(cx);
                        if res.is_pending() {
                            gc_parked_flag.store(true, Ordering::Release);
                        }
                        res
                    })
                    .await;
                    grandchild_cx.cancel_reason().map(|r| r.kind)
                })
                .expect("spawn grandchild observer");
            while !gc_parked.load(Ordering::Acquire) {
                crate::runtime::yield_now().await;
            }
            parent
                .cancel(CancelReason::user("parent subtree cancel"))
                .unwrap();
            let gc_kind = crate::time::timeout(
                root_cx.now(),
                Duration::from_secs(3),
                gc_waiter.join(&root_cx),
            )
            .await
            .expect("parent cancel wakes grandchild principal observer")
            .expect("grandchild observer completes");
            assert_eq!(gc_kind, Some(crate::types::CancelKind::ParentCancelled));
            assert!(!root_cx.is_cancel_requested());
            grandchild.close().await.unwrap();
            parent.close().await.unwrap();
        });
        assert_eq!(
            runtime.drain_root_region(Duration::from_secs(5)),
            crate::runtime::RootDrainOutcome::Quiescent
        );
    }
}
