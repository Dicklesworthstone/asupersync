//! The core half of the `process` gate check: a downstream crate that uses core API only.
//!
//! It must compile in all three dependency graphs the fixture builds: the bare legacy selection, the explicit slim
//! runtime profile, and the slim profile with `process` restored. It never names `asupersync::process`; its sibling,
//! `src/bin/process_consumer.rs`, is the half that needs the module.
//!
//! Its tests are the repository's own native tests that need only what the slim profile keeps of the public API: neither
//! `Runtime::diagnostics` nor a constructor of `test-internals`. Without `services` they run on locks, queues and an
//! epoch collector that replace parking_lot and crossbeam. `cargo test -p asupersync` never reaches those: its
//! dev-dependency asupersync-conformance turns `full-runtime` on.

/// A budget from the core API; no host module is involved.
#[must_use]
pub fn core_budget() -> asupersync::Budget {
    asupersync::Budget::INFINITE
}

/// A runtime builder; still core, still no `process`.
#[must_use]
pub fn core_runtime_builder() -> asupersync::runtime::RuntimeBuilder {
    asupersync::runtime::RuntimeBuilder::new()
}

/// Otherwise the tests below would be green without ever having run on the locks of the selected graph.
#[cfg(test)]
#[test]
fn the_locks_are_those_of_the_selected_graph() {
    let lock = std::any::type_name::<asupersync::sync::pl::RwLock<u8>>();
    assert_eq!(
        lock.contains("std_impl"),
        !cfg!(feature = "services"),
        "{lock}"
    );
}

#[cfg(test)]
#[path = "../../../blocking_pool_managed_resize.rs"]
mod blocking_pool_managed_resize;
#[cfg(test)]
#[path = "../../../blocking_priority_scheduling.rs"]
mod blocking_priority_scheduling;
#[cfg(test)]
#[path = "../../../channel_watch_wait_for.rs"]
mod channel_watch_wait_for;
#[cfg(test)]
#[path = "../../../commutativity_bug.rs"]
mod commutativity_bug;
#[cfg(test)]
#[path = "../../../deadline_monitor_native_e2e.rs"]
mod deadline_monitor_native_e2e;
#[cfg(test)]
#[path = "../../../e2e_reactor_optin.rs"]
mod e2e_reactor_optin;
#[cfg(test)]
#[path = "../../../e2e_sched_perf_invariants.rs"]
mod e2e_sched_perf_invariants;
#[cfg(test)]
#[path = "../../../hedge_factory_native.rs"]
mod hedge_factory_native;
#[cfg(test)]
#[path = "../../../io_buf_read_ext.rs"]
mod io_buf_read_ext;
#[cfg(test)]
#[path = "../../../io_driver_concurrency.rs"]
mod io_driver_concurrency;
#[cfg(test)]
#[path = "../../../join_handle_drop_test.rs"]
mod join_handle_drop_test;
#[cfg(test)]
#[path = "../../../join_set_quorum_native.rs"]
mod join_set_quorum_native;
#[cfg(test)]
#[path = "../../../native_policy_region.rs"]
mod native_policy_region;
#[cfg(test)]
#[path = "../../../nested_block_on_timer_repro.rs"]
mod nested_block_on_timer_repro;
#[cfg(test)]
#[path = "../../../net_tcp_readiness.rs"]
mod net_tcp_readiness;
#[cfg(test)]
#[path = "../../../notify_bug.rs"]
mod notify_bug;
#[cfg(test)]
#[path = "../../../notify_lost_baton.rs"]
mod notify_lost_baton;
#[cfg(test)]
#[path = "../../../notify_order_test.rs"]
mod notify_order_test;
#[cfg(test)]
#[path = "../../../notify_spurious_wakeup.rs"]
mod notify_spurious_wakeup;
#[cfg(test)]
#[path = "../../../once_cell_set_bug.rs"]
mod once_cell_set_bug;
#[cfg(test)]
#[path = "../../../runtime_resource_sampler.rs"]
mod runtime_resource_sampler;
#[cfg(test)]
#[path = "../../../scope_timeout_e2e.rs"]
mod scope_timeout_e2e;
#[cfg(test)]
#[path = "../../../soft_blocking_cancellation_native.rs"]
mod soft_blocking_cancellation_native;
#[cfg(test)]
#[path = "../../../task_local.rs"]
mod task_local;
#[cfg(test)]
#[path = "../../../tcp_socket_options.rs"]
mod tcp_socket_options;
#[cfg(test)]
#[path = "../../../ucr01_runtime_host_hooks_worker_pump.rs"]
mod ucr01_runtime_host_hooks_worker_pump;
