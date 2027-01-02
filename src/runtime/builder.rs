//! Runtime builder, handles, and configuration.
//!
//! This module provides [`RuntimeBuilder`] for constructing an Asupersync runtime
//! with customizable threading, scheduling, and deadline monitoring. The builder
//! follows a move-based fluent pattern where each method consumes `self` and
//! returns `Self`, enabling natural chaining.
//!
//! # Quick Start
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//!
//! // Minimal — uses all defaults (4 worker threads, 128 poll budget, etc.)
//! let runtime = RuntimeBuilder::new().build()?;
//!
//! runtime.block_on(async {
//!     println!("Hello from asupersync!");
//! });
//! ```
//!
//! # Common Configurations
//!
//! ## High-Throughput Server
//!
//! ```ignore
//! let runtime = RuntimeBuilder::high_throughput()
//!     .blocking_threads(4, 256)
//!     .build()?;
//! ```
//!
//! ## Low-Latency Application
//!
//! ```ignore
//! let runtime = RuntimeBuilder::low_latency()
//!     .worker_threads(2)
//!     .build()?;
//! ```
//!
//! ## Single-Threaded (Phase 0 / Testing)
//!
//! ```ignore
//! let runtime = RuntimeBuilder::current_thread().build()?;
//! ```
//!
//! ## Browser/WASM Status
//!
//! Browser-safe profiles can validate semantic-core closure on `wasm32`, and
//! this module now exposes a preview public browser bootstrap path through
//! [`RuntimeBuilder::browser`]. The preview surface is dispatcher-backed and
//! truthful about the current execution ladder: supported hosts receive a
//! browser runtime handle, while unsupported hosts fail closed with structured
//! diagnostics instead of pretending native-thread parity already exists.
//! Runtime startup still routes through an explicit `RuntimeHostServices`
//! seam, and the native std-thread host implementation remains the only
//! shipped full runtime host. Browser-facing guidance should continue to rely
//! on the repository-maintained Rust/WASM fixture and the shipped JS/TS Browser
//! Edition packages when broad end-user parity is required.
//!
//! ## With Deadline Monitoring
//!
//! ```ignore
//! use std::time::Duration;
//!
//! let runtime = RuntimeBuilder::new()
//!     .deadline_monitoring(|m| {
//!         m.enabled(true)
//!          .check_interval(Duration::from_secs(1))
//!          .warning_threshold_fraction(0.2)
//!          .checkpoint_timeout(Duration::from_secs(30))
//!     })
//!     .build()?;
//! ```
//!
//! ## With Environment Variable Overrides
//!
//! The builder supports 12-factor app style environment variable configuration.
//! Environment variables override defaults but are themselves overridden by
//! programmatic settings applied after the call:
//!
//! ```ignore
//! // ASUPERSYNC_WORKER_THREADS=8 in environment
//! let runtime = RuntimeBuilder::new()
//!     .with_env_overrides()?     // reads env vars
//!     .steal_batch_size(32)      // programmatic override (highest priority)
//!     .build()?;
//!
//! assert_eq!(runtime.config().worker_threads, 8);  // from env
//! assert_eq!(runtime.config().steal_batch_size, 32); // from code
//! ```
//!
//! See [`env_config`](super::env_config) for the full list of supported variables.
//!
//! ## With TOML or Versioned JSON Config (requires `config-file` feature)
//!
//! ```ignore
//! let runtime = RuntimeBuilder::from_toml("config/runtime.toml")?
//!     .with_env_overrides()?   // env vars override file values
//!     .worker_threads(4)       // programmatic override (highest priority)
//!     .build()?;
//!
//! let runtime = RuntimeBuilder::from_json("config/runtime.json")?
//!     .with_env_overrides()?
//!     .worker_threads(4)
//!     .build()?;
//! ```
//!
//! # Configuration Precedence
//!
//! When several sources set the same field, the one applied last wins, so order the calls:
//!
//! 1. **Config file** — `from_toml`/`from_json` start the builder from the shared typed layer
//! 2. **Environment** — `with_env_overrides()` replaces what was set before it, presets included
//! 3. **Programmatic** — `builder.worker_threads(4)` after it, as in the example above
//! 4. **Defaults** — `RuntimeConfig::default()` fills every field nothing set, except that the builder adds an on-demand blocking pool
//!
//! # Configuration Reference
//!
//! | Method | Default | Description |
//! |--------|---------|-------------|
//! | [`worker_threads`](RuntimeBuilder::worker_threads) | 4 (host-independent default) | Number of async worker threads |
//! | [`thread_stack_size`](RuntimeBuilder::thread_stack_size) | 2 MiB | Stack size per worker |
//! | [`thread_name_prefix`](RuntimeBuilder::thread_name_prefix) | `"asupersync-worker"` | Thread name prefix |
//! | [`global_queue_limit`](RuntimeBuilder::global_queue_limit) | 0 (unbounded) | Global queue depth |
//! | [`steal_batch_size`](RuntimeBuilder::steal_batch_size) | 16 | Work-stealing batch size |
//! | [`adaptive_ready_batch`](RuntimeBuilder::adaptive_ready_batch) | disabled | Observe-first adaptive ready-lane batch sizing |
//! | [`blocking_threads`](RuntimeBuilder::blocking_threads) | 0, 512 (threads start on demand; 0, 0 on wasm32) | Blocking pool min/max; `0, 0` runs blocking work inline |
//! | [`enable_parking`](RuntimeBuilder::enable_parking) | true | Park idle workers |
//! | [`poll_budget`](RuntimeBuilder::poll_budget) | 128 | Self-woken `block_on` root polls before a backoff sleep |
//! | [`capacity_hints`](RuntimeBuilder::capacity_hints) | auto from `worker_threads` | Initial task/region/obligation table sizing |
//! | [`expected_concurrent_tasks`](RuntimeBuilder::expected_concurrent_tasks) | unset | Burst-tolerant task-capacity shortcut with 50% headroom |
//! | [`browser_ready_handoff_limit`](RuntimeBuilder::browser_ready_handoff_limit) | 0 (disabled) | Max ready dispatch burst before host-turn handoff |
//! | [`browser_worker_offload`](RuntimeBuilder::browser_worker_offload) | disabled | Browser worker offload policy contract |
//! | [`cancel_lane_max_streak`](RuntimeBuilder::cancel_lane_max_streak) | 16 | Max consecutive cancel dispatches |
//! | [`enable_adaptive_cancel_streak`](RuntimeBuilder::enable_adaptive_cancel_streak) | false | Enable regret-bounded adaptive cancel streak |
//! | [`adaptive_cancel_streak_epoch_steps`](RuntimeBuilder::adaptive_cancel_streak_epoch_steps) | 128 | Dispatches per adaptive epoch |
//! | [`root_region_limits`](RuntimeBuilder::root_region_limits) | None | Admission limits for the root region |
//! | [`observability`](RuntimeBuilder::observability) | None | Attach structured logging collectors |
//! | [`scheduler_evidence_sink`](RuntimeBuilder::scheduler_evidence_sink) | None | Record the governor's scheduling decisions |
//!
//! # Error Handling
//!
//! The `build()` method returns `Result<Runtime, Error>`. Configuration values
//! are normalized (e.g., `worker_threads = 0` becomes 1) rather than rejected,
//! so `build()` rarely fails in practice:
//!
//! ```ignore
//! match RuntimeBuilder::new().build() {
//!     Ok(runtime) => { /* ready */ }
//!     Err(e) => eprintln!("runtime build failed: {e}"),
//! }
//! ```
//!
//! Environment variable and config file errors are returned eagerly:
//!
//! ```ignore
//! // Returns Err immediately if ASUPERSYNC_WORKER_THREADS contains "abc"
//! let builder = RuntimeBuilder::new().with_env_overrides()?;
//! ```

use crate::error::Error;
use crate::observability::ObservabilityConfig;
#[cfg(feature = "full-runtime")]
use crate::observability::diagnostics::Diagnostics;
use crate::observability::metrics::MetricsProvider;
use crate::observability::task_inspector::{
    InspectorProfile, RUNTIME_INSPECTOR_SNAPSHOT_SCHEMA_V1, RuntimeInspectorSnapshot,
    RuntimeStateSource, SchedulerSnapshot, TaskInspector, TaskInspectorConfig,
};
use crate::record::RegionLimits;
use crate::runtime::RuntimeState;
use crate::runtime::SpawnError;
use crate::runtime::blocking_pool::{BlockingAdmissionPolicy, BlockingQueuePolicy};
use crate::runtime::config::{
    AdaptiveReadyBatchConfig, RuntimeCapacityHints, RuntimeConfig, RuntimeStorageBounds,
    SchedulerPlacementMode, WorkerCohortMapping,
};
#[cfg(feature = "native-runtime")]
use crate::runtime::deadline_monitor::DeadlineTaskSnapshot;
use crate::runtime::deadline_monitor::{
    AdaptiveDeadlineConfig, DeadlineWarning, MonitorConfig, default_warning_handler,
};
use crate::runtime::io_driver::IoDriverHandle;
use crate::runtime::reactor::{IoReactorCapabilitySnapshot, IoUringCapabilityPolicy, Reactor};
use crate::runtime::resource_monitor::{DegradationEngine, ResourceMonitor};
use crate::runtime::scheduler::three_lane::{
    AdaptiveBatchSizingProfile, PreemptionFairnessCertificate, SchedulerConstructionHandles,
};
use crate::runtime::scheduler::{ThreeLaneScheduler, ThreeLaneWorker};
use crate::sync::pl::{Condvar, Mutex, MutexGuard};
#[cfg(target_arch = "wasm32")]
use crate::time::HostInstant as Instant;
use crate::time::TimerDriverHandle;
use crate::trace::distributed::LogicalClockMode;
use crate::types::{Budget, CancelAttributionConfig, Time};
use crate::util::EntropySource;
#[cfg(target_arch = "wasm32")]
use js_sys::{Reflect, global};
use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
#[cfg(feature = "full-runtime")]
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsValue;

#[cfg(feature = "full-runtime")]
use crate::types::{
    WasmAbiOutcomeEnvelope, WasmAbiVersion, WasmAbortPropagationMode, WasmDispatchError,
    WasmDispatcherDiagnostics, WasmExportDispatcher, WasmHandleRef, WasmScopeEnterBuilder,
};

#[cfg(not(target_arch = "wasm32"))]
#[path = "builder/background_io.rs"]
mod background_io;

// ---------------------------------------------------------------------------
// Thread-local RuntimeHandle (issue #21)
// ---------------------------------------------------------------------------
//
// When `Runtime::block_on` enters the poll loop, it installs a thread-local
// `RuntimeHandle` so that futures running inside `block_on` can discover the
// runtime and spawn tasks onto the real scheduler via
// `Runtime::current_handle()`.

thread_local! {
    static CURRENT_RUNTIME_HANDLE: RefCell<Option<RuntimeHandle>> = const { RefCell::new(None) };
}

/// RAII guard that installs (and restores) a thread-local [`RuntimeHandle`].
struct ScopedRuntimeHandle {
    prev: Option<RuntimeHandle>,
}

impl ScopedRuntimeHandle {
    fn new(handle: RuntimeHandle) -> Self {
        let prev = CURRENT_RUNTIME_HANDLE.with(|cell| cell.replace(Some(handle)));
        Self { prev }
    }
}

impl Drop for ScopedRuntimeHandle {
    fn drop(&mut self) {
        let prev = self.prev.take();
        let _ = CURRENT_RUNTIME_HANDLE.try_with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

/// Identifies which host-services profile owns runtime worker execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeHostServicesKind {
    /// Standard OS worker threads managed by the runtime.
    NativeStdThread,
    /// Native host with no scheduler or monitoring thread of its own: the
    /// embedding caller drives the single worker through [`Runtime::pump`],
    /// [`NativeLocalHost::pump`], [`Runtime::block_on`], or root drain.
    NativeCallerDriven,
    /// Browser/WASM single-worker profile driven by [`BrowserWorkerPump`].
    BrowserMicrotask,
}

/// Defines which side owns execution of the runtime's scheduler worker(s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeWorkerOwnership {
    /// The runtime spawns and owns OS worker threads.
    RuntimeManagedThreads,
    /// The embedding host owns every scheduling turn on the single worker;
    /// the runtime starts zero scheduler or monitoring threads.
    HostCallerDriven,
    /// [`BrowserWorkerPump`] owns the single worker and drains bounded batches.
    BrowserMicrotaskPump,
}

impl RuntimeHostServicesKind {
    /// Stable lowercase identifier for diagnostics and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeStdThread => "native-std-thread",
            Self::NativeCallerDriven => "native-caller-driven",
            Self::BrowserMicrotask => "browser-microtask",
        }
    }

    /// Returns which side owns worker execution for this host-services profile.
    #[must_use]
    pub const fn worker_ownership(self) -> RuntimeWorkerOwnership {
        match self {
            Self::NativeStdThread => RuntimeWorkerOwnership::RuntimeManagedThreads,
            Self::NativeCallerDriven => RuntimeWorkerOwnership::HostCallerDriven,
            Self::BrowserMicrotask => RuntimeWorkerOwnership::BrowserMicrotaskPump,
        }
    }

    /// Whether this profile spawns runtime-managed background worker threads.
    #[must_use]
    pub const fn starts_background_worker_threads(self) -> bool {
        matches!(self, Self::NativeStdThread)
    }

    /// Whether runtimes built with this profile accept bounded native host
    /// turns via [`Runtime::pump`], [`Runtime::pump_step`], and
    /// [`Runtime::native_host`].
    #[must_use]
    pub const fn supports_native_pump(self) -> bool {
        matches!(self, Self::NativeCallerDriven)
    }
}

#[allow(dead_code)] // Used on wasm32 target
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BrowserHostServicesContract {
    required_capabilities: &'static [&'static str],
}

#[allow(dead_code)] // Used on wasm32 target
impl BrowserHostServicesContract {
    const V1: Self = Self {
        required_capabilities: &[
            "host-turn wakeups",
            "worker bootstrap hooks",
            "timer/deadline driving",
            "lane-health callbacks",
        ],
    };

    fn diagnostic_requirements(self) -> &'static str {
        if self
            .required_capabilities
            .contains(&"lane-health callbacks")
        {
            "host-turn wakeups, worker bootstrap hooks, timer/deadline driving, and lane-health callbacks for threadless startup"
        } else {
            "browser host-services contract requirements"
        }
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct DeadlineMonitorHostService {
    shutdown: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl DeadlineMonitorHostService {
    const fn disabled() -> Self {
        Self {
            shutdown: None,
            thread: None,
        }
    }
}

/// Wait for either the next deadline-monitor scan interval or shutdown.
///
/// Returns `true` only when the full interval elapsed and the caller should
/// perform a scan. A shutdown signal or sender disconnect terminates the loop.
#[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
fn wait_for_deadline_monitor_tick(
    shutdown: &std::sync::mpsc::Receiver<()>,
    check_interval: Duration,
) -> bool {
    match shutdown.recv_timeout(check_interval) {
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => true,
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => false,
    }
}

#[allow(private_interfaces)]
mod sealed_host_services {
    use super::{
        BrowserHostServicesContract, DeadlineMonitorHostService, RuntimeConfig, RuntimeInner,
        RuntimeState, ThreeLaneWorker,
    };
    use std::io;
    use std::sync::Arc;

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub trait RuntimeHostServicesInternal: Send + Sync {
        fn browser_contract(&self) -> BrowserHostServicesContract {
            BrowserHostServicesContract::V1
        }

        fn spawn_workers(
            &self,
            runtime: &Arc<RuntimeInner>,
            workers: Vec<ThreeLaneWorker>,
        ) -> io::Result<Vec<std::thread::JoinHandle<()>>>;

        /// E1.2 subsystem 3d (E1.1 row B01): `dispatch_task_table` is the
        /// scheduler's external shard-A table when the runtime dispatches
        /// against one; the monitor must snapshot deadlines from the table the
        /// workers actually run, in addition to the embedded table.
        fn start_deadline_monitor(
            &self,
            config: &RuntimeConfig,
            state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
            dispatch_task_table: Option<
                Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>,
            >,
        ) -> DeadlineMonitorHostService;
    }
}

/// Stable public host-services contract governing worker ownership and
/// startup topology for [`RuntimeBuilder::host_services`].
///
/// The three built-in implementations express the runtime's explicit ownership
/// boundary:
/// - [`NativeThreadHostServices`]: the runtime owns OS worker threads and
///   optional background monitors (`RuntimeWorkerOwnership::RuntimeManagedThreads`).
/// - [`CallerDrivenHostServices`] (native targets): the embedding host owns
///   all execution turns of the single worker (`RuntimeWorkerOwnership::HostCallerDriven`).
///   The host injects virtual or wall clocks via [`RuntimeBuilder::with_timer_driver`],
///   custom or platform I/O completion/readiness via [`RuntimeBuilder::with_reactor`]
///   or [`RuntimeBuilder::with_io_driver`], and wake notification latches via
///   [`Runtime::set_wake_notifier`], then advances work explicitly through
///   [`Runtime::pump`], [`Runtime::pump_step`], or [`NativeLocalHost`].
/// - [`BrowserHostServices`]: [`BrowserWorkerPump`] owns the single worker for
///   bounded microtask turns (`RuntimeWorkerOwnership::BrowserMicrotaskPump`).
///
/// This trait is sealed so internal worker bootstrap types can evolve without
/// breaking downstream embedders.
#[allow(private_bounds)]
pub trait RuntimeHostServices:
    sealed_host_services::RuntimeHostServicesInternal + Send + Sync
{
    /// Returns the host-services profile kind.
    fn kind(&self) -> RuntimeHostServicesKind;

    /// Returns which side owns worker execution under this profile.
    fn worker_ownership(&self) -> RuntimeWorkerOwnership {
        self.kind().worker_ownership()
    }

    /// Returns `true` if this profile spawns runtime-managed worker threads.
    fn starts_background_worker_threads(&self) -> bool {
        self.kind().starts_background_worker_threads()
    }

    /// Returns `true` if runtimes constructed with this profile support
    /// [`Runtime::pump`], [`Runtime::pump_step`], and [`Runtime::native_host`].
    fn supports_native_pump(&self) -> bool {
        self.kind().supports_native_pump()
    }

    /// Returns the browser worker pump if this profile is browser-driven.
    fn browser_pump(&self) -> Option<Arc<BrowserWorkerPump>> {
        None
    }
}

/// Standard OS-thread host services: the runtime spawns and manages worker
/// threads and optional deadline monitoring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NativeThreadHostServices;

impl NativeThreadHostServices {
    /// Creates the default OS-thread host services implementation.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    // Match the blocking pool's hook policy: a callback panic must not retire
    // the worker before task dispatch or interrupt its normal shutdown.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn run_thread_hook(callback: &(dyn Fn() + Send + Sync)) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback))
            && let Err(secondary) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
        {
            // A destructor can panic with another destructor-panicking payload.
            // Drop ordinary payloads normally; never recursively drop this one.
            std::mem::forget(secondary);
        }
    }

    #[cfg(feature = "native-runtime")]
    fn spawn_worker_threads(
        runtime: &Arc<RuntimeInner>,
        workers: Vec<ThreeLaneWorker>,
    ) -> io::Result<Vec<std::thread::JoinHandle<()>>> {
        let mut worker_threads: Vec<std::thread::JoinHandle<()>> = Vec::new();
        if runtime.config.worker_threads == 0 {
            return Ok(worker_threads);
        }

        for worker in workers {
            let name = {
                let id = worker.id;
                format!("{}-{id}", runtime.config.thread_name_prefix)
            };
            let weak_runtime = Arc::downgrade(runtime);
            let runtime_handle = RuntimeHandle::weak(weak_runtime);
            let on_start = runtime.config.on_thread_start.clone();
            let on_stop = runtime.config.on_thread_stop.clone();
            // GH#58: a current-thread runtime's worker is loaned to
            // `Runtime::block_on` callers; the thread parks while it is out.
            let current_thread_driver = runtime.current_thread_driver.get().map(Arc::clone);
            let mut builder = std::thread::Builder::new().name(name);
            if runtime.config.thread_stack_size > 0 {
                builder = builder.stack_size(runtime.config.thread_stack_size);
            }
            let handle = builder
                .spawn(move || {
                    let _guard = ScopedRuntimeHandle::new(runtime_handle);
                    match current_thread_driver {
                        Some(driver) => driver.run_background(worker, || {
                            if let Some(callback) = on_start.as_ref() {
                                Self::run_thread_hook(callback.as_ref());
                            }
                        }),
                        None => {
                            if let Some(callback) = on_start.as_ref() {
                                Self::run_thread_hook(callback.as_ref());
                            }
                            let mut worker = worker;
                            worker.run_worker_thread();
                        }
                    }
                    if let Some(callback) = on_stop.as_ref() {
                        Self::run_thread_hook(callback.as_ref());
                    }
                })
                .map_err(|e| {
                    // Signal already-running workers to exit their run loops,
                    // then join them so they don't leak.
                    runtime.scheduler.shutdown();
                    while let Some(handle) = worker_threads.pop() {
                        let _ = handle.join();
                    }
                    io::Error::other(format!("failed to spawn worker thread: {e}"))
                })?;
            worker_threads.push(handle);
        }

        Ok(worker_threads)
    }

    #[cfg(not(feature = "native-runtime"))]
    fn spawn_worker_threads(
        _runtime: &Arc<RuntimeInner>,
        _workers: Vec<ThreeLaneWorker>,
    ) -> io::Result<Vec<std::thread::JoinHandle<()>>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native OS worker threads are unavailable without feature `native-runtime`; use RuntimeBuilder::host_supplied()",
        ))
    }

    #[cfg(not(feature = "native-runtime"))]
    fn start_deadline_monitor(
        _config: &RuntimeConfig,
        _state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
        _dispatch_task_table: Option<Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>>,
    ) -> DeadlineMonitorHostService {
        DeadlineMonitorHostService::disabled()
    }

    #[cfg(feature = "native-runtime")]
    fn start_deadline_monitor(
        config: &RuntimeConfig,
        state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
        dispatch_task_table: Option<Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>>,
    ) -> DeadlineMonitorHostService {
        use crate::runtime::deadline_monitor::{DeadlineCompletionQueue, DeadlineMonitor};

        let monitor_config = match config.deadline_monitor {
            Some(ref mc) if mc.enabled => mc,
            _ => return DeadlineMonitorHostService::disabled(),
        };

        let (dm_shutdown, dm_shutdown_rx) = std::sync::mpsc::channel();
        let dm_state = Arc::clone(state);
        let check_interval = monitor_config.check_interval;
        let mut monitor = DeadlineMonitor::new(monitor_config.clone());
        let completions = Arc::new(DeadlineCompletionQueue::new());
        monitor.attach_native_completions(Arc::clone(&completions));
        if let Some(ref handler) = config.deadline_warning_handler {
            let handler = Arc::clone(handler);
            monitor.on_warning(move |w| handler(w));
        }
        monitor.set_metrics_provider(Arc::clone(&config.metrics_provider));

        let thread_name = format!("{}-deadline-monitor", config.thread_name_prefix);
        let monitor_completions = Arc::clone(&completions);
        let thread = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                while wait_for_deadline_monitor_tick(&dm_shutdown_rx, check_interval) {
                    let guard = dm_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let (logical_now, driver) = (guard.now, guard.timer_driver_handle());
                    let mut tasks = guard
                        .tasks_iter()
                        .filter_map(|(_, record)| {
                            DeadlineTaskSnapshot::for_native_monitor(record, &monitor_completions)
                        })
                        .collect::<Vec<_>>();
                    drop(guard);
                    // E1.2 subsystem 3d (E1.1 row B01): a dispatch-table
                    // runtime's live tasks reside in the external shard-A
                    // table; snapshot it after the state lock is released
                    // (sequential B then A, never nested here).
                    if let Some(table) = dispatch_task_table.as_ref() {
                        let table = table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        tasks.extend(table.iter().filter_map(|(_, record)| {
                            DeadlineTaskSnapshot::for_native_monitor(record, &monitor_completions)
                        }));
                    }
                    // Consume completions before pruning disappeared tasks.
                    // A shared receipt also covers a task finishing after its
                    // snapshot was taken or after an earlier scan was pruned.
                    monitor.drain_native_completions(false);
                    monitor.check_snapshots(driver.map_or(logical_now, |d| d.now()), tasks);
                }
                // Runtime teardown signals only after worker retirement. Seal
                // admission atomically and deliver every accepted observation,
                // including work completed since the monitor's last scan.
                monitor.drain_native_completions(true);
            })
            .ok();

        if thread.is_some() {
            state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_deadline_completions(completions);
        }

        DeadlineMonitorHostService {
            shutdown: Some(dm_shutdown),
            thread,
        }
    }
}

impl RuntimeHostServices for NativeThreadHostServices {
    fn kind(&self) -> RuntimeHostServicesKind {
        RuntimeHostServicesKind::NativeStdThread
    }
}

#[allow(private_interfaces)]
impl sealed_host_services::RuntimeHostServicesInternal for NativeThreadHostServices {
    fn spawn_workers(
        &self,
        runtime: &Arc<RuntimeInner>,
        workers: Vec<ThreeLaneWorker>,
    ) -> io::Result<Vec<std::thread::JoinHandle<()>>> {
        Self::spawn_worker_threads(runtime, workers)
    }

    fn start_deadline_monitor(
        &self,
        config: &RuntimeConfig,
        state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
        dispatch_task_table: Option<Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>>,
    ) -> DeadlineMonitorHostService {
        Self::start_deadline_monitor(config, state, dispatch_task_table)
    }
}

/// Host services of the caller-driven topology: they start no scheduler or helper thread.
///
/// The embedding host owns all execution cadence of the single worker via
/// [`Runtime::pump`], [`Runtime::pump_step`], [`NativeLocalHost`], `block_on`,
/// or root drain. The runtime's one worker is handed to the current-thread
/// driver and stays there; the deadline monitor is never started. Pair with
/// `worker_threads(1)` (or use [`RuntimeBuilder::caller_driven`]). Incompatible
/// options (`worker_threads > 1`, `background_io_driver`, deadline monitor,
/// resource sampling, `on_thread_start`, `on_thread_stop`) are refused at build
/// time. Configure blocking-pool admission explicitly with
/// [`RuntimeBuilder::blocking_admission_policy`] (for example
/// [`BlockingAdmissionPolicy::Forbidden`]) when no blocking worker threads may
/// start either.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CallerDrivenHostServices;

#[cfg(not(target_arch = "wasm32"))]
impl CallerDrivenHostServices {
    /// Creates the caller-driven host services implementation.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl RuntimeHostServices for CallerDrivenHostServices {
    fn kind(&self) -> RuntimeHostServicesKind {
        RuntimeHostServicesKind::NativeCallerDriven
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(private_interfaces)]
impl sealed_host_services::RuntimeHostServicesInternal for CallerDrivenHostServices {
    fn spawn_workers(
        &self,
        runtime: &Arc<RuntimeInner>,
        mut workers: Vec<ThreeLaneWorker>,
    ) -> io::Result<Vec<std::thread::JoinHandle<()>>> {
        if workers.len() != 1 {
            return Err(io::Error::other(format!(
                "caller-driven host services need exactly one worker, got {}",
                workers.len()
            )));
        }
        let Some(driver) = runtime.current_thread_driver.get() else {
            return Err(io::Error::other(
                "caller-driven host services need the current-thread driver",
            ));
        };
        if let Some(worker) = workers.pop() {
            driver.hold_worker(worker);
        }
        Ok(Vec::new())
    }

    fn start_deadline_monitor(
        &self,
        _config: &RuntimeConfig,
        _state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
        _dispatch_task_table: Option<Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>>,
    ) -> DeadlineMonitorHostService {
        DeadlineMonitorHostService::disabled()
    }
}

/// Caller-driven host services run exactly one worker without a scheduler or helper thread. Incompatible worker
/// counts, the deadline monitor, resource sampling, and worker-thread hooks are refused when the runtime is built.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::result_large_err)]
fn refuse_caller_driven_thread_config(
    config: &RuntimeConfig,
    resource_sampling: Option<Duration>,
) -> Result<(), Error> {
    let mut refused: Vec<&str> = Vec::new();
    if config.worker_threads > 1 {
        refused.push("worker_threads (caller-driven execution requires exactly one worker)");
    }
    if config
        .deadline_monitor
        .as_ref()
        .is_some_and(|monitor| monitor.enabled)
    {
        refused.push("the deadline monitor (a helper thread)");
    }
    if resource_sampling.is_some() {
        refused.push("resource sampling (a helper thread)");
    }
    if config.on_thread_start.is_some() {
        refused.push("on_thread_start (it runs on worker threads only, and there are none)");
    }
    if config.on_thread_stop.is_some() {
        refused.push("on_thread_stop (it runs on worker threads only, and there are none)");
    }
    if refused.is_empty() {
        return Ok(());
    }
    Err(
        Error::new(crate::error::ErrorKind::ConfigError).with_message(format!(
            "a caller-driven runtime starts no thread for scheduling or monitoring, so it refuses: {}",
            refused.join("; ")
        )),
    )
}

/// The threads a built runtime owns, read from its own bookkeeping and not from the operating system.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThreadCensus {
    /// Join handles in the runtime's worker-thread list: the scheduler workers and, at a revision that has one, the
    /// background I/O driver thread.
    pub(crate) worker_thread_handles: usize,
    /// Whether the deadline-monitor thread exists.
    pub(crate) deadline_monitor: bool,
    /// Whether the resource-sampler thread exists.
    pub(crate) resource_sampler: bool,
    /// Whether the runtime has the current-thread driver, the loan protocol `block_on` borrows the worker through.
    pub(crate) loan_driver: bool,
}

/// Identifies a host-supplied or forbidden ambient service validated by
/// [`RuntimeBuilder::host_supplied`] and [`RuntimeBuilder::build_host_supplied`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostSuppliedServiceKind {
    /// Embedder-supplied clock and timer driver (`with_timer_driver`).
    Clock,
    /// Embedder-supplied I/O reactor or driver (`with_reactor` / `with_io_driver`).
    Io,
    /// Embedder-supplied parking / wake notification hook (`with_wake_notifier`).
    WakeNotifier,
    /// Multi-worker OS scheduler topology (`worker_threads != 1`).
    WorkerThreads,
    /// Runtime-managed blocking thread pool (`blocking_threads` / non-`Forbidden` admission).
    BlockingPool,
    /// Runtime-managed background I/O thread (`background_io_driver(true)`).
    BackgroundIoDriver,
    /// Runtime-managed deadline monitor thread (`deadline_monitoring`).
    DeadlineMonitor,
    /// Runtime-managed resource sampling thread (`resource_sampling`).
    ResourceSampling,
    /// Worker-thread start/stop hooks (`on_thread_start` / `on_thread_stop`).
    ThreadHooks,
    /// Host services profile (`NativeThreadHostServices` instead of `CallerDrivenHostServices`).
    HostServices,
    /// Runtime initialization failure after service validation succeeded.
    RuntimeInit,
}

/// Typed failure returned when a host-supplied runtime build is missing a
/// required embedder service or requests an unsupported ambient OS service.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostSuppliedServiceError {
    /// Which service requirement or prohibition failed.
    pub service: HostSuppliedServiceKind,
    /// Actionable diagnostic explaining the missing or forbidden service.
    pub message: String,
}

#[cfg(not(target_arch = "wasm32"))]
impl HostSuppliedServiceError {
    fn missing(service: HostSuppliedServiceKind, message: impl Into<String>) -> Self {
        Self {
            service,
            message: message.into(),
        }
    }

    fn refused(service: HostSuppliedServiceKind, message: impl Into<String>) -> Self {
        Self {
            service,
            message: message.into(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Display for HostSuppliedServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "host-supplied service {:?}: {}",
            self.service, self.message
        )
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for HostSuppliedServiceError {}

#[cfg(not(target_arch = "wasm32"))]
impl From<HostSuppliedServiceError> for Error {
    fn from(err: HostSuppliedServiceError) -> Self {
        Error::new(crate::error::ErrorKind::ConfigError).with_message(err.to_string())
    }
}

fn default_runtime_host_services() -> Arc<dyn RuntimeHostServices> {
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(BrowserHostServices::new())
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-runtime"))]
    {
        Arc::new(NativeThreadHostServices::new())
    }
    #[cfg(all(not(target_arch = "wasm32"), not(feature = "native-runtime")))]
    {
        Arc::new(CallerDrivenHostServices::new())
    }
}

/// Outcome of draining a batch of scheduler tasks through [`BrowserWorkerPump`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpDrainOutcome {
    /// No runnable tasks were available in the scheduler queues.
    Idle,
    /// Successfully executed tasks within the burst limit.
    Completed(usize),
    /// Reached the microtask burst limit while more tasks remain runnable.
    BurstLimitReached(usize),
    /// The pump was invoked re-entrantly and was rejected by the re-entrancy guard.
    ReentrantPrevented,
    /// The underlying worker is currently locked or unavailable.
    WorkerUnavailable,
}

/// A microtask-driven execution pump for single-worker browser runtimes.
///
/// Drives `ThreeLaneWorker::run_pump_step` in bounded microtask bursts, enforces
/// a re-entrancy guard against recursive host turn invocation, and yields to the
/// macro-task event loop when the burst limit is exhausted. When it goes idle it
/// keeps one host timer armed for the worker's next deadline, so tasks that only
/// wait for time are woken too.
pub struct BrowserWorkerPump {
    worker: Mutex<Option<ThreeLaneWorker>>,
    in_pump: AtomicBool,
    scheduled: AtomicBool,
    wake_requested: AtomicBool,
    microtask_burst_limit: usize,
    self_weak: Mutex<Weak<Self>>,
    pump_turns: AtomicU32,
    /// Weak, because a runtime owns its pump.
    runtime: Mutex<Weak<RuntimeInner>>,
    host_timers: &'static dyn HostTimers,
    host_timer: Mutex<Option<ArmedHostTimer>>,
}

/// The host timer an idle pump waits for.
#[derive(Debug, Clone, Copy)]
struct ArmedHostTimer {
    id: i32,
    /// The deadline it was armed for, on the runtime's own clock.
    due: Time,
}

/// How far a deadline may move back before an armed timer is replaced. The host
/// counts in whole milliseconds, and the clock is read again after every wake.
const HOST_TIMER_SLACK_NANOS: u64 = 1_000_000;

/// The two host functions an idle pump needs.
trait HostTimers: Sync {
    /// Calls [`BrowserWorkerPump::host_timer_fired`] once after `delay_ms`, unless
    /// the timer is cleared first. `None` on a host without timers.
    fn set(&self, pump: &BrowserWorkerPump, delay_ms: i32) -> Option<i32>;
    fn clear(&self, pump: &BrowserWorkerPump, id: i32);
}

/// A wait in the host's unit. It is rounded up, because a timer that fires before
/// the deadline has to be armed again, and cut to the longest delay a host keeps: a
/// browser runs a timer above 2^31-1 ms at once.
fn host_delay_ms(wait: Duration) -> i32 {
    i32::try_from(wait.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
}

impl BrowserWorkerPump {
    /// Creates a new pump with the specified microtask burst limit.
    #[must_use]
    pub fn new(microtask_burst_limit: usize) -> Self {
        Self {
            worker: Mutex::new(None),
            in_pump: AtomicBool::new(false),
            scheduled: AtomicBool::new(false),
            wake_requested: AtomicBool::new(false),
            microtask_burst_limit: if microtask_burst_limit == 0 {
                32
            } else {
                microtask_burst_limit
            },
            self_weak: Mutex::new(Weak::new()),
            pump_turns: AtomicU32::new(0),
            runtime: Mutex::new(Weak::new()),
            host_timers: &PlatformTimers,
            host_timer: Mutex::new(None),
        }
    }

    /// Sets the weak reference back to the owning `Arc`.
    pub fn set_self_weak(&self, weak: Weak<Self>) {
        *self.self_weak.lock() = weak;
    }

    /// Returns the configured microtask burst limit.
    #[must_use]
    pub fn microtask_burst_limit(&self) -> usize {
        self.microtask_burst_limit
    }

    /// Returns the total number of pump turns executed by this pump.
    #[must_use]
    pub fn pump_turns(&self) -> u32 {
        self.pump_turns.load(Ordering::Relaxed)
    }

    /// Installs the single worker. From now on its wakes, and readiness that the host
    /// reports to its reactor, schedule the pump.
    fn install_worker(&self, worker: ThreeLaneWorker, runtime: &Arc<RuntimeInner>) {
        *self.runtime.lock() = Arc::downgrade(runtime);
        let weak_self = self.self_weak.lock().clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(pump) = weak_self.upgrade() {
                pump.schedule_pump();
            }
        });
        if let Some(io) = runtime.io_service.as_ref() {
            io.register_readiness_notifier(Arc::downgrade(&wake));
        }
        worker.set_wake_notifier(wake);
        *self.worker.lock() = Some(worker);
    }

    /// Schedules a microtask pump step if not already scheduled.
    pub fn schedule_pump(&self) {
        self.wake_requested.store(true, Ordering::Release);
        if self.scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak_self = self.self_weak.lock().clone();
        schedule_microtask(move || {
            if let Some(pump) = weak_self.upgrade() {
                pump.run_pump_turn();
            }
        });
    }

    fn run_pump_turn(&self) {
        self.pump_turns.fetch_add(1, Ordering::Relaxed);
        self.wake_requested.store(false, Ordering::Release);
        let outcome = self.drain_batch(self.microtask_burst_limit);
        if matches!(outcome, PumpDrainOutcome::BurstLimitReached(_)) {
            let weak_yield = self.self_weak.lock().clone();
            schedule_macro_yield(move || {
                if let Some(pump) = weak_yield.upgrade() {
                    pump.run_pump_turn();
                }
            });
            return;
        }

        self.scheduled.store(false, Ordering::Release);
        // After a refused turn the next deadline is unknown, and clearing an armed
        // timer then would lose its wake-up.
        if matches!(
            outcome,
            PumpDrainOutcome::Idle | PumpDrainOutcome::Completed(_)
        ) {
            self.arm_host_timer();
        }
        if self.wake_requested.load(Ordering::Acquire) {
            if !self.scheduled.swap(true, Ordering::AcqRel) {
                let weak_self = self.self_weak.lock().clone();
                schedule_microtask(move || {
                    if let Some(pump) = weak_self.upgrade() {
                        pump.run_pump_turn();
                    }
                });
            }
        }
    }

    /// Keeps a host timer armed for the worker's next deadline, and none when it
    /// has no deadline or its runtime is gone.
    fn arm_host_timer(&self) {
        let runtime = self.runtime.lock().upgrade();
        let wake = runtime
            .as_ref()
            .filter(|runtime| !runtime.scheduler.is_shutdown())
            .and_then(|runtime| {
                let wait = runtime.scheduler.host_next_wake_after(false)?;
                Some((wait, runtime.scheduler.host_clock_now() + wait))
            });
        match wake {
            Some((wait, due)) => self.wake_after(wait, due),
            None => self.cancel_host_timer(),
        }
    }

    /// Arms the host timer for `due`, which is `wait` away. A wait of zero goes
    /// through the host's timer queue as well, so that a page can paint in between.
    fn wake_after(&self, wait: Duration, due: Time) {
        let armed = *self.host_timer.lock();
        if armed.is_some_and(|timer| {
            timer.due <= due && due <= timer.due.saturating_add_nanos(HOST_TIMER_SLACK_NANOS)
        }) {
            return;
        }
        self.cancel_host_timer();
        // The host runs foreign code, so no lock is held around it.
        let id = self.host_timers.set(self, host_delay_ms(wait));
        *self.host_timer.lock() = id.map(|id| ArmedHostTimer { id, due });
    }

    fn cancel_host_timer(&self) {
        let armed = self.host_timer.lock().take();
        if let Some(timer) = armed {
            self.host_timers.clear(self, timer.id);
        }
    }

    /// The host timer fired. The turn it asks for reads the clock again and arms the
    /// next timer, because a host may fire a little early, or late in a background tab.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    fn host_timer_fired(&self) {
        *self.host_timer.lock() = None;
        self.schedule_pump();
    }

    /// Drains runnable tasks up to `max_steps`, enforcing the re-entrancy guard.
    pub fn drain_batch(&self, max_steps: usize) -> PumpDrainOutcome {
        if self.in_pump.swap(true, Ordering::AcqRel) {
            return PumpDrainOutcome::ReentrantPrevented;
        }
        struct ReentrancyGuard<'a>(&'a AtomicBool);
        impl Drop for ReentrancyGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = ReentrancyGuard(&self.in_pump);

        let outcome = self.drain_batch_inner(max_steps);
        // The last runtime owner can be dropped by a task's poll. Wait until
        // that poll has returned its storage and released the pump lock before
        // retiring the worker and any newly parked local future.
        self.retire_stopped_worker();
        outcome
    }

    fn drain_batch_inner(&self, max_steps: usize) -> PumpDrainOutcome {
        let mut worker_guard = match self.worker.try_lock() {
            Some(g) => g,
            None => return PumpDrainOutcome::WorkerUnavailable,
        };
        let Some(worker) = worker_guard.as_mut() else {
            return PumpDrainOutcome::WorkerUnavailable;
        };

        let mut executed = 0;
        while executed < max_steps {
            // With nothing to run, look into the reactor before going idle: the host
            // may have reported readiness since the last turn.
            if !worker.run_pump_step() && !worker.prepare_host_turn() {
                if executed == 0 {
                    return PumpDrainOutcome::Idle;
                }
                return PumpDrainOutcome::Completed(executed);
            }
            executed += 1;
        }

        PumpDrainOutcome::BurstLimitReached(executed)
    }

    fn retire_stopped_worker(&self) {
        let retired = {
            // Runtime drop can occur inside this pump's active poll. That turn
            // will retire the worker after it releases the lock above.
            let Some(mut worker) = self.worker.try_lock() else {
                return;
            };
            if worker
                .as_ref()
                .is_some_and(|worker| worker.shutdown.load(Ordering::Acquire))
            {
                worker.take()
            } else {
                None
            }
        };
        if let Some(worker) = retired {
            self.cancel_host_timer();
            crate::runtime::local::retire_local_store(worker.local_store_key());
            // Worker/state destructors and completion callbacks must run after
            // the pump mutex is released, just like local-store destructors.
            drop(worker);
        }
    }

    /// Executes a single pump step.
    pub fn step(&self) -> bool {
        matches!(
            self.drain_batch(1),
            PumpDrainOutcome::Completed(1) | PumpDrainOutcome::BurstLimitReached(1)
        )
    }

    /// Runs until all currently queued tasks have finished executing.
    pub fn run_until_idle(&self) -> usize {
        let mut total = 0;
        loop {
            match self.drain_batch(self.microtask_burst_limit) {
                PumpDrainOutcome::Idle => break total,
                PumpDrainOutcome::Completed(n) | PumpDrainOutcome::BurstLimitReached(n) => {
                    total += n;
                }
                PumpDrainOutcome::ReentrantPrevented | PumpDrainOutcome::WorkerUnavailable => {
                    break total;
                }
            }
        }
    }
}

impl std::fmt::Debug for BrowserWorkerPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserWorkerPump")
            .field("in_pump", &self.in_pump.load(Ordering::Relaxed))
            .field("scheduled", &self.scheduled.load(Ordering::Relaxed))
            .field(
                "wake_requested",
                &self.wake_requested.load(Ordering::Relaxed),
            )
            .field("microtask_burst_limit", &self.microtask_burst_limit)
            .field("pump_turns", &self.pump_turns.load(Ordering::Relaxed))
            .field("host_timer", &*self.host_timer.lock())
            .finish()
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_pump_bindings {
    use super::BrowserWorkerPump;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::Weak;
    use wasm_bindgen::JsCast;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_name = queueMicrotask, catch)]
        pub fn js_queue_microtask(cb: &js_sys::Function) -> Result<(), JsValue>;

        // Both exist in windows and in every kind of worker.
        #[wasm_bindgen(js_name = setTimeout, catch)]
        pub fn js_set_timeout(cb: &js_sys::Function, ms: i32, pump: u32) -> Result<i32, JsValue>;

        #[wasm_bindgen(js_name = clearTimeout, catch)]
        pub fn js_clear_timeout(id: i32) -> Result<(), JsValue>;
    }

    thread_local! {
        /// The pumps with an armed timer, by their address. The `Weak` keeps an
        /// address from being given to another pump, and never keeps a runtime alive.
        pub static WAITING: RefCell<BTreeMap<u32, Weak<BrowserWorkerPump>>> =
            const { RefCell::new(BTreeMap::new()) };

        /// One function for all timers. A function of its own would leak whenever a
        /// timer is cleared before it fires (`Closure::once_into_js`).
        pub static ON_TIMER: js_sys::Function = Closure::<dyn Fn(u32)>::new(|pump: u32| {
            let waiting = WAITING.with_borrow_mut(|waiting| waiting.remove(&pump));
            if let Some(pump) = waiting.and_then(|pump| pump.upgrade()) {
                pump.host_timer_fired();
            }
        })
        .into_js_value()
        .unchecked_into();
    }
}

/// `setTimeout` and `clearTimeout` in a browser. Native tests drive the pump
/// directly, so a native host has no timers here.
struct PlatformTimers;

#[cfg(target_arch = "wasm32")]
impl HostTimers for PlatformTimers {
    fn set(&self, pump: &BrowserWorkerPump, delay_ms: i32) -> Option<i32> {
        let weak = pump.self_weak.lock().clone();
        let key = host_timer_key(pump);
        let id = wasm_pump_bindings::ON_TIMER
            .with(|fired| wasm_pump_bindings::js_set_timeout(fired, delay_ms, key))
            .ok()?;
        wasm_pump_bindings::WAITING.with_borrow_mut(|waiting| waiting.insert(key, weak));
        Some(id)
    }

    fn clear(&self, pump: &BrowserWorkerPump, id: i32) {
        let _ = wasm_pump_bindings::js_clear_timeout(id);
        let key = host_timer_key(pump);
        let _ = wasm_pump_bindings::WAITING.with_borrow_mut(|waiting| waiting.remove(&key));
    }
}

/// A pointer has 32 bits on wasm32, so the address is unique.
#[cfg(target_arch = "wasm32")]
#[allow(clippy::cast_possible_truncation)]
fn host_timer_key(pump: &BrowserWorkerPump) -> u32 {
    std::ptr::from_ref(pump).addr() as u32
}

#[cfg(not(target_arch = "wasm32"))]
impl HostTimers for PlatformTimers {
    fn set(&self, _pump: &BrowserWorkerPump, _delay_ms: i32) -> Option<i32> {
        None
    }

    fn clear(&self, _pump: &BrowserWorkerPump, _id: i32) {}
}

#[cfg(target_arch = "wasm32")]
fn schedule_microtask<F: FnOnce() + 'static>(f: F) {
    use wasm_bindgen::JsCast;
    let cb = wasm_bindgen::closure::Closure::once_into_js(f);
    if let Ok(func) = cb.dyn_into::<js_sys::Function>() {
        let _ = wasm_pump_bindings::js_queue_microtask(&func);
    }
}

#[cfg(target_arch = "wasm32")]
fn schedule_macro_yield<F: FnOnce() + 'static>(f: F) {
    use wasm_bindgen::JsCast;
    if let Ok(channel) = web_sys::MessageChannel::new() {
        let port1 = channel.port1();
        let port2 = channel.port2();
        let p1 = port1.clone();
        let p2 = port2.clone();
        let cb = wasm_bindgen::closure::Closure::once_into_js(move || {
            p1.set_onmessage(None);
            p1.close();
            p2.close();
            f();
        });
        if let Ok(func) = cb.dyn_into::<js_sys::Function>() {
            port1.set_onmessage(Some(&func));
            let _ = port2.post_message(&wasm_bindgen::JsValue::UNDEFINED);
        }
    } else {
        schedule_microtask(f);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn schedule_microtask<F: FnOnce() + 'static>(_f: F) {
    // Native tests drive the pump directly
}

#[cfg(not(target_arch = "wasm32"))]
fn schedule_macro_yield<F: FnOnce() + 'static>(_f: F) {
    // Native tests drive the pump directly
}

/// Browser host services providing threadless single-worker startup and microtask scheduling.
#[derive(Clone, Debug)]
pub struct BrowserHostServices {
    pump: Arc<BrowserWorkerPump>,
}

impl BrowserHostServices {
    /// Creates a new browser host services instance with default burst limit (32).
    #[must_use]
    pub fn new() -> Self {
        Self::with_burst_limit(32)
    }

    /// Creates a new browser host services instance with the specified microtask burst limit.
    #[must_use]
    pub fn with_burst_limit(microtask_burst_limit: usize) -> Self {
        let pump = Arc::new(BrowserWorkerPump::new(microtask_burst_limit));
        pump.set_self_weak(Arc::downgrade(&pump));
        Self { pump }
    }

    /// Returns the underlying browser worker pump.
    #[must_use]
    pub fn pump(&self) -> Arc<BrowserWorkerPump> {
        Arc::clone(&self.pump)
    }
}

impl Default for BrowserHostServices {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeHostServices for BrowserHostServices {
    fn kind(&self) -> RuntimeHostServicesKind {
        RuntimeHostServicesKind::BrowserMicrotask
    }

    fn browser_pump(&self) -> Option<Arc<BrowserWorkerPump>> {
        Some(Arc::clone(&self.pump))
    }
}

#[allow(private_interfaces)]
impl sealed_host_services::RuntimeHostServicesInternal for BrowserHostServices {
    fn browser_contract(&self) -> BrowserHostServicesContract {
        BrowserHostServicesContract::V1
    }

    fn spawn_workers(
        &self,
        runtime: &Arc<RuntimeInner>,
        mut workers: Vec<ThreeLaneWorker>,
    ) -> io::Result<Vec<std::thread::JoinHandle<()>>> {
        if workers.is_empty() {
            return Ok(Vec::new());
        }
        if workers.len() != 1 {
            return Err(io::Error::other(format!(
                "BrowserHostServices requires single-worker topology, got {} workers",
                workers.len()
            )));
        }
        let Some(worker) = workers.pop() else {
            return Ok(Vec::new());
        };
        self.pump.install_worker(worker, runtime);
        Ok(Vec::new())
    }

    fn start_deadline_monitor(
        &self,
        _config: &RuntimeConfig,
        _state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
        _dispatch_task_table: Option<Arc<crate::sync::ContendedMutex<crate::runtime::TaskTable>>>,
    ) -> DeadlineMonitorHostService {
        DeadlineMonitorHostService::disabled()
    }
}

#[allow(dead_code)] // Used on wasm32 target
fn unsupported_browser_bootstrap_message(host_services: &dyn RuntimeHostServices) -> String {
    let contract = host_services.browser_contract();
    format!(
        "RuntimeBuilder browser bootstrap is not yet supported on wasm browser profiles; \
         startup now routes through the RuntimeHostServices seam, but this build still only \
         ships the {} host implementation. A future browser host must provide {}. Use the \
         Browser Edition JS/TS bindings or the repository-maintained browser fixtures until \
         that browser host implementation lands.",
        host_services.kind().as_str(),
        contract.diagnostic_requirements(),
    )
}

/// Browser execution API capabilities used for runtime support diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserExecutionApiCapabilities {
    /// Whether `AbortController` is available.
    pub has_abort_controller: bool,
    /// Whether `fetch` is available.
    pub has_fetch: bool,
    /// Whether `WebAssembly` is available.
    pub has_webassembly: bool,
}

/// Browser DOM capabilities used for runtime support diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserDomCapabilities {
    /// Whether `document` is available.
    pub has_document: bool,
    /// Whether `window` is available.
    pub has_window: bool,
}

/// Browser storage capabilities used for runtime support diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserStorageCapabilities {
    /// Whether `indexedDB` is available.
    pub has_indexed_db: bool,
    /// Whether `localStorage` is available.
    pub has_local_storage: bool,
}

/// Browser transport capabilities used for runtime support diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserTransportCapabilities {
    /// Whether `WebSocket` is available.
    pub has_web_socket: bool,
    /// Whether `WebTransport` is available.
    pub has_web_transport: bool,
}

/// Browser capability snapshot used for runtime support diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserCapabilitySnapshot {
    /// Execution-related browser APIs.
    pub execution_api: BrowserExecutionApiCapabilities,
    /// DOM-related capabilities.
    pub dom: BrowserDomCapabilities,
    /// Storage-related capabilities.
    pub storage: BrowserStorageCapabilities,
    /// Transport-related capabilities.
    pub transport: BrowserTransportCapabilities,
}

/// Browser runtime support classes aligned with the Browser Edition control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserRuntimeSupportClass {
    /// The current host context truthfully supports direct runtime execution.
    DirectRuntimeSupported,
    /// The current host context does not support a direct browser runtime lane.
    Unsupported,
}

impl BrowserRuntimeSupportClass {
    /// Stable string label aligned with the Browser Edition package surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectRuntimeSupported => "direct_runtime_supported",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Browser runtime context classification aligned with the Browser Edition package surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserRuntimeContext {
    /// Browser main-thread context (`window` + `document`).
    BrowserMainThread,
    /// Dedicated worker context.
    DedicatedWorker,
    /// Service worker context.
    ServiceWorker,
    /// Shared worker context.
    SharedWorker,
    /// Anything outside the currently classified browser runtime contexts.
    Unknown,
}

impl BrowserRuntimeContext {
    /// Stable string label aligned with the Browser Edition package surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrowserMainThread => "browser_main_thread",
            Self::DedicatedWorker => "dedicated_worker",
            Self::ServiceWorker => "service_worker",
            Self::SharedWorker => "shared_worker",
            Self::Unknown => "unknown",
        }
    }
}

/// Browser runtime support reasons aligned with the Browser Edition diagnostics model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserRuntimeSupportReason {
    /// `globalThis` or an equivalent global object is missing.
    MissingGlobalThis,
    /// The current context is a service worker, which is not yet a shipped lane.
    ServiceWorkerNotYetShipped,
    /// The current context is a shared worker, which is not yet a shipped lane.
    SharedWorkerNotYetShipped,
    /// The current context is not a shipped direct-runtime browser role.
    UnsupportedRuntimeContext,
    /// `WebAssembly` is unavailable in the current host.
    MissingWebAssembly,
    /// The current context is supported.
    Supported,
}

/// Runtime support diagnostics for the Rust-authored browser surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRuntimeSupportDiagnostics {
    /// Whether the current host truthfully supports direct runtime execution.
    pub supported: bool,
    /// High-level support class.
    pub support_class: BrowserRuntimeSupportClass,
    /// Browser runtime context classification.
    pub runtime_context: BrowserRuntimeContext,
    /// Support reason code.
    pub reason: BrowserRuntimeSupportReason,
    /// Human-readable explanation.
    pub message: String,
    /// Operator guidance for this support decision.
    pub guidance: Vec<String>,
    /// Capability snapshot used to reach the decision.
    pub capabilities: BrowserCapabilitySnapshot,
}

const BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID: &str = "wasm-service-worker-broker-contract-v1";
const BROWSER_SERVICE_WORKER_BROKER_LANE: &str = "lane.browser.service_worker.broker";
const BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID: &str =
    "wasm-shared-worker-tenancy-lifecycle-v1";
const BROWSER_SHARED_WORKER_COORDINATOR_LANE: &str = "lane.browser.shared_worker.coordinator";

/// Truthful fallback targets for bounded browser worker helper surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserWorkerFallbackTarget {
    /// Downgrade to the dedicated-worker direct-runtime lane.
    DedicatedWorkerDirectRuntime,
    /// Downgrade to the browser main-thread direct-runtime lane.
    BrowserMainThreadDirectRuntime,
    /// Downgrade to an application-owned bridge-only fallback.
    BridgeFallback,
}

impl BrowserWorkerFallbackTarget {
    /// Stable string label aligned with the Browser Edition package surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DedicatedWorkerDirectRuntime => "lane.browser.dedicated_worker.direct_runtime",
            Self::BrowserMainThreadDirectRuntime => "lane.browser.main_thread.direct_runtime",
            Self::BridgeFallback => "bridge_fallback",
        }
    }

    const fn fallback_lane_id(self) -> Option<BrowserExecutionLane> {
        match self {
            Self::DedicatedWorkerDirectRuntime => {
                Some(BrowserExecutionLane::DedicatedWorkerDirectRuntime)
            }
            Self::BrowserMainThreadDirectRuntime => {
                Some(BrowserExecutionLane::BrowserMainThreadDirectRuntime)
            }
            Self::BridgeFallback => None,
        }
    }
}

/// Reason codes for service-worker broker host-class preflight diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserServiceWorkerBrokerSupportReason {
    /// The current host supports the bounded broker surface.
    Supported,
    /// The current host is not a service-worker-like host.
    ServiceWorkerApiMissing,
    /// The current host lacks the durable store required by the default restartable profile.
    DurableStoreUnavailableForRestartableProfile,
}

impl BrowserServiceWorkerBrokerSupportReason {
    /// Stable string label aligned with the Browser Edition package surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::ServiceWorkerApiMissing => "service_worker_api_missing",
            Self::DurableStoreUnavailableForRestartableProfile => {
                "durable_store_unavailable_for_restartable_profile"
            }
        }
    }
}

/// Host-class preflight diagnostics for the bounded service-worker broker surface.
///
/// Unlike the JS helper, this Rust preview surface does not try to mirror every
/// registration/admission field. It only reports the host-class facts that the
/// Rust browser builder can inspect truthfully without widening the shipped
/// direct-runtime contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserServiceWorkerBrokerSupportDiagnostics {
    /// Whether the current host satisfies the bounded broker preflight.
    pub supported: bool,
    /// Stable bounded broker contract id.
    pub contract_id: &'static str,
    /// Stable bounded broker lane id.
    pub requested_lane: &'static str,
    /// Truthful first downgrade target when broker admission is unavailable.
    pub fallback_target: BrowserWorkerFallbackTarget,
    /// Truthful first downgrade lane, if it maps to a direct-runtime lane.
    pub fallback_lane_id: Option<BrowserExecutionLane>,
    /// Ordered downgrade targets for this helper surface.
    pub downgrade_order: Vec<BrowserWorkerFallbackTarget>,
    /// Browser host-role classification.
    pub host_role: BrowserExecutionHostRole,
    /// Browser runtime context classification.
    pub runtime_context: BrowserRuntimeContext,
    /// Host-class support reason.
    pub reason: BrowserServiceWorkerBrokerSupportReason,
    /// Human-readable explanation.
    pub message: String,
    /// Operator guidance.
    pub guidance: Vec<String>,
    /// Underlying direct-runtime support reason for the current host.
    pub direct_runtime_reason: BrowserRuntimeSupportReason,
    /// Underlying execution-ladder reason for the current host.
    pub direct_execution_reason_code: BrowserExecutionReasonCode,
    /// Underlying runtime-support diagnostics for the current host.
    pub runtime_support: BrowserRuntimeSupportDiagnostics,
    /// Capability snapshot copied from runtime support diagnostics.
    pub capabilities: BrowserCapabilitySnapshot,
}

/// Reason codes for shared-worker coordinator caller-side preflight diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserSharedWorkerCoordinatorSupportReason {
    /// The current caller host supports the bounded coordinator surface.
    Supported,
    /// The current caller host cannot attach to the bounded coordinator surface.
    SharedWorkerApiMissing,
}

impl BrowserSharedWorkerCoordinatorSupportReason {
    /// Stable string label aligned with the Browser Edition package surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::SharedWorkerApiMissing => "shared_worker_api_missing",
        }
    }
}

/// Host-class preflight diagnostics for the bounded shared-worker coordinator surface.
///
/// This remains intentionally narrower than the JS helper. The Rust preview
/// surface only reports whether the current caller host is a truthful place to
/// start a bounded coordinator attach flow; full same-origin script resolution
/// and admission checks remain on the JS helper surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSharedWorkerCoordinatorSupportDiagnostics {
    /// Whether the current caller host satisfies the bounded coordinator preflight.
    pub supported: bool,
    /// Stable bounded coordinator contract id.
    pub contract_id: &'static str,
    /// Stable bounded coordinator lane id.
    pub requested_lane: &'static str,
    /// Truthful first downgrade target when coordinator attach is unavailable.
    pub fallback_target: BrowserWorkerFallbackTarget,
    /// Truthful first downgrade lane, if it maps to a direct-runtime lane.
    pub fallback_lane_id: Option<BrowserExecutionLane>,
    /// Ordered downgrade targets for this helper surface.
    pub downgrade_order: Vec<BrowserWorkerFallbackTarget>,
    /// Browser host-role classification for the caller host.
    pub host_role: BrowserExecutionHostRole,
    /// Browser runtime context classification for the caller host.
    pub runtime_context: BrowserRuntimeContext,
    /// Caller-side support reason.
    pub reason: BrowserSharedWorkerCoordinatorSupportReason,
    /// Human-readable explanation.
    pub message: String,
    /// Operator guidance.
    pub guidance: Vec<String>,
    /// Direct-runtime reason for the shared-worker host itself.
    pub direct_runtime_reason: BrowserRuntimeSupportReason,
    /// Execution-ladder reason for the shared-worker host itself.
    pub direct_execution_reason_code: BrowserExecutionReasonCode,
    /// Underlying runtime-support diagnostics for the caller host.
    pub runtime_support: BrowserRuntimeSupportDiagnostics,
    /// Capability snapshot copied from runtime support diagnostics.
    pub capabilities: BrowserCapabilitySnapshot,
}

/// Browser execution host-role classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserExecutionHostRole {
    /// Browser main-thread entrypoint.
    BrowserMainThread,
    /// Dedicated worker entrypoint.
    DedicatedWorker,
    /// Service worker entrypoint.
    ServiceWorker,
    /// Shared worker entrypoint.
    SharedWorker,
    /// Anything else, including non-browser hosts.
    NonBrowserOrUnknown,
}

impl BrowserExecutionHostRole {
    /// Stable string label aligned with the shared execution-ladder contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrowserMainThread => "browser_main_thread",
            Self::DedicatedWorker => "dedicated_worker",
            Self::ServiceWorker => "service_worker",
            Self::SharedWorker => "shared_worker",
            Self::NonBrowserOrUnknown => "non_browser_or_unknown",
        }
    }
}

/// Browser execution lane identifiers aligned with the shared execution ladder contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserExecutionLane {
    /// Browser main-thread direct-runtime lane.
    BrowserMainThreadDirectRuntime,
    /// Dedicated-worker direct-runtime lane.
    DedicatedWorkerDirectRuntime,
    /// Terminal fail-closed lane.
    Unsupported,
}

impl BrowserExecutionLane {
    /// Stable lane identifier aligned with the shared execution-ladder contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrowserMainThreadDirectRuntime => "lane.browser.main_thread.direct_runtime",
            Self::DedicatedWorkerDirectRuntime => "lane.browser.dedicated_worker.direct_runtime",
            Self::Unsupported => "lane.unsupported",
        }
    }

    const fn lane_kind(self) -> BrowserExecutionLaneKind {
        match self {
            Self::Unsupported => BrowserExecutionLaneKind::Unsupported,
            Self::BrowserMainThreadDirectRuntime | Self::DedicatedWorkerDirectRuntime => {
                BrowserExecutionLaneKind::DirectRuntime
            }
        }
    }

    const fn lane_rank(self) -> u16 {
        match self {
            Self::BrowserMainThreadDirectRuntime => 10,
            Self::DedicatedWorkerDirectRuntime => 20,
            Self::Unsupported => 99,
        }
    }

    const fn fallback_lane(self) -> Option<Self> {
        match self {
            Self::Unsupported => None,
            Self::BrowserMainThreadDirectRuntime | Self::DedicatedWorkerDirectRuntime => {
                Some(Self::Unsupported)
            }
        }
    }
}

/// Browser execution lane kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserExecutionLaneKind {
    /// Direct browser runtime execution.
    DirectRuntime,
    /// Terminal fail-closed lane.
    Unsupported,
}

/// Browser execution reason codes aligned with the shared ladder semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserExecutionReasonCode {
    /// The selected lane is directly supported.
    Supported,
    /// The candidate lane does not match the current host role.
    CandidateHostRoleMismatch,
    /// The candidate lane matches the host role but prerequisites are missing.
    CandidatePrerequisiteMissing,
    /// The current context is a service worker and that lane is not yet shipped.
    ServiceWorkerDirectRuntimeNotShipped,
    /// The current context is a shared worker and that lane is not yet shipped.
    SharedWorkerDirectRuntimeNotShipped,
    /// `globalThis` is unavailable.
    MissingGlobalThis,
    /// `WebAssembly` is unavailable.
    MissingWebAssembly,
    /// The runtime context is unsupported.
    UnsupportedRuntimeContext,
    /// The current host is not a browser runtime.
    NonBrowserRuntime,
}

impl BrowserExecutionReasonCode {
    /// Stable string label aligned with the shared execution-ladder contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::CandidateHostRoleMismatch => "candidate_host_role_mismatch",
            Self::CandidatePrerequisiteMissing => "candidate_prerequisite_missing",
            Self::ServiceWorkerDirectRuntimeNotShipped => {
                "service_worker_direct_runtime_not_shipped"
            }
            Self::SharedWorkerDirectRuntimeNotShipped => "shared_worker_direct_runtime_not_shipped",
            Self::MissingGlobalThis => "missing_global_this",
            Self::MissingWebAssembly => "missing_webassembly",
            Self::UnsupportedRuntimeContext => "unsupported_runtime_context",
            Self::NonBrowserRuntime => "non_browser_runtime",
        }
    }
}

/// Candidate diagnostics for one browser execution lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserExecutionLaneCandidate {
    /// Candidate lane id.
    pub lane_id: BrowserExecutionLane,
    /// Candidate lane kind.
    pub lane_kind: BrowserExecutionLaneKind,
    /// Candidate lane rank.
    pub lane_rank: u16,
    /// Host role used for candidate evaluation.
    pub host_role: BrowserExecutionHostRole,
    /// Support class inherited from runtime support diagnostics.
    pub support_class: BrowserRuntimeSupportClass,
    /// Terminal fallback lane, if any.
    pub fallback_lane_id: Option<BrowserExecutionLane>,
    /// Whether the candidate is currently available.
    pub available: bool,
    /// Whether the candidate was selected.
    pub selected: bool,
    /// Candidate reason code.
    pub reason_code: BrowserExecutionReasonCode,
    /// Candidate explanation.
    pub message: String,
    /// Candidate operator guidance.
    pub guidance: Vec<String>,
}

/// Rust-side Browser Edition execution ladder diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserExecutionLadderDiagnostics {
    /// Whether the selected lane is a supported direct-runtime lane.
    pub supported: bool,
    /// Operator-requested preferred lane, if any.
    pub preferred_lane: Option<BrowserExecutionLane>,
    /// Selected lane id.
    pub selected_lane: BrowserExecutionLane,
    /// Selected lane kind.
    pub lane_kind: BrowserExecutionLaneKind,
    /// Selected lane rank.
    pub lane_rank: u16,
    /// Host role classification.
    pub host_role: BrowserExecutionHostRole,
    /// Support class inherited from runtime support diagnostics.
    pub support_class: BrowserRuntimeSupportClass,
    /// Runtime context classification.
    pub runtime_context: BrowserRuntimeContext,
    /// Selected reason code.
    pub reason_code: BrowserExecutionReasonCode,
    /// Human-readable explanation.
    pub message: String,
    /// Operator guidance.
    pub guidance: Vec<String>,
    /// Terminal fallback lane, if any.
    pub fallback_lane_id: Option<BrowserExecutionLane>,
    /// Truthful lane downgrade order for the current host role.
    pub downgrade_order: Vec<BrowserExecutionLane>,
    /// Reproduction command for the maintained Rust browser fixture.
    pub repro_command: String,
    /// Candidate diagnostics across the ladder.
    pub candidates: Vec<BrowserExecutionLaneCandidate>,
    /// Underlying runtime support diagnostics.
    pub runtime_support: BrowserRuntimeSupportDiagnostics,
    /// Capability snapshot copied from runtime support diagnostics.
    pub capabilities: BrowserCapabilitySnapshot,
}

/// Synthetic or observed host snapshot used to inspect browser ladder behavior.
///
/// This lets external Rust callers and maintained fixtures exercise the
/// execution-ladder policy against a deterministic host snapshot without
/// widening runtime support claims or depending on browser-only globals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserExecutionProbe {
    /// Whether a browser-like `globalThis` object exists.
    pub has_global_this: bool,
    /// Runtime context classification associated with this host snapshot.
    pub runtime_context: BrowserRuntimeContext,
    /// Browser host role associated with this host snapshot.
    pub host_role: BrowserExecutionHostRole,
    /// Capability snapshot carried by the synthetic or observed host.
    pub capabilities: BrowserCapabilitySnapshot,
}

impl BrowserExecutionProbe {
    /// Creates a non-browser probe that truthfully fail-closes the ladder.
    #[must_use]
    pub const fn non_browser() -> Self {
        Self {
            has_global_this: false,
            runtime_context: BrowserRuntimeContext::Unknown,
            host_role: BrowserExecutionHostRole::NonBrowserOrUnknown,
            capabilities: BrowserCapabilitySnapshot {
                execution_api: BrowserExecutionApiCapabilities {
                    has_abort_controller: false,
                    has_fetch: false,
                    has_webassembly: false,
                },
                dom: BrowserDomCapabilities {
                    has_document: false,
                    has_window: false,
                },
                storage: BrowserStorageCapabilities {
                    has_indexed_db: false,
                    has_local_storage: false,
                },
                transport: BrowserTransportCapabilities {
                    has_web_socket: false,
                    has_web_transport: false,
                },
            },
        }
    }

    /// Creates a browser main-thread probe with a minimal direct-runtime shape.
    #[must_use]
    pub const fn browser_main_thread() -> Self {
        Self {
            has_global_this: true,
            runtime_context: BrowserRuntimeContext::BrowserMainThread,
            host_role: BrowserExecutionHostRole::BrowserMainThread,
            capabilities: BrowserCapabilitySnapshot {
                execution_api: BrowserExecutionApiCapabilities {
                    has_abort_controller: true,
                    has_fetch: true,
                    has_webassembly: true,
                },
                dom: BrowserDomCapabilities {
                    has_document: true,
                    has_window: true,
                },
                storage: browser_storage_capabilities_for_host_role(
                    BrowserExecutionHostRole::BrowserMainThread,
                ),
                transport: BrowserTransportCapabilities {
                    has_web_socket: true,
                    has_web_transport: false,
                },
            },
        }
    }

    /// Creates a dedicated-worker probe with a minimal direct-runtime shape.
    #[must_use]
    pub const fn dedicated_worker() -> Self {
        Self {
            has_global_this: true,
            runtime_context: BrowserRuntimeContext::DedicatedWorker,
            host_role: BrowserExecutionHostRole::DedicatedWorker,
            capabilities: BrowserCapabilitySnapshot {
                execution_api: BrowserExecutionApiCapabilities {
                    has_abort_controller: true,
                    has_fetch: true,
                    has_webassembly: true,
                },
                dom: BrowserDomCapabilities {
                    has_document: false,
                    has_window: false,
                },
                storage: browser_storage_capabilities_for_host_role(
                    BrowserExecutionHostRole::DedicatedWorker,
                ),
                transport: BrowserTransportCapabilities {
                    has_web_socket: true,
                    has_web_transport: false,
                },
            },
        }
    }

    /// Creates a service-worker probe that remains fail-closed for direct runtime.
    #[must_use]
    pub const fn service_worker() -> Self {
        Self {
            has_global_this: true,
            runtime_context: BrowserRuntimeContext::ServiceWorker,
            host_role: BrowserExecutionHostRole::ServiceWorker,
            capabilities: BrowserCapabilitySnapshot {
                execution_api: BrowserExecutionApiCapabilities {
                    has_abort_controller: true,
                    has_fetch: true,
                    has_webassembly: true,
                },
                dom: BrowserDomCapabilities {
                    has_document: false,
                    has_window: false,
                },
                storage: browser_storage_capabilities_for_host_role(
                    BrowserExecutionHostRole::ServiceWorker,
                ),
                transport: BrowserTransportCapabilities {
                    has_web_socket: true,
                    has_web_transport: false,
                },
            },
        }
    }

    /// Creates a shared-worker probe that remains fail-closed for direct runtime.
    #[must_use]
    pub const fn shared_worker() -> Self {
        Self {
            has_global_this: true,
            runtime_context: BrowserRuntimeContext::SharedWorker,
            host_role: BrowserExecutionHostRole::SharedWorker,
            capabilities: BrowserCapabilitySnapshot {
                execution_api: BrowserExecutionApiCapabilities {
                    has_abort_controller: true,
                    has_fetch: true,
                    has_webassembly: true,
                },
                dom: BrowserDomCapabilities {
                    has_document: false,
                    has_window: false,
                },
                storage: browser_storage_capabilities_for_host_role(
                    BrowserExecutionHostRole::SharedWorker,
                ),
                transport: BrowserTransportCapabilities {
                    has_web_socket: true,
                    has_web_transport: false,
                },
            },
        }
    }
}

const fn browser_storage_capabilities_for_host_role(
    host_role: BrowserExecutionHostRole,
) -> BrowserStorageCapabilities {
    match host_role {
        BrowserExecutionHostRole::BrowserMainThread => BrowserStorageCapabilities {
            has_indexed_db: true,
            has_local_storage: true,
        },
        BrowserExecutionHostRole::DedicatedWorker
        | BrowserExecutionHostRole::ServiceWorker
        | BrowserExecutionHostRole::SharedWorker => BrowserStorageCapabilities {
            has_indexed_db: true,
            has_local_storage: false,
        },
        BrowserExecutionHostRole::NonBrowserOrUnknown => BrowserStorageCapabilities {
            has_indexed_db: false,
            has_local_storage: false,
        },
    }
}

#[cfg(target_arch = "wasm32")]
fn browser_capability_snapshot(global_object: &JsValue) -> BrowserCapabilitySnapshot {
    BrowserCapabilitySnapshot {
        execution_api: BrowserExecutionApiCapabilities {
            has_abort_controller: browser_global_has(global_object, "AbortController"),
            has_fetch: browser_global_has(global_object, "fetch"),
            has_webassembly: browser_global_has(global_object, "WebAssembly"),
        },
        dom: BrowserDomCapabilities {
            has_document: browser_global_has(global_object, "document"),
            has_window: browser_global_has(global_object, "window"),
        },
        storage: BrowserStorageCapabilities {
            has_indexed_db: browser_global_has(global_object, "indexedDB"),
            has_local_storage: browser_global_has(global_object, "localStorage"),
        },
        transport: BrowserTransportCapabilities {
            has_web_socket: browser_global_has(global_object, "WebSocket"),
            has_web_transport: browser_global_has(global_object, "WebTransport"),
        },
    }
}

#[cfg(target_arch = "wasm32")]
fn browser_global_has(global_object: &JsValue, key: &str) -> bool {
    Reflect::has(global_object, &JsValue::from_str(key)).unwrap_or(false)
}

#[cfg(target_arch = "wasm32")]
fn browser_global_constructor_name(global_object: &JsValue) -> Option<String> {
    let constructor = Reflect::get(global_object, &JsValue::from_str("constructor")).ok()?;
    let name = Reflect::get(&constructor, &JsValue::from_str("name")).ok()?;
    name.as_string()
}

#[cfg(target_arch = "wasm32")]
fn detect_browser_execution_probe() -> BrowserExecutionProbe {
    let global_object = global();
    let has_global_this = global_object.is_object();
    let capabilities = browser_capability_snapshot(&global_object);
    let constructor_name = browser_global_constructor_name(&global_object);

    let host_role = match constructor_name.as_deref() {
        Some("ServiceWorkerGlobalScope") => BrowserExecutionHostRole::ServiceWorker,
        Some("SharedWorkerGlobalScope") => BrowserExecutionHostRole::SharedWorker,
        Some("DedicatedWorkerGlobalScope") => BrowserExecutionHostRole::DedicatedWorker,
        _ if capabilities.dom.has_window && capabilities.dom.has_document => {
            BrowserExecutionHostRole::BrowserMainThread
        }
        _ => BrowserExecutionHostRole::NonBrowserOrUnknown,
    };

    let runtime_context = match host_role {
        BrowserExecutionHostRole::BrowserMainThread => BrowserRuntimeContext::BrowserMainThread,
        BrowserExecutionHostRole::DedicatedWorker => BrowserRuntimeContext::DedicatedWorker,
        BrowserExecutionHostRole::ServiceWorker => BrowserRuntimeContext::ServiceWorker,
        BrowserExecutionHostRole::SharedWorker => BrowserRuntimeContext::SharedWorker,
        BrowserExecutionHostRole::NonBrowserOrUnknown => BrowserRuntimeContext::Unknown,
    };

    BrowserExecutionProbe {
        has_global_this,
        runtime_context,
        host_role,
        capabilities,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn detect_browser_execution_probe() -> BrowserExecutionProbe {
    BrowserExecutionProbe::non_browser()
}

fn browser_runtime_support_diagnostics(
    probe: BrowserExecutionProbe,
    supported: bool,
    support_class: BrowserRuntimeSupportClass,
    reason: BrowserRuntimeSupportReason,
    message: &str,
    guidance: &[&str],
) -> BrowserRuntimeSupportDiagnostics {
    BrowserRuntimeSupportDiagnostics {
        supported,
        support_class,
        runtime_context: probe.runtime_context,
        reason,
        message: message.to_string(),
        guidance: guidance.iter().map(|entry| (*entry).to_string()).collect(),
        capabilities: probe.capabilities,
    }
}

fn browser_runtime_support_missing_global_this(
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSupportDiagnostics {
    browser_runtime_support_diagnostics(
        probe,
        false,
        BrowserRuntimeSupportClass::Unsupported,
        BrowserRuntimeSupportReason::MissingGlobalThis,
        "Rust Browser Edition runtime inspection could not find a browser global object.",
        &[
            "Run this inspection from a browser main-thread or dedicated-worker entrypoint.",
            "Use the maintained Rust browser fixture when validating browser support outside a browser host.",
        ],
    )
}

fn browser_runtime_support_not_yet_shipped(
    probe: BrowserExecutionProbe,
    reason: BrowserRuntimeSupportReason,
) -> BrowserRuntimeSupportDiagnostics {
    let (message, guidance) = match reason {
        BrowserRuntimeSupportReason::ServiceWorkerNotYetShipped => (
            "Rust Browser Edition does not yet ship a service-worker direct-runtime lane.",
            &[
                "Keep Rust Browser Edition runtime creation out of service-worker hosts; the direct-runtime lane is intentionally fail-closed today.",
                "Use the bounded service-worker broker helpers for registration, durable handoff, and fallback orchestration instead of widening the direct-runtime claim.",
            ][..],
        ),
        BrowserRuntimeSupportReason::SharedWorkerNotYetShipped => (
            "Rust Browser Edition does not yet ship a shared-worker direct-runtime lane.",
            &[
                "Keep Rust Browser Edition runtime creation out of shared-worker hosts; the direct-runtime lane is intentionally fail-closed today.",
                "Use the bounded shared-worker coordinator helpers from a browser main-thread or dedicated-worker caller instead of widening the direct-runtime claim.",
            ][..],
        ),
        BrowserRuntimeSupportReason::MissingGlobalThis
        | BrowserRuntimeSupportReason::UnsupportedRuntimeContext
        | BrowserRuntimeSupportReason::MissingWebAssembly
        | BrowserRuntimeSupportReason::Supported => {
            unreachable!("only not-yet-shipped reasons are valid here")
        }
    };
    browser_runtime_support_diagnostics(
        probe,
        false,
        BrowserRuntimeSupportClass::Unsupported,
        reason,
        message,
        guidance,
    )
}

fn browser_runtime_support_unsupported_context(
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSupportDiagnostics {
    browser_runtime_support_diagnostics(
        probe,
        false,
        BrowserRuntimeSupportClass::Unsupported,
        BrowserRuntimeSupportReason::UnsupportedRuntimeContext,
        "Rust Browser Edition inspection only recognizes browser main-thread and dedicated-worker direct-runtime contexts.",
        &[
            "Move the call into a browser main-thread or dedicated-worker entrypoint before expecting a direct runtime lane.",
        ],
    )
}

fn browser_runtime_support_missing_webassembly(
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSupportDiagnostics {
    browser_runtime_support_diagnostics(
        probe,
        false,
        BrowserRuntimeSupportClass::Unsupported,
        BrowserRuntimeSupportReason::MissingWebAssembly,
        "Rust Browser Edition runtime inspection found no WebAssembly support in the current host.",
        &[
            "Enable WebAssembly in the target browser/runtime before expecting a direct runtime lane.",
        ],
    )
}

fn browser_runtime_support_supported(
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSupportDiagnostics {
    let message = match probe.runtime_context {
        BrowserRuntimeContext::BrowserMainThread => {
            "Rust Browser Edition runtime inspection found a browser main-thread direct-runtime context."
        }
        BrowserRuntimeContext::DedicatedWorker => {
            "Rust Browser Edition runtime inspection found a dedicated-worker direct-runtime context."
        }
        BrowserRuntimeContext::ServiceWorker
        | BrowserRuntimeContext::SharedWorker
        | BrowserRuntimeContext::Unknown => {
            unreachable!(
                "supported browser runtime inspection requires a shipped direct-runtime context"
            )
        }
    };
    browser_runtime_support_diagnostics(
        probe,
        true,
        BrowserRuntimeSupportClass::DirectRuntimeSupported,
        BrowserRuntimeSupportReason::Supported,
        message,
        &[],
    )
}

fn browser_runtime_support_from_probe(
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSupportDiagnostics {
    if !probe.has_global_this {
        return browser_runtime_support_missing_global_this(probe);
    }

    match probe.host_role {
        BrowserExecutionHostRole::ServiceWorker => browser_runtime_support_not_yet_shipped(
            probe,
            BrowserRuntimeSupportReason::ServiceWorkerNotYetShipped,
        ),
        BrowserExecutionHostRole::SharedWorker => browser_runtime_support_not_yet_shipped(
            probe,
            BrowserRuntimeSupportReason::SharedWorkerNotYetShipped,
        ),
        BrowserExecutionHostRole::BrowserMainThread
        | BrowserExecutionHostRole::DedicatedWorker
        | BrowserExecutionHostRole::NonBrowserOrUnknown => {
            if probe.runtime_context == BrowserRuntimeContext::Unknown {
                return browser_runtime_support_unsupported_context(probe);
            }

            if !probe.capabilities.execution_api.has_webassembly {
                return browser_runtime_support_missing_webassembly(probe);
            }

            browser_runtime_support_supported(probe)
        }
    }
}

const fn browser_execution_direct_lane_for_host_role(
    host_role: BrowserExecutionHostRole,
) -> Option<BrowserExecutionLane> {
    match host_role {
        BrowserExecutionHostRole::BrowserMainThread => {
            Some(BrowserExecutionLane::BrowserMainThreadDirectRuntime)
        }
        BrowserExecutionHostRole::DedicatedWorker => {
            Some(BrowserExecutionLane::DedicatedWorkerDirectRuntime)
        }
        BrowserExecutionHostRole::ServiceWorker
        | BrowserExecutionHostRole::SharedWorker
        | BrowserExecutionHostRole::NonBrowserOrUnknown => None,
    }
}

fn browser_execution_downgrade_order(
    host_role: BrowserExecutionHostRole,
) -> Vec<BrowserExecutionLane> {
    browser_execution_direct_lane_for_host_role(host_role).map_or_else(
        || vec![BrowserExecutionLane::Unsupported],
        |direct| vec![direct, BrowserExecutionLane::Unsupported],
    )
}

fn browser_execution_reason_from_support(
    support: &BrowserRuntimeSupportDiagnostics,
    host_role: BrowserExecutionHostRole,
) -> BrowserExecutionReasonCode {
    match support.reason {
        BrowserRuntimeSupportReason::MissingGlobalThis => {
            BrowserExecutionReasonCode::MissingGlobalThis
        }
        BrowserRuntimeSupportReason::ServiceWorkerNotYetShipped => {
            BrowserExecutionReasonCode::ServiceWorkerDirectRuntimeNotShipped
        }
        BrowserRuntimeSupportReason::SharedWorkerNotYetShipped => {
            BrowserExecutionReasonCode::SharedWorkerDirectRuntimeNotShipped
        }
        BrowserRuntimeSupportReason::UnsupportedRuntimeContext => {
            if host_role == BrowserExecutionHostRole::NonBrowserOrUnknown {
                BrowserExecutionReasonCode::NonBrowserRuntime
            } else {
                BrowserExecutionReasonCode::UnsupportedRuntimeContext
            }
        }
        BrowserRuntimeSupportReason::MissingWebAssembly => {
            BrowserExecutionReasonCode::MissingWebAssembly
        }
        BrowserRuntimeSupportReason::Supported => BrowserExecutionReasonCode::Supported,
    }
}

fn browser_execution_repro_command() -> String {
    "PATH=/usr/bin:$PATH bash scripts/validate_rust_browser_consumer.sh".to_string()
}

fn browser_execution_host_mismatch_message(lane_id: BrowserExecutionLane) -> String {
    match lane_id {
        BrowserExecutionLane::BrowserMainThreadDirectRuntime => {
            "lane.browser.main_thread.direct_runtime only applies when Rust Browser Edition is running on the browser main thread."
                .to_string()
        }
        BrowserExecutionLane::DedicatedWorkerDirectRuntime => {
            "lane.browser.dedicated_worker.direct_runtime only applies when Rust Browser Edition is already executing inside a dedicated worker."
                .to_string()
        }
        BrowserExecutionLane::Unsupported => {
            "lane.unsupported is the terminal fail-closed lane and is only selected after a truthful downgrade."
                .to_string()
        }
    }
}

fn browser_execution_host_mismatch_guidance(lane_id: BrowserExecutionLane) -> Vec<String> {
    match lane_id {
        BrowserExecutionLane::BrowserMainThreadDirectRuntime => vec![
            "Initialize the Rust browser surface from a browser main-thread entrypoint before pinning this lane."
                .to_string(),
        ],
        BrowserExecutionLane::DedicatedWorkerDirectRuntime => vec![
            "Move the Rust browser surface into a dedicated-worker entrypoint before pinning this lane."
                .to_string(),
        ],
        BrowserExecutionLane::Unsupported => vec![
            "Treat lane.unsupported as the terminal fail-closed lane when no truthful direct-runtime browser lane remains."
                .to_string(),
        ],
    }
}

fn browser_execution_missing_prerequisite_message(lane_id: BrowserExecutionLane) -> String {
    match lane_id {
        BrowserExecutionLane::Unsupported => {
            "lane.unsupported remains the terminal fail-closed fallback if the current direct-runtime lane loses truthful prerequisites."
                .to_string()
        }
        BrowserExecutionLane::BrowserMainThreadDirectRuntime
        | BrowserExecutionLane::DedicatedWorkerDirectRuntime => {
            format!(
                "{} matches the current host role but is unavailable until the required Browser Edition prerequisites are restored.",
                match lane_id {
                    BrowserExecutionLane::BrowserMainThreadDirectRuntime => {
                        "lane.browser.main_thread.direct_runtime"
                    }
                    BrowserExecutionLane::DedicatedWorkerDirectRuntime => {
                        "lane.browser.dedicated_worker.direct_runtime"
                    }
                    BrowserExecutionLane::Unsupported => unreachable!(),
                }
            )
        }
    }
}

fn browser_execution_missing_prerequisite_guidance(lane_id: BrowserExecutionLane) -> Vec<String> {
    match lane_id {
        BrowserExecutionLane::Unsupported => vec![
            "Expect Rust Browser Edition to demote here instead of pretending a direct-runtime lane exists when prerequisites disappear."
                .to_string(),
        ],
        BrowserExecutionLane::BrowserMainThreadDirectRuntime
        | BrowserExecutionLane::DedicatedWorkerDirectRuntime => vec![
            "Restore the missing Browser Edition prerequisites before pinning this lane again."
                .to_string(),
        ],
    }
}

fn browser_execution_preferred_lane_mismatch(
    preferred_lane: BrowserExecutionLane,
    selected_lane: BrowserExecutionLane,
    host_role: BrowserExecutionHostRole,
    direct_lane_for_host: Option<BrowserExecutionLane>,
    reason_code: BrowserExecutionReasonCode,
) -> (String, Vec<String>) {
    if preferred_lane != BrowserExecutionLane::Unsupported
        && Some(preferred_lane) != direct_lane_for_host
    {
        return (
            format!(
                "Preferred lane {} is not truthful for host role {}, so Rust Browser Edition stayed on {}.",
                preferred_lane.as_str(),
                host_role.as_str(),
                selected_lane.as_str(),
            ),
            vec![format!(
                "Use {} for this host role, or switch entrypoints before pinning {}.",
                selected_lane.as_str(),
                preferred_lane.as_str(),
            )],
        );
    }

    if selected_lane == BrowserExecutionLane::Unsupported {
        return (
            format!(
                "Preferred lane {} could not be selected because Rust Browser Edition currently reports {} and stayed on {}.",
                preferred_lane.as_str(),
                reason_code.as_str(),
                selected_lane.as_str(),
            ),
            vec![format!(
                "Restore the reported Browser Edition prerequisites before pinning {} again.",
                preferred_lane.as_str(),
            )],
        );
    }

    (
        format!(
            "Preferred lane {} is a lower-priority fail-closed fallback, so Rust Browser Edition stayed on {}.",
            preferred_lane.as_str(),
            selected_lane.as_str(),
        ),
        vec![format!(
            "Only pin {} when you intentionally want the fail-closed fallback lane.",
            preferred_lane.as_str(),
        )],
    )
}

struct BrowserExecutionLaneCandidateInput {
    lane_id: BrowserExecutionLane,
    host_role: BrowserExecutionHostRole,
    support_class: BrowserRuntimeSupportClass,
    available: bool,
    selected: bool,
    reason_code: BrowserExecutionReasonCode,
    message: String,
    guidance: Vec<String>,
}

fn create_browser_execution_lane_candidate(
    input: BrowserExecutionLaneCandidateInput,
) -> BrowserExecutionLaneCandidate {
    BrowserExecutionLaneCandidate {
        lane_id: input.lane_id,
        lane_kind: input.lane_id.lane_kind(),
        lane_rank: input.lane_id.lane_rank(),
        host_role: input.host_role,
        support_class: input.support_class,
        fallback_lane_id: input.lane_id.fallback_lane(),
        available: input.available,
        selected: input.selected,
        reason_code: input.reason_code,
        message: input.message,
        guidance: input.guidance,
    }
}

fn browser_execution_candidates(
    selected_lane: BrowserExecutionLane,
    host_role: BrowserExecutionHostRole,
    support_class: BrowserRuntimeSupportClass,
    selected_reason_code: BrowserExecutionReasonCode,
    selected_message: &str,
    selected_guidance: &[String],
) -> Vec<BrowserExecutionLaneCandidate> {
    let direct_lane_for_host = browser_execution_direct_lane_for_host_role(host_role);
    let lane_ids = [
        BrowserExecutionLane::BrowserMainThreadDirectRuntime,
        BrowserExecutionLane::DedicatedWorkerDirectRuntime,
        BrowserExecutionLane::Unsupported,
    ];

    lane_ids
        .into_iter()
        .map(|lane_id| {
            if lane_id == selected_lane {
                return create_browser_execution_lane_candidate(
                    BrowserExecutionLaneCandidateInput {
                        lane_id,
                        host_role,
                        support_class,
                        available: true,
                        selected: true,
                        reason_code: selected_reason_code,
                        message: selected_message.to_string(),
                        guidance: selected_guidance.to_vec(),
                    },
                );
            }

            let prerequisite_missing = if lane_id == BrowserExecutionLane::Unsupported {
                selected_lane != BrowserExecutionLane::Unsupported
            } else {
                direct_lane_for_host == Some(lane_id)
                    && selected_lane == BrowserExecutionLane::Unsupported
            };

            if prerequisite_missing {
                return create_browser_execution_lane_candidate(
                    BrowserExecutionLaneCandidateInput {
                        lane_id,
                        host_role,
                        support_class,
                        available: false,
                        selected: false,
                        reason_code: BrowserExecutionReasonCode::CandidatePrerequisiteMissing,
                        message: browser_execution_missing_prerequisite_message(lane_id),
                        guidance: browser_execution_missing_prerequisite_guidance(lane_id),
                    },
                );
            }

            create_browser_execution_lane_candidate(BrowserExecutionLaneCandidateInput {
                lane_id,
                host_role,
                support_class,
                available: false,
                selected: false,
                reason_code: BrowserExecutionReasonCode::CandidateHostRoleMismatch,
                message: browser_execution_host_mismatch_message(lane_id),
                guidance: browser_execution_host_mismatch_guidance(lane_id),
            })
        })
        .collect()
}

fn build_browser_execution_ladder_from_probe(
    preferred_lane: Option<BrowserExecutionLane>,
    probe: BrowserExecutionProbe,
) -> BrowserExecutionLadderDiagnostics {
    let runtime_support = browser_runtime_support_from_probe(probe);
    let host_role = probe.host_role;
    let direct_lane_for_host = browser_execution_direct_lane_for_host_role(host_role);
    let selected_lane = runtime_support
        .supported
        .then_some(direct_lane_for_host)
        .flatten()
        .unwrap_or(BrowserExecutionLane::Unsupported);
    let reason_code = browser_execution_reason_from_support(&runtime_support, host_role);
    let mut message = runtime_support.message.clone();
    let mut guidance = runtime_support.guidance.clone();

    if let Some(preferred_lane) = preferred_lane.filter(|lane| *lane != selected_lane) {
        let (mismatch_message, mismatch_guidance) = browser_execution_preferred_lane_mismatch(
            preferred_lane,
            selected_lane,
            host_role,
            direct_lane_for_host,
            reason_code,
        );
        message = format!("{message} {mismatch_message}");
        guidance.extend(mismatch_guidance);
    }

    let support_class = runtime_support.support_class;
    let candidates = browser_execution_candidates(
        selected_lane,
        host_role,
        support_class,
        reason_code,
        &message,
        &guidance,
    );
    let capabilities = runtime_support.capabilities;

    BrowserExecutionLadderDiagnostics {
        supported: selected_lane != BrowserExecutionLane::Unsupported,
        preferred_lane,
        selected_lane,
        lane_kind: selected_lane.lane_kind(),
        lane_rank: selected_lane.lane_rank(),
        host_role,
        support_class,
        runtime_context: runtime_support.runtime_context,
        reason_code,
        message,
        guidance,
        fallback_lane_id: selected_lane.fallback_lane(),
        downgrade_order: browser_execution_downgrade_order(host_role),
        repro_command: browser_execution_repro_command(),
        candidates,
        runtime_support,
        capabilities,
    }
}

fn browser_service_worker_broker_downgrade_order() -> Vec<BrowserWorkerFallbackTarget> {
    vec![
        BrowserWorkerFallbackTarget::DedicatedWorkerDirectRuntime,
        BrowserWorkerFallbackTarget::BrowserMainThreadDirectRuntime,
        BrowserWorkerFallbackTarget::BridgeFallback,
    ]
}

fn browser_shared_worker_coordinator_downgrade_order(
    host_role: BrowserExecutionHostRole,
) -> Vec<BrowserWorkerFallbackTarget> {
    let mut targets = Vec::new();
    if host_role == BrowserExecutionHostRole::DedicatedWorker {
        targets.push(BrowserWorkerFallbackTarget::DedicatedWorkerDirectRuntime);
    }
    if host_role == BrowserExecutionHostRole::BrowserMainThread {
        targets.push(BrowserWorkerFallbackTarget::BrowserMainThreadDirectRuntime);
    }
    if !targets.contains(&BrowserWorkerFallbackTarget::DedicatedWorkerDirectRuntime) {
        targets.push(BrowserWorkerFallbackTarget::DedicatedWorkerDirectRuntime);
    }
    if !targets.contains(&BrowserWorkerFallbackTarget::BrowserMainThreadDirectRuntime) {
        targets.push(BrowserWorkerFallbackTarget::BrowserMainThreadDirectRuntime);
    }
    targets.push(BrowserWorkerFallbackTarget::BridgeFallback);
    targets
}

fn browser_service_worker_broker_support_from_probe(
    probe: BrowserExecutionProbe,
) -> BrowserServiceWorkerBrokerSupportDiagnostics {
    let runtime_support = browser_runtime_support_from_probe(probe);
    let capabilities = runtime_support.capabilities;
    let downgrade_order = browser_service_worker_broker_downgrade_order();
    let fallback_target = downgrade_order[0];
    let direct_runtime_reason = runtime_support.reason;
    let direct_execution_reason_code =
        browser_execution_reason_from_support(&runtime_support, probe.host_role);
    let (supported, reason, message, guidance) = if probe.host_role
        != BrowserExecutionHostRole::ServiceWorker
    {
        (
            false,
            BrowserServiceWorkerBrokerSupportReason::ServiceWorkerApiMissing,
            "Rust Browser Edition service-worker broker preflight only admits service-worker hosts."
                .to_string(),
            vec![
                "Call the bounded broker surface only from a service-worker entrypoint."
                    .to_string(),
                format!(
                    "Keep direct BrowserRuntime creation on {} or {} when broker admission is unavailable.",
                    BrowserExecutionLane::DedicatedWorkerDirectRuntime.as_str(),
                    BrowserExecutionLane::BrowserMainThreadDirectRuntime.as_str()
                ),
            ],
        )
    } else if !probe.capabilities.storage.has_indexed_db {
        (
            false,
            BrowserServiceWorkerBrokerSupportReason::DurableStoreUnavailableForRestartableProfile,
            "Rust Browser Edition service-worker broker preflight found no durable store for the default restartable broker profile."
                .to_string(),
            vec![
                "Restore IndexedDB-backed durability before claiming restartable broker progress."
                    .to_string(),
                "Downgrade explicitly instead of pretending restartability without a durable substrate."
                    .to_string(),
            ],
        )
    } else {
        (
            true,
            BrowserServiceWorkerBrokerSupportReason::Supported,
            "Rust Browser Edition service-worker broker preflight found a bounded broker host surface; direct runtime creation remains fail-closed and work must hand off explicitly."
                .to_string(),
            vec![
                "Keep direct BrowserRuntime creation out of the service-worker host itself."
                    .to_string(),
                "Treat registration-scope and capability-manifest checks as explicit broker admission work on the JS helper surface."
                    .to_string(),
            ],
        )
    };

    BrowserServiceWorkerBrokerSupportDiagnostics {
        supported,
        contract_id: BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID,
        requested_lane: BROWSER_SERVICE_WORKER_BROKER_LANE,
        fallback_target,
        fallback_lane_id: fallback_target.fallback_lane_id(),
        downgrade_order,
        host_role: probe.host_role,
        runtime_context: runtime_support.runtime_context,
        reason,
        message,
        guidance,
        direct_runtime_reason,
        direct_execution_reason_code,
        runtime_support,
        capabilities,
    }
}

fn browser_shared_worker_coordinator_support_from_probe(
    probe: BrowserExecutionProbe,
) -> BrowserSharedWorkerCoordinatorSupportDiagnostics {
    let runtime_support = browser_runtime_support_from_probe(probe);
    let capabilities = runtime_support.capabilities;
    let downgrade_order = browser_shared_worker_coordinator_downgrade_order(probe.host_role);
    let fallback_target = downgrade_order[0];
    let direct_runtime_reason = BrowserRuntimeSupportReason::SharedWorkerNotYetShipped;
    let direct_execution_reason_code =
        BrowserExecutionReasonCode::SharedWorkerDirectRuntimeNotShipped;
    let (supported, reason, message, guidance) = match probe.host_role {
        BrowserExecutionHostRole::BrowserMainThread | BrowserExecutionHostRole::DedicatedWorker => (
            true,
            BrowserSharedWorkerCoordinatorSupportReason::Supported,
            "Rust Browser Edition shared-worker coordinator preflight found a truthful caller host; direct BrowserRuntime creation inside the shared-worker host remains fail-closed."
                .to_string(),
            vec![
                "Call the bounded shared-worker coordinator only from a browser main-thread or dedicated-worker caller."
                    .to_string(),
                "Treat same-origin script resolution, admission tuple checks, and protocol negotiation as explicit JS helper responsibilities."
                    .to_string(),
            ],
        ),
        _ => (
            false,
            BrowserSharedWorkerCoordinatorSupportReason::SharedWorkerApiMissing,
            "Rust Browser Edition shared-worker coordinator preflight only admits browser main-thread or dedicated-worker callers."
                .to_string(),
            vec![
                "Move the coordinator attach flow into a browser main-thread or dedicated-worker caller before expecting a bounded coordinator surface."
                    .to_string(),
                "Keep direct BrowserRuntime creation fail-closed inside the shared-worker host itself."
                    .to_string(),
            ],
        ),
    };

    BrowserSharedWorkerCoordinatorSupportDiagnostics {
        supported,
        contract_id: BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID,
        requested_lane: BROWSER_SHARED_WORKER_COORDINATOR_LANE,
        fallback_target,
        fallback_lane_id: fallback_target.fallback_lane_id(),
        downgrade_order,
        host_role: probe.host_role,
        runtime_context: runtime_support.runtime_context,
        reason,
        message,
        guidance,
        direct_runtime_reason,
        direct_execution_reason_code,
        runtime_support,
        capabilities,
    }
}

/// Error returned when the preview Rust browser runtime cannot be constructed.
#[cfg(feature = "full-runtime")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserRuntimeBuildError {
    /// The current host truthfully fail-closed to `lane.unsupported`.
    Unsupported {
        /// Execution-ladder diagnostics that explain the fail-closed decision.
        execution_ladder: BrowserExecutionLadderDiagnostics,
        /// Human-readable explanation preserved for quick surfacing.
        message: String,
    },
    /// Runtime handle creation failed at the dispatcher boundary.
    RuntimeCreate {
        /// Execution-ladder diagnostics in effect when creation failed.
        execution_ladder: BrowserExecutionLadderDiagnostics,
        /// Boundary-level error returned by the dispatcher.
        source: WasmDispatchError,
    },
}

#[cfg(feature = "full-runtime")]
impl std::fmt::Display for BrowserRuntimeBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported { message, .. } => f.write_str(message),
            Self::RuntimeCreate { source, .. } => {
                write!(
                    f,
                    "failed to create preview browser runtime handle: {source}"
                )
            }
        }
    }
}

#[cfg(feature = "full-runtime")]
impl std::error::Error for BrowserRuntimeBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unsupported { .. } => None,
            Self::RuntimeCreate { source, .. } => Some(source),
        }
    }
}

#[cfg(feature = "full-runtime")]
impl BrowserRuntimeBuildError {
    /// Returns the browser execution-ladder diagnostics associated with this failure.
    #[must_use]
    pub fn execution_ladder(&self) -> &BrowserExecutionLadderDiagnostics {
        match self {
            Self::Unsupported {
                execution_ladder, ..
            }
            | Self::RuntimeCreate {
                execution_ladder, ..
            } => execution_ladder,
        }
    }
}

#[cfg(feature = "full-runtime")]
#[derive(Debug)]
struct BrowserRuntimeInner {
    dispatcher: RefCell<WasmExportDispatcher>,
    runtime_handle: WasmHandleRef,
    consumer_version: Option<WasmAbiVersion>,
    execution_ladder: BrowserExecutionLadderDiagnostics,
}

/// Dispatcher-backed preview runtime for Rust-authored browser consumers.
///
/// This is intentionally narrower than the native [`Runtime`]: it provides a
/// truthful browser entrypoint over the wasm ABI dispatcher instead of
/// pretending the browser already has full native-thread runtime parity.
#[cfg(feature = "full-runtime")]
#[derive(Debug, Clone)]
pub struct BrowserRuntime {
    inner: Rc<BrowserRuntimeInner>,
}

#[cfg(feature = "full-runtime")]
impl BrowserRuntime {
    fn new(
        dispatcher: WasmExportDispatcher,
        runtime_handle: WasmHandleRef,
        consumer_version: Option<WasmAbiVersion>,
        execution_ladder: BrowserExecutionLadderDiagnostics,
    ) -> Self {
        Self {
            inner: Rc::new(BrowserRuntimeInner {
                dispatcher: RefCell::new(dispatcher),
                runtime_handle,
                consumer_version,
                execution_ladder,
            }),
        }
    }

    /// Returns the browser runtime handle exported through the wasm dispatcher.
    #[must_use]
    pub fn runtime_handle(&self) -> WasmHandleRef {
        self.inner.runtime_handle
    }

    /// Returns the consumer ABI version used for boundary calls, if pinned.
    #[must_use]
    pub fn consumer_version(&self) -> Option<WasmAbiVersion> {
        self.inner.consumer_version
    }

    /// Returns the execution-ladder diagnostics used to select this runtime.
    #[must_use]
    pub fn execution_ladder(&self) -> &BrowserExecutionLadderDiagnostics {
        &self.inner.execution_ladder
    }

    /// Returns a snapshot of dispatcher state for leak detection and observability.
    #[must_use]
    pub fn dispatcher_diagnostics(&self) -> WasmDispatcherDiagnostics {
        self.inner.dispatcher.borrow().diagnostic_snapshot()
    }

    /// Enters a child scope beneath the runtime handle.
    pub fn enter_scope(&self, label: Option<&str>) -> Result<WasmHandleRef, WasmDispatchError> {
        let mut dispatcher = self.inner.dispatcher.borrow_mut();
        dispatcher.scope_enter(
            &WasmScopeEnterBuilder::new(self.runtime_handle())
                .label(label.unwrap_or("root"))
                .build(),
            self.consumer_version(),
        )
    }

    /// Closes a previously entered child scope.
    pub fn close_scope(
        &self,
        scope: &WasmHandleRef,
    ) -> Result<WasmAbiOutcomeEnvelope, WasmDispatchError> {
        self.inner
            .dispatcher
            .borrow_mut()
            .scope_close(scope, self.consumer_version())
    }

    /// Closes the runtime and drains all remaining child handles.
    pub fn close(&self) -> Result<WasmAbiOutcomeEnvelope, WasmDispatchError> {
        self.inner
            .dispatcher
            .borrow_mut()
            .runtime_close(&self.inner.runtime_handle, self.consumer_version())
    }
}

/// No-throw preview browser runtime selection result.
#[cfg(feature = "full-runtime")]
#[derive(Debug, Clone)]
pub struct BrowserRuntimeSelectionResult {
    /// Truthful execution-ladder diagnostics for the current host.
    pub execution_ladder: BrowserExecutionLadderDiagnostics,
    /// Constructed preview runtime, when the selected lane is supported.
    pub runtime: Option<BrowserRuntime>,
    /// Structured failure, when construction fail-closes.
    pub error: Option<BrowserRuntimeBuildError>,
}

#[cfg(feature = "full-runtime")]
impl BrowserRuntimeSelectionResult {
    /// Returns `true` when a preview runtime was constructed successfully.
    #[must_use]
    pub fn runtime_available(&self) -> bool {
        self.runtime.is_some()
    }
}

#[cfg(feature = "full-runtime")]
fn build_browser_runtime_selection_from_probe(
    preferred_lane: Option<BrowserExecutionLane>,
    consumer_version: Option<WasmAbiVersion>,
    abort_mode: WasmAbortPropagationMode,
    probe: BrowserExecutionProbe,
) -> BrowserRuntimeSelectionResult {
    build_browser_runtime_selection_with_dispatcher_from_probe(
        preferred_lane,
        consumer_version,
        abort_mode,
        probe,
        WasmExportDispatcher::new(),
    )
}

#[cfg(feature = "full-runtime")]
fn build_browser_runtime_selection_with_dispatcher_from_probe(
    preferred_lane: Option<BrowserExecutionLane>,
    consumer_version: Option<WasmAbiVersion>,
    abort_mode: WasmAbortPropagationMode,
    probe: BrowserExecutionProbe,
    dispatcher: WasmExportDispatcher,
) -> BrowserRuntimeSelectionResult {
    let execution_ladder = build_browser_execution_ladder_from_probe(preferred_lane, probe);

    if !execution_ladder.supported {
        return BrowserRuntimeSelectionResult {
            runtime: None,
            error: Some(BrowserRuntimeBuildError::Unsupported {
                message: execution_ladder.message.clone(),
                execution_ladder: execution_ladder.clone(),
            }),
            execution_ladder,
        };
    }

    let mut dispatcher = dispatcher.with_abort_mode(abort_mode);
    match dispatcher.runtime_create(consumer_version) {
        Ok(runtime_handle) => BrowserRuntimeSelectionResult {
            runtime: Some(BrowserRuntime::new(
                dispatcher,
                runtime_handle,
                consumer_version,
                execution_ladder.clone(),
            )),
            error: None,
            execution_ladder,
        },
        Err(source) => BrowserRuntimeSelectionResult {
            runtime: None,
            error: Some(BrowserRuntimeBuildError::RuntimeCreate {
                execution_ladder: execution_ladder.clone(),
                source,
            }),
            execution_ladder,
        },
    }
}

/// Preview builder for Rust-authored browser runtime construction.
#[cfg(feature = "full-runtime")]
#[derive(Debug, Clone)]
pub struct BrowserRuntimeBuilder {
    preferred_lane: Option<BrowserExecutionLane>,
    consumer_version: Option<WasmAbiVersion>,
    abort_mode: WasmAbortPropagationMode,
}

#[cfg(feature = "full-runtime")]
impl Default for BrowserRuntimeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "full-runtime")]
impl BrowserRuntimeBuilder {
    /// Creates a preview browser runtime builder with automatic lane negotiation.
    #[must_use]
    pub fn new() -> Self {
        Self {
            preferred_lane: None,
            consumer_version: None,
            abort_mode: WasmAbortPropagationMode::Bidirectional,
        }
    }

    /// Requests an explicit browser execution lane.
    #[must_use]
    pub fn preferred_lane(mut self, lane: BrowserExecutionLane) -> Self {
        self.preferred_lane = Some(lane);
        self
    }

    /// Restores automatic truthful lane negotiation.
    #[must_use]
    pub fn automatic_lane(mut self) -> Self {
        self.preferred_lane = None;
        self
    }

    /// Pins the consumer ABI version used for dispatcher boundary calls.
    #[must_use]
    pub fn consumer_version(mut self, version: WasmAbiVersion) -> Self {
        self.consumer_version = Some(version);
        self
    }

    /// Configures abort propagation semantics for the preview runtime dispatcher.
    #[must_use]
    pub fn abort_mode(mut self, mode: WasmAbortPropagationMode) -> Self {
        self.abort_mode = mode;
        self
    }

    /// Returns the truthful execution ladder for the current host and builder options.
    #[must_use]
    pub fn inspect_execution_ladder(self) -> BrowserExecutionLadderDiagnostics {
        build_browser_execution_ladder_from_probe(
            self.preferred_lane,
            detect_browser_execution_probe(),
        )
    }

    /// Returns a no-throw preview browser runtime selection result.
    #[must_use]
    pub fn build_selection(self) -> BrowserRuntimeSelectionResult {
        build_browser_runtime_selection_from_probe(
            self.preferred_lane,
            self.consumer_version,
            self.abort_mode,
            detect_browser_execution_probe(),
        )
    }

    /// Builds a preview browser runtime or returns a structured fail-closed error.
    #[allow(clippy::result_large_err)]
    pub fn build(self) -> Result<BrowserRuntime, BrowserRuntimeBuildError> {
        let selection = self.build_selection();
        match (selection.runtime, selection.error) {
            (Some(runtime), None) => Ok(runtime),
            (None | Some(_), Some(error)) => Err(error),
            (None, None) => Err(BrowserRuntimeBuildError::Unsupported {
                message: selection.execution_ladder.message.clone(),
                execution_ladder: selection.execution_ladder,
            }),
        }
    }
}

/// Builder for constructing an Asupersync [`Runtime`] with custom configuration.
///
/// Use the fluent API to set fields, then call [`build()`](Self::build) to
/// produce a [`Runtime`]. Each setter takes `self` by value and returns `Self`,
/// so the builder cannot be partially consumed.
///
/// # Example
///
/// ```ignore
/// use asupersync::runtime::RuntimeBuilder;
/// use std::time::Duration;
///
/// let runtime = RuntimeBuilder::new()
///     .worker_threads(4)
///     .poll_budget(256)
///     .steal_batch_size(32)
///     .deadline_monitoring(|m| {
///         m.enabled(true)
///          .check_interval(Duration::from_secs(1))
///     })
///     .build()?;
/// ```
#[derive(Clone)]
pub struct RuntimeBuilder {
    config: RuntimeConfig,
    storage_bounds: Option<RuntimeStorageBounds>,
    #[cfg(feature = "full-runtime")]
    required_spawn_authorization: Option<crate::security::key::AuthKey>,
    #[cfg(feature = "full-runtime")]
    spawn_revocations: Option<crate::cx::macaroon::RevocationSet>,
    scoped_cpu_worker_limit: Option<usize>,
    reactor: Option<Arc<dyn Reactor>>,
    io_driver: Option<IoDriverHandle>,
    background_io_driver: bool,
    io_uring_capability_policy: IoUringCapabilityPolicy,
    /// Construct the platform reactor at build time by default
    /// (br-asupersync-1ajbtl).
    platform_reactor: bool,
    timer_driver: Option<TimerDriverHandle>,
    entropy_source: Option<Arc<dyn EntropySource>>,
    host_services: Arc<dyn RuntimeHostServices>,
    /// Set by [`RuntimeBuilder::current_thread`]: `Runtime::block_on` drives
    /// the single worker from the calling thread (GH#58).
    current_thread: bool,
    /// Optional bounded production poll/wake capture, installed before exposure.
    #[cfg(feature = "full-runtime")]
    capture_schedules: bool,
    /// Given to every worker before it starts (asupersync-7yq1pv item 2).
    #[cfg(feature = "full-runtime")]
    scheduler_evidence_sink: Option<Arc<dyn crate::evidence_sink::EvidenceSink>>,
    /// Set once the blocking pool's maximum is chosen explicitly. The default
    /// pool is marked so CPU-bound fan-out ignores its cap (kpmoy5.1.15).
    blocking_sized: bool,
    /// Explicit queue selection without extending the public config structs.
    blocking_queue_policy: BlockingQueuePolicy,
    /// Explicit queue capacity without extending public config structs.
    blocking_admission_policy: BlockingAdmissionPolicy,
    /// Explicit stack size of each blocking-pool thread, without extending public config structs. `None` leaves
    /// the stack to the platform default.
    blocking_thread_stack_size: Option<usize>,
    /// Set by [`RuntimeBuilder::resource_sampling`]: how often a sampler
    /// thread refreshes resource pressure (asupersync-1ir2em).
    resource_sampling: Option<Duration>,
    /// Set by [`RuntimeBuilder::host_supplied`]: require explicit embedder
    /// clock, I/O, and wake-notifier services and forbid silent OS fallbacks.
    #[cfg(not(target_arch = "wasm32"))]
    host_supplied_strict: bool,
    /// Optional embedder wake/parking callback registered during `build()`
    /// before any work is driven.
    #[cfg(not(target_arch = "wasm32"))]
    wake_notifier: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// The builder's on-demand blocking pool maximum; wasm32 and host-supplied
/// profiles without `native-runtime` have no pool threads.
const DEFAULT_BLOCKING_MAX_THREADS: usize =
    if cfg!(any(target_arch = "wasm32", not(feature = "native-runtime"))) {
        0
    } else {
        512
    };

#[cfg(test)]
mod small_storage_tests {
    use super::*;
    use crate::runtime::legacy_profile::{LegacyCaps, LegacyProfile};

    fn profile() -> LegacyProfile {
        LegacyProfile::new(
            LegacyCaps {
                worker_threads: 1,
                thread_stack_bytes: 256 * 1024,
                blocking_max_threads: 0,
                blocking_thread_stack_bytes: 0,
                global_queue_limit: 8,
                blocking_max_queued: 0,
            },
            256 * 1024,
        )
        .caller_driven()
    }

    #[test]
    fn small_storage_rejects_zero_and_excessive_initial_allocations() {
        for index in 0..4 {
            for invalid in [0, RuntimeStorageBounds::MAX_SLOTS + 1, usize::MAX] {
                let mut counts = [8, 2, 4, 16];
                counts[index] = invalid;
                assert!(
                    RuntimeStorageBounds::new(counts[0], counts[1], counts[2], counts[3]).is_none()
                );
            }
        }
        assert!(RuntimeStorageBounds::new(1, 1, 1, 1).is_some());
        let max = RuntimeStorageBounds::MAX_SLOTS;
        assert!(RuntimeStorageBounds::new(max, max, max, max).is_some());
    }

    #[test]
    fn small_storage_changes_actual_initial_arenas_and_bounded_live_trace() {
        let bounds = RuntimeStorageBounds::new(8, 2, 4, 16).unwrap();
        let runtime = profile()
            .with_storage_bounds(bounds)
            .builder()
            .unwrap()
            .enable_platform_reactor(false)
            .build()
            .unwrap();
        {
            let state = runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(state.tasks.capacity(), 8);
            assert_eq!(state.regions.capacity(), 2);
            assert_eq!(state.obligations.capacity(), 4);
        }
        for value in 0..64 {
            let joined = runtime
                .handle()
                .try_spawn(async move { value + 1 })
                .unwrap();
            assert_eq!(runtime.block_on(joined), value + 1);
        }
        assert_eq!(runtime.trace_buffer_capacity(), 16);
        let trace = runtime.trace_snapshot();
        assert!(!trace.is_empty(), "real task lifecycle emits trace events");
        assert!(trace.len() <= 16);
        assert_eq!(
            runtime.shutdown_drained(Duration::from_secs(1)).outcome,
            RootDrainOutcome::Quiescent
        );
    }

    #[test]
    fn small_storage_opt_in_leaves_desktop_hint_normalization_unchanged() {
        let runtime = profile()
            .builder()
            .unwrap()
            .capacity_hints(8, 2, 4)
            .enable_platform_reactor(false)
            .build()
            .unwrap();
        let expected = RuntimeCapacityHints::default();
        assert_eq!(runtime.config().resolved_capacity_hints(), expected);
        let state = runtime
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.tasks.capacity(), expected.task_capacity);
        assert_eq!(state.regions.capacity(), expected.region_capacity);
        assert_eq!(state.obligations.capacity(), expected.obligation_capacity);
        assert_eq!(state.trace_buffer_capacity(), 4096);
    }
}

impl RuntimeBuilder {
    /// Create a new builder with default configuration.
    ///
    /// On native targets it starts with an on-demand blocking pool,
    /// `blocking_threads(0, 512)`: threads start on first use and retire when
    /// idle, so `spawn_blocking` and the `fs` facades leave the async workers.
    /// `blocking_threads(0, 0)` restores the inline fallback.
    #[must_use]
    pub fn new() -> Self {
        let mut config = RuntimeConfig::default();
        config.blocking.max_threads = DEFAULT_BLOCKING_MAX_THREADS;
        Self {
            config,
            storage_bounds: None,
            #[cfg(feature = "full-runtime")]
            required_spawn_authorization: None,
            #[cfg(feature = "full-runtime")]
            spawn_revocations: None,
            scoped_cpu_worker_limit: None,
            reactor: None,
            io_driver: None,
            background_io_driver: false,
            io_uring_capability_policy: IoUringCapabilityPolicy::default(),
            platform_reactor: true,
            timer_driver: None,
            entropy_source: None,
            host_services: default_runtime_host_services(),
            current_thread: false,
            #[cfg(feature = "full-runtime")]
            capture_schedules: false,
            #[cfg(feature = "full-runtime")]
            scheduler_evidence_sink: None,
            blocking_sized: false,
            blocking_queue_policy: BlockingQueuePolicy::Fifo,
            blocking_admission_policy: if cfg!(feature = "native-runtime") {
                BlockingAdmissionPolicy::Unbounded
            } else {
                BlockingAdmissionPolicy::Forbidden
            },
            blocking_thread_stack_size: None,
            resource_sampling: None,
            #[cfg(not(target_arch = "wasm32"))]
            host_supplied_strict: false,
            #[cfg(not(target_arch = "wasm32"))]
            wake_notifier: None,
        }
    }

    /// Creates a preview builder for Rust-authored browser runtime construction.
    ///
    /// The returned builder performs truthful execution-ladder selection and
    /// fail-closes to structured diagnostics when no direct browser-runtime
    /// lane is available.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn browser() -> BrowserRuntimeBuilder {
        BrowserRuntimeBuilder::new()
    }

    /// Set the number of worker threads.
    #[must_use]
    pub fn worker_threads(mut self, n: usize) -> Self {
        self.config.worker_threads = n;
        self
    }

    /// Capture native task dispatch, poll, wake, yield and cancellation-ack events.
    ///
    /// Disabled by default. Enabled capture shares the bounded trace storage
    /// selected by [`Self::trace_storage_profile`] and records worker metadata
    /// separately without changing the canonical trace event schema. Inspect
    /// [`Runtime::schedule_capture_snapshot`] for explicit truncation and
    /// projection errors before attempting production-to-Lab replay.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn capture_schedules(mut self, enabled: bool) -> Self {
        self.capture_schedules = enabled;
        self
    }

    /// Enables opt-in bounded formal lifecycle observation on this runtime.
    ///
    /// Disabled by default (`None`), so disabling observation performs zero
    /// recording and preserves public execution outcomes identically.
    #[must_use]
    pub fn lifecycle_observation(
        mut self,
        config: crate::trace::LifecycleObservationConfig,
    ) -> Self {
        self.config.lifecycle_observation = Some(config);
        self
    }

    /// Explicitly disables bounded formal lifecycle observation.
    #[must_use]
    pub fn disable_lifecycle_observation(mut self) -> Self {
        self.config.lifecycle_observation = None;
        self
    }

    /// Record the scheduling decisions of the Lyapunov governor into `sink`.
    ///
    /// Every worker emits one `scheduler` evidence entry each time it consults
    /// the governor, which is once per scheduling turn (between snapshots the
    /// cached suggestion still counts as a decision), plus the decision
    /// contract's audit entries. Only a runtime with
    /// [`enable_governor`](Self::enable_governor) consults the governor; without
    /// it nothing is recorded. Each entry locks the runtime state for its
    /// snapshot, so this is for audits and debugging, not steady production.
    ///
    /// Task-level budget and cancellation evidence is separate: attach a sink
    /// to a context with [`Cx::with_evidence_sink`](crate::cx::Cx::with_evidence_sink).
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn scheduler_evidence_sink(
        mut self,
        sink: Arc<dyn crate::evidence_sink::EvidenceSink>,
    ) -> Self {
        self.scheduler_evidence_sink = Some(sink);
        self
    }

    /// Samples resource pressure every `interval` on a background thread, so
    /// child region admission and [`Cx::pressure`](crate::cx::Cx::pressure)
    /// react to load (asupersync-1ir2em). Off by default.
    ///
    /// The thread runs
    /// [`ResourceMonitor::process_current_state`](crate::runtime::resource_monitor::ResourceMonitor::process_current_state)
    /// on [`Runtime::resource_monitor`] every interval (at least 100 ms; 1 s
    /// suits most uses) and stops when the runtime is dropped. While it runs:
    /// - every task context the runtime builds carries the monitor's pressure,
    ///   so `Cx::pressure()` reports its headroom instead of `None`;
    /// - child region creation consults the sampled levels: under pressure
    ///   `Low` and `BestEffort` regions are refused, and at `Emergency`
    ///   `Normal` ones too. `Critical` and `High` regions are always admitted;
    /// - the policies that the application installed with
    ///   [`DegradationEngine::add_policy`](crate::runtime::resource_monitor::DegradationEngine::add_policy)
    ///   take effect. None is installed by default.
    ///
    /// The CPU probe reads the load average of the host per online host CPU. In a
    /// container it describes the host, not the container's CPU quota, so a
    /// busy shared host can reach `Emergency` and refuse `Normal`-priority
    /// regions, the default for `open_child_region`. Memory on Linux is measured
    /// against the container's cgroup v2 limit if that is the tightest one.
    /// Descriptors and sockets are those of the process, against its own limit.
    ///
    /// Sampling makes a run depend on real load, so it does not combine with
    /// schedule capture for replay. On wasm32 it does nothing.
    #[must_use]
    pub fn resource_sampling(mut self, interval: Duration) -> Self {
        self.resource_sampling = Some(interval);
        self
    }

    /// Set the host services implementation governing worker ownership and
    /// lifecycle startup.
    ///
    /// Built-in profiles:
    /// - [`NativeThreadHostServices`]: runtime-managed OS worker threads.
    /// - [`CallerDrivenHostServices`] (native): host-driven single worker with
    ///   no runtime-spawned scheduler or monitoring thread. Pair with
    ///   `worker_threads(1)` (or start from [`RuntimeBuilder::caller_driven`]);
    ///   larger worker counts and helper-thread options fail closed at
    ///   [`Self::build`].
    /// - [`BrowserHostServices`]: single worker owned by [`BrowserWorkerPump`].
    #[must_use]
    pub fn host_services(mut self, host_services: Arc<dyn RuntimeHostServices>) -> Self {
        if host_services.kind() == RuntimeHostServicesKind::NativeCallerDriven {
            self.current_thread = true;
        }
        self.host_services = host_services;
        self
    }

    /// Configures the runtime with browser host services for single-worker execution.
    ///
    /// The browser pump owns the worker even when this builder was created by
    /// [`Self::current_thread`]. On native hosts, drive spawned work through
    /// [`Runtime::browser_pump`]; `block_on` polls its entry future without
    /// borrowing the pump's worker or starting a background worker thread.
    #[must_use]
    pub fn browser_host_services(self, host_services: Arc<BrowserHostServices>) -> Self {
        self.host_services(host_services)
    }

    /// Selects the caller-driven topology of `LegacyProfile::caller_driven`: the
    /// [`RuntimeBuilder::current_thread`] driver, but with no background worker
    /// thread. The one worker stays in the driver and only a thread that is
    /// inside `block_on` or a root drain ever runs it.
    ///
    /// It sets no cap. The caller (the profile) states `worker_threads(1)`, which
    /// is required: with any other count the build fails, because the driver is
    /// installed for a single worker only. [`Self::build`] refuses, by name, the
    /// options that would start a helper thread (the deadline monitor, resource
    /// sampling) or that only a worker thread could honour (`on_thread_start`,
    /// `on_thread_stop`). Work spawned through a handle makes no progress until
    /// the next `block_on` or root drain.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub(crate) fn caller_driven_topology(mut self) -> Self {
        self.current_thread = true;
        self.host_services = Arc::new(CallerDrivenHostServices);
        self
    }

    /// Set the runtime-wide admission ceiling for borrowed scoped CPU workers.
    ///
    /// Every [`Cx::scoped_cpu`](crate::cx::Cx::scoped_cpu) call backed by this
    /// runtime retains its own declared worker cap, while all such calls share
    /// this additional global ceiling. A zero limit is normalized to one.
    /// Without this explicit setting, the v0.4.3 per-scope behavior is retained.
    #[must_use]
    pub fn scoped_cpu_worker_limit(mut self, limit: usize) -> Self {
        self.scoped_cpu_worker_limit = Some(limit.max(1));
        self
    }

    /// Selects the spawn admission mode
    /// (br-asupersync-dx-core-api-v2-u1z5hn.1.3).
    ///
    /// `Direct` (default) creates tasks synchronously under the state lock.
    /// `Mailbox` routes spawns through the lock-free spawn mailbox; scheduler
    /// workers admit them at dispatch time. Direct stays the default until
    /// the spawn-throughput bench evidence justifies flipping it.
    #[must_use]
    pub fn spawn_admission(mut self, mode: crate::runtime::config::SpawnAdmissionMode) -> Self {
        self.config.spawn_admission = mode;
        self
    }

    /// Set an explicit worker-to-cohort mapping for locality-aware stealing.
    ///
    /// The mapping must contain exactly one cohort label per worker thread at
    /// build time. Validation happens during [`build`](Self::build), after
    /// worker-thread normalization has been applied.
    #[must_use]
    pub fn worker_cohorts(mut self, worker_to_cohort: impl Into<Vec<usize>>) -> Self {
        self.config.worker_cohort_map = Some(WorkerCohortMapping::new(worker_to_cohort.into()));
        self
    }

    /// Set the scheduler placement mode used with explicit worker cohorts.
    ///
    /// The mode is deterministic and only affects worker victim ordering. Use
    /// [`worker_cohorts`](Self::worker_cohorts) to provide the actual topology.
    #[must_use]
    pub fn scheduler_placement_mode(mut self, mode: SchedulerPlacementMode) -> Self {
        self.config.scheduler_placement_mode = mode;
        self
    }

    /// Set the response policy for obligation leaks.
    #[must_use]
    pub fn obligation_leak_response(
        mut self,
        response: crate::runtime::config::ObligationLeakResponse,
    ) -> Self {
        self.config.obligation_leak_response = response;
        self
    }

    /// Set the worker thread stack size.
    #[must_use]
    pub fn thread_stack_size(mut self, size: usize) -> Self {
        self.config.thread_stack_size = size;
        self
    }

    /// Set the worker thread name prefix.
    #[must_use]
    pub fn thread_name_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.config.thread_name_prefix = prefix.into();
        self
    }

    /// Set the global queue limit (0 = unbounded).
    #[must_use]
    pub fn global_queue_limit(mut self, limit: usize) -> Self {
        self.config.global_queue_limit = limit;
        self
    }

    /// Set the work stealing batch size.
    #[must_use]
    pub fn steal_batch_size(mut self, size: usize) -> Self {
        self.config.steal_batch_size = size;
        self
    }

    /// Set the observe-first adaptive ready-lane batch sizing profile.
    ///
    /// The default profile is disabled, preserving fixed `steal_batch_size`
    /// behavior. When enabled, workers can scale ready-lane batch drains from
    /// deterministic scheduler-local pressure signals while retaining a
    /// conservative fixed-profile fallback.
    #[must_use]
    pub fn adaptive_ready_batch(mut self, profile: AdaptiveReadyBatchConfig) -> Self {
        self.config.adaptive_ready_batch = profile;
        self
    }

    /// Set the logical clock mode used for causal trace ordering.
    #[must_use]
    pub fn logical_clock_mode(mut self, mode: LogicalClockMode) -> Self {
        self.config.logical_clock_mode = Some(mode);
        self
    }

    /// Set cancellation attribution chain limits.
    #[must_use]
    pub fn cancel_attribution_config(mut self, config: CancelAttributionConfig) -> Self {
        self.config.cancel_attribution = config;
        self
    }

    /// Configure blocking pool thread limits.
    ///
    /// The default is `(0, 512)` on native targets: no thread runs until
    /// first use. `(0, 0)` configures no pool, so blocking work runs inline on
    /// the calling worker. An explicit maximum also bounds CPU-bound fan-out
    /// onto the pool, such as ATP's RaptorQ decode; the default's does not.
    #[must_use]
    pub fn blocking_threads(mut self, min: usize, max: usize) -> Self {
        self.config.blocking.min_threads = min;
        self.config.blocking.max_threads = max;
        self.blocking_sized = true;
        self
    }

    /// Select the blocking pool's queue policy.
    ///
    /// FIFO remains the default. Opt-in priority scheduling uses larger
    /// priority values first, with bounded fairness turns within each queue.
    /// Async blocking work inherits the current context's budget priority;
    /// explicit pool submissions may use `spawn_with_priority`.
    ///
    /// This is independent of cohort routing and does not bound queue admission
    /// or preempt running closures. It has no effect when the pool is disabled.
    #[must_use]
    pub fn blocking_queue_policy(mut self, policy: BlockingQueuePolicy) -> Self {
        self.blocking_queue_policy = policy;
        self
    }

    /// Select the blocking pool's queue admission policy.
    ///
    /// Admission is unbounded by default. A bound counts pending jobs across
    /// all cohort and global queues, excluding running jobs and caller-owned
    /// futures waiting to submit. Ordinary async blocking helpers wait for
    /// capacity; saturation never redirects their work onto executor threads.
    /// Drained blocking work retains cancelled captures until a blocking
    /// worker can retire them.
    ///
    /// Direct `spawn` methods return a completed, cancelled handle on refusal.
    /// Use the pool handle's `try_spawn` to recover refused closures or `submit`
    /// to await capacity. This has no effect when the pool is disabled, except
    /// for [`BlockingAdmissionPolicy::Forbidden`]: it keeps a pool that admits
    /// nothing and starts no thread, whatever `blocking_threads` says, so that
    /// contexts can tell "blocking is forbidden" from "there is no pool" and
    /// refuse instead of running the closure inline.
    #[must_use]
    pub fn blocking_admission_policy(mut self, policy: BlockingAdmissionPolicy) -> Self {
        self.blocking_admission_policy = policy;
        self
    }

    /// Set the stack size, in bytes, of each thread the blocking pool starts.
    ///
    /// By default the pool starts its threads without a stack size, so the platform chooses (for std, 2 MiB
    /// unless `RUST_MIN_STACK` says otherwise, decided once per process), and [`Self::thread_stack_size`] does
    /// not apply to them. Setting a size here passes it to `std::thread::Builder::stack_size` for every pool
    /// thread. 0 keeps the platform default. It has no effect when the pool is disabled or forbidden, since no
    /// thread starts.
    ///
    /// The figure is the size requested, not a measurement: the operating system rounds it to its own page
    /// and guard-page rules, and nothing here reads a live thread's stack back.
    #[must_use]
    pub fn blocking_thread_stack_size(mut self, bytes: usize) -> Self {
        self.blocking_thread_stack_size = (bytes > 0).then_some(bytes);
        self
    }

    /// Configure cohort-aware affinity routing for the blocking pool.
    #[must_use]
    pub fn blocking_affinity_profile(
        mut self,
        profile: crate::runtime::config::BlockingPoolAffinityProfile,
    ) -> Self {
        self.config.blocking.affinity_profile = profile;
        self
    }

    /// Enable or disable parking for idle workers.
    #[must_use]
    pub fn enable_parking(mut self, enable: bool) -> Self {
        self.config.enable_parking = enable;
        self
    }

    /// Set the `block_on` root's backoff threshold; see [`RuntimeConfig::poll_budget`].
    #[must_use]
    pub fn poll_budget(mut self, budget: u32) -> Self {
        self.config.poll_budget = budget;
        self
    }

    /// Set explicit initial table capacities for runtime state.
    ///
    /// This overrides the default auto-scaling derived from `worker_threads`.
    #[must_use]
    pub fn capacity_hints(
        mut self,
        task_capacity: usize,
        region_capacity: usize,
        obligation_capacity: usize,
    ) -> Self {
        self.config.capacity_hints = Some(RuntimeCapacityHints::new(
            task_capacity,
            region_capacity,
            obligation_capacity,
        ));
        self
    }

    /// Derive runtime-state capacities from an expected concurrent task count.
    ///
    /// The task arena receives 50% headroom to absorb initial bursts without
    /// immediate growth reallocations; region and obligation tables scale from
    /// the same estimate with smaller multipliers.
    #[must_use]
    pub fn expected_concurrent_tasks(mut self, expected_tasks: usize) -> Self {
        self.config.capacity_hints = Some(RuntimeCapacityHints::from_expected_concurrent_tasks(
            expected_tasks,
        ));
        self
    }

    /// Clear any explicit capacity override and return to worker-scaled defaults.
    #[must_use]
    pub fn clear_capacity_hints(mut self) -> Self {
        self.config.capacity_hints = None;
        self
    }

    /// Select a storage-temperature policy (reported only, not yet applied to allocation).
    #[must_use]
    pub fn arena_temperature_policy(
        mut self,
        policy: crate::runtime::config::ArenaTemperaturePolicy,
    ) -> Self {
        self.config.arena_temperature_policy = policy;
        self
    }

    /// Select a trace and diagnostic retention profile.
    ///
    /// This changes only storage envelopes and retention limits. Scheduling
    /// semantics, cancellation behavior, and fairness remain unchanged.
    #[must_use]
    pub fn trace_storage_profile(
        mut self,
        profile: crate::runtime::config::TraceStorageProfile,
    ) -> Self {
        self.config.trace_storage_profile = profile;
        self
    }

    /// Opt into exact small initial table sizes and a bounded hot trace ring.
    /// This overrides table hints and the profile's hot-ring count only; cold
    /// collectors constructed separately keep their own explicit configuration.
    /// Initial capacities are not admission caps or a total heap budget.
    #[must_use]
    pub fn storage_bounds(mut self, bounds: RuntimeStorageBounds) -> Self {
        self.storage_bounds = Some(bounds);
        self
    }

    /// Set browser-style ready-lane burst handoff limit.
    ///
    /// When non-zero, scheduler workers can force a one-shot handoff after
    /// `limit` consecutive ready dispatches, allowing host task queues to run.
    /// This is primarily intended for browser event-loop adapters.
    /// `0` disables forced handoff (default).
    #[must_use]
    pub fn browser_ready_handoff_limit(mut self, limit: usize) -> Self {
        self.config.browser_ready_handoff_limit = limit;
        self
    }

    /// Set the browser worker offload policy contract.
    ///
    /// This config defines ownership, cancellation, and transfer semantics
    /// for CPU-heavy work that may be dispatched to browser workers.
    #[must_use]
    pub fn browser_worker_offload(
        mut self,
        config: crate::runtime::config::BrowserWorkerOffloadConfig,
    ) -> Self {
        self.config.browser_worker_offload = config;
        self
    }

    /// Enable or disable browser worker offload.
    #[must_use]
    pub fn browser_worker_offload_enabled(mut self, enabled: bool) -> Self {
        self.config.browser_worker_offload.enabled = enabled;
        self
    }

    /// Set worker offload cost/in-flight thresholds.
    #[must_use]
    pub fn browser_worker_offload_limits(
        mut self,
        min_task_cost: u32,
        max_in_flight: usize,
    ) -> Self {
        self.config.browser_worker_offload.min_task_cost = min_task_cost;
        self.config.browser_worker_offload.max_in_flight = max_in_flight;
        self
    }

    /// Set payload transfer strategy for browser worker offload.
    #[must_use]
    pub fn browser_worker_transfer_mode(
        mut self,
        mode: crate::runtime::config::WorkerTransferMode,
    ) -> Self {
        self.config.browser_worker_offload.transfer_mode = mode;
        self
    }

    /// Set cancellation propagation strategy for browser worker offload.
    #[must_use]
    pub fn browser_worker_cancellation_mode(
        mut self,
        mode: crate::runtime::config::WorkerCancellationMode,
    ) -> Self {
        self.config.browser_worker_offload.cancellation_mode = mode;
        self
    }

    /// Set the maximum consecutive cancel-lane dispatches before yielding.
    #[must_use]
    pub fn cancel_lane_max_streak(mut self, max_streak: usize) -> Self {
        self.config.cancel_lane_max_streak = max_streak;
        self
    }

    /// Set the spawn authorization key.
    ///
    /// Only `RuntimeState::create_task_with_auth` checks it: `Cx::spawn`, `Scope::spawn*` and
    /// runtime-handle spawns do not consult it (asupersync-s45073 H3). Unset, nothing is checked.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn with_spawn_authorization_key(mut self, key: crate::security::key::AuthKey) -> Self {
        self.config.security.spawn_authorization_key = Some(key);
        self
    }

    /// Require a valid capability macaroon for caller-originated task spawns.
    ///
    /// This opt-in policy checks `Cx::spawn*`, structured scope spawns, local
    /// spawns and batches before reserving or publishing work, then checks
    /// again when queued work is admitted. An attached token must have the
    /// identifier `spawn:region_{id}`, where `id` is the requested region's
    /// `as_u64()`. Children inherit that token; entering a different region
    /// requires authority for that region. A race's private branch region,
    /// including nested work, retains its nearest unsealed parent's authority
    /// target; it is not a new user-visible permission boundary.
    ///
    /// Caveats observe the runtime clock, authority target and submitting task
    /// identity. `ResourceScope` sees `regions/{id}/spawn`; custom predicates
    /// can bind `operation=spawn`, `poll_quota`, `priority`, `cost_quota`
    /// (`unlimited` if absent), and `deadline_ms` when finite. Max-use, rate,
    /// unknown custom and third-party caveats lack authority here and fail
    /// closed. This is admission authorization, not token-use accounting or
    /// revocation of tasks already admitted. To take a token back before it
    /// expires, add [`Self::with_spawn_revocations`].
    /// Times use runtime-clock milliseconds, not Unix time. Region and task
    /// IDs are runtime-local: use distinct keys for independent runtime
    /// authority domains.
    ///
    /// Runtime/handle task-spawn methods have no caller token and are refused
    /// in this mode; use an authorized request `Cx` instead. The unchecked
    /// handle methods keep their documented panic-on-refusal behavior.
    /// `block_on` root accounting and actual finalizers remain internal
    /// infrastructure. Raw `RuntimeState`, directly held blocking-pool handles
    /// and legacy unstructured blocking APIs remain host authority, outside
    /// this task-admission policy. Cx-owned blocking tasks pass this check
    /// before their job can execute.
    ///
    /// The legacy [`Self::with_spawn_authorization_key`] setting is independent
    /// and keeps its existing scope. [`Self::disable_spawn_authorization`]
    /// clears every such setting; the last call to this method selects the strict key.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn require_spawn_authorization(mut self, key: crate::security::key::AuthKey) -> Self {
        self.required_spawn_authorization = Some(key);
        self
    }

    /// Refuse spawns whose token was revoked, or derived from a revoked one.
    ///
    /// Use it with [`Self::require_spawn_authorization`]. The set is asked at
    /// the call and again when queued work is admitted, so a spawn that waits
    /// while its token is revoked never starts. A task that was admitted
    /// before goes on; to end it, cancel its region. The refusal names the
    /// rule: `revoked`, `stale revocations` or `no expiry`, for example.
    ///
    /// Keep a clone of the set: what
    /// [`revoke`](crate::cx::RevocationSet::revoke) or
    /// [`accept_epoch`](crate::cx::RevocationSet::accept_epoch) changes on it
    /// counts at once. This runtime reads `TimeBefore` caveats and the age of
    /// epochs on its own clock, so
    /// [`verifier_ms`](crate::cx::RevocationClocks::verifier_ms) is
    /// `cx.now().as_millis()` here.
    ///
    /// The check of [`Self::with_spawn_authorization_key`] uses the set too.
    /// Without either key nothing would ask it, so `build` refuses that.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn with_spawn_revocations(mut self, revocations: crate::cx::RevocationSet) -> Self {
        self.spawn_revocations = Some(revocations);
        self
    }

    /// Disable spawn authorization (fail-open for testing).
    ///
    /// This explicitly disables spawn authorization even if it was previously enabled.
    #[must_use]
    pub fn disable_spawn_authorization(#[allow(unused_mut)] mut self) -> Self {
        #[cfg(feature = "full-runtime")]
        {
            self.config.security.spawn_authorization_key = None;
            self.required_spawn_authorization = None;
            self.spawn_revocations = None;
        }
        self
    }

    /// Enable the Lyapunov governor for scheduling suggestions.
    ///
    /// When enabled, the scheduler periodically snapshots runtime state and
    /// consults the governor for lane-ordering hints that accelerate
    /// cancellation convergence.
    #[must_use]
    pub fn enable_governor(mut self, enable: bool) -> Self {
        self.config.enable_governor = enable;
        self
    }

    /// Set the number of scheduling steps between governor snapshots.
    ///
    /// Lower values increase responsiveness but add snapshot overhead.
    /// Default is 32. Only relevant when the governor is enabled.
    #[must_use]
    pub fn governor_interval(mut self, interval: u32) -> Self {
        self.config.governor_interval = interval;
        self
    }

    /// Enable the cached draining-region fast path for governor snapshots.
    #[must_use]
    pub fn enable_read_biased_region_snapshot(mut self, enable: bool) -> Self {
        self.config.enable_read_biased_region_snapshot = enable;
        self
    }

    /// Enable or disable adaptive cancel-streak scheduling.
    ///
    /// Off by default. When enabled, workers run a deterministic discounted-UCB1
    /// policy that updates the base cancel streak limit across fixed-length epochs.
    #[must_use]
    pub fn enable_adaptive_cancel_streak(mut self, enable: bool) -> Self {
        self.config.enable_adaptive_cancel_streak = enable;
        self
    }

    /// Set the number of dispatches per adaptive cancel-streak epoch.
    ///
    /// Lower values react faster but add policy-update overhead.
    #[must_use]
    pub fn adaptive_cancel_streak_epoch_steps(mut self, steps: u32) -> Self {
        self.config.adaptive_cancel_streak_epoch_steps = steps;
        self
    }

    /// Set admission limits for the root region.
    #[must_use]
    pub fn root_region_limits(mut self, limits: RegionLimits) -> Self {
        self.config.root_region_limits = Some(limits);
        self
    }

    /// Clear root region admission limits (unlimited).
    #[must_use]
    pub fn clear_root_region_limits(mut self) -> Self {
        self.config.root_region_limits = None;
        self
    }

    /// Register a callback to run when a worker thread starts.
    /// Unwinding callback panics are contained so workers can still run tasks.
    #[must_use]
    pub fn on_thread_start<F>(mut self, f: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.config.on_thread_start = Some(Arc::new(f));
        self
    }

    /// Register a callback to run when a worker thread stops.
    /// Unwinding callback panics are contained so runtime teardown can complete.
    #[must_use]
    pub fn on_thread_stop<F>(mut self, f: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.config.on_thread_stop = Some(Arc::new(f));
        self
    }

    /// Set the metrics provider for the runtime.
    ///
    /// The metrics provider receives callbacks for task spawning, completion,
    /// region lifecycle events, and scheduler metrics. Use this to export
    /// runtime metrics to OpenTelemetry, Prometheus, or custom backends.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use asupersync::runtime::RuntimeBuilder;
    /// use asupersync::observability::OtelMetrics;
    /// use opentelemetry::global;
    ///
    /// let meter = global::meter("asupersync");
    /// let metrics = OtelMetrics::new(meter);
    ///
    /// let runtime = RuntimeBuilder::new()
    ///     .metrics(metrics)
    ///     .build()?;
    /// ```
    #[must_use]
    pub fn metrics<M: MetricsProvider>(mut self, provider: M) -> Self {
        self.config.metrics_provider = Arc::new(provider);
        self
    }

    /// Configure runtime observability (logging and diagnostic context).
    ///
    /// When provided, the runtime attaches a shared log collector to task
    /// contexts and configures diagnostic context defaults.
    #[must_use]
    pub fn observability(mut self, config: ObservabilityConfig) -> Self {
        self.config.observability = Some(config);
        self
    }

    /// Configure deadline monitoring for this runtime.
    ///
    /// The provided closure can customize thresholds and warning handlers.
    ///
    /// ```
    /// use asupersync::runtime::RuntimeBuilder;
    /// use std::time::Duration;
    ///
    /// let runtime = RuntimeBuilder::new()
    ///     .deadline_monitoring(|m| {
    ///         m.check_interval(Duration::from_secs(1))
    ///             .warning_threshold_fraction(0.2)
    ///             .checkpoint_timeout(Duration::from_secs(30))
    ///             .on_warning(|w| {
    ///                 asupersync::tracing_compat::warn!(?w, "deadline warning");
    ///             })
    ///     })
    ///     .build();
    /// ```
    #[must_use]
    pub fn deadline_monitoring<F>(mut self, f: F) -> Self
    where
        F: FnOnce(DeadlineMonitoringBuilder) -> DeadlineMonitoringBuilder,
    {
        let builder = f(DeadlineMonitoringBuilder::new());
        let (config, handler) = builder.finish();
        let handler =
            handler.or_else(|| {
                if config.enabled {
                    Some(Arc::new(default_warning_handler)
                        as Arc<dyn Fn(DeadlineWarning) + Send + Sync>)
                } else {
                    None
                }
            });

        self.config.deadline_monitor = Some(config);
        self.config.deadline_warning_handler = handler;
        self
    }

    /// Apply environment variable overrides to the current configuration.
    ///
    /// Only environment variables that are set are applied. Unset variables
    /// leave the current configuration unchanged.
    ///
    /// # Precedence
    ///
    /// Environment variables override config file values and defaults, but
    /// programmatic settings applied *after* this call take highest priority.
    ///
    /// Typical usage:
    ///
    /// ```ignore
    /// let runtime = RuntimeBuilder::new()
    ///     .with_env_overrides()?   // env vars override defaults
    ///     .worker_threads(4)       // programmatic override (highest priority)
    ///     .build()?;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if an environment variable is set but contains an
    /// unparseable value (e.g., `ASUPERSYNC_WORKER_THREADS=abc`).
    ///
    /// See [`env_config`](super::env_config) for the full list of supported variables.
    #[allow(clippy::result_large_err)]
    pub fn with_env_overrides(mut self) -> Result<Self, Error> {
        let env = crate::runtime::env_config::SystemEnvReader::new();
        crate::runtime::env_config::apply_env_overrides(&mut self.config, &env).map_err(|e| {
            Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
        })?;
        self.blocking_sized |= crate::runtime::env_config::EnvReader::read_env(
            &env,
            crate::runtime::env_config::ENV_BLOCKING_MAX_THREADS,
        )
        .is_some();
        Ok(self)
    }

    #[cfg(feature = "config-file")]
    #[allow(clippy::result_large_err)]
    fn from_runtime_config_layer(
        layer: &crate::runtime::env_config::RuntimeConfigLayer,
    ) -> Result<Self, Error> {
        let mut builder = Self::new();
        crate::runtime::env_config::apply_runtime_config_layer(&mut builder.config, layer)
            .map_err(|e| {
                Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
            })?;
        builder.blocking_sized = layer.blocking.max_threads.is_some();
        Ok(builder)
    }

    /// Load configuration from a TOML file.
    ///
    /// Values from the file are applied as a base; environment variables
    /// and programmatic settings take precedence.
    ///
    /// Requires the `config-file` feature.
    ///
    /// ```ignore
    /// let runtime = RuntimeBuilder::from_toml("config/runtime.toml")?
    ///     .with_env_overrides()?   // env vars override file values
    ///     .worker_threads(4)       // programmatic override (highest priority)
    ///     .build()?;
    /// ```
    #[cfg(feature = "config-file")]
    #[allow(clippy::result_large_err)]
    pub fn from_toml(path: impl AsRef<std::path::Path>) -> Result<Self, Error> {
        let toml_config = crate::runtime::env_config::parse_toml_file(
            path.as_ref(),
            &crate::runtime::env_config::SystemEnvReader::new(),
        )
        .map_err(|e| {
            Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
        })?;
        Self::from_runtime_config_layer(&toml_config)
    }

    /// Load configuration from a TOML string.
    ///
    /// Values from the string are applied as a base; environment variables
    /// and programmatic settings take precedence.
    ///
    /// Requires the `config-file` feature.
    ///
    /// ```ignore
    /// let toml = r#"
    /// [scheduler]
    /// worker_threads = 4
    /// poll_budget = 256
    /// "#;
    /// let runtime = RuntimeBuilder::from_toml_str(toml)?
    ///     .with_env_overrides()?
    ///     .build()?;
    /// ```
    #[cfg(feature = "config-file")]
    #[allow(clippy::result_large_err)]
    pub fn from_toml_str(toml: &str) -> Result<Self, Error> {
        let toml_config = crate::runtime::env_config::parse_toml_str(toml).map_err(|e| {
            Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
        })?;
        Self::from_runtime_config_layer(&toml_config)
    }

    /// Load configuration from a versioned JSON file.
    ///
    /// JSON is additive: it deserializes into the same typed layer and uses
    /// the same application path as TOML. Environment variables and later
    /// programmatic settings therefore retain identical precedence.
    ///
    /// Requires the `config-file` feature.
    ///
    /// ```ignore
    /// let runtime = RuntimeBuilder::from_json("config/runtime.json")?
    ///     .with_env_overrides()?
    ///     .worker_threads(4)
    ///     .build()?;
    /// ```
    #[cfg(feature = "config-file")]
    #[allow(clippy::result_large_err)]
    pub fn from_json(path: impl AsRef<std::path::Path>) -> Result<Self, Error> {
        let json_config = crate::runtime::env_config::parse_json_file(
            path.as_ref(),
            &crate::runtime::env_config::SystemEnvReader::new(),
        )
        .map_err(|e| {
            Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
        })?;
        Self::from_runtime_config_layer(&json_config)
    }

    /// Load configuration from a versioned JSON string.
    ///
    /// The document shape is
    /// `{ "schema_version": 1, "config": { "scheduler": { ... } } }`.
    /// Missing `schema_version` migrates to version 1. Unsupported explicit
    /// versions fail closed. TOML and JSON share defaults and validation.
    ///
    /// Requires the `config-file` feature.
    #[cfg(feature = "config-file")]
    #[allow(clippy::result_large_err)]
    pub fn from_json_str(json: &str) -> Result<Self, Error> {
        let json_config = crate::runtime::env_config::parse_json_str(json).map_err(|e| {
            Error::new(crate::error::ErrorKind::ConfigError).with_message(e.to_string())
        })?;
        Self::from_runtime_config_layer(&json_config)
    }

    /// Build a runtime from this configuration.
    #[allow(clippy::result_large_err)]
    pub fn build(self) -> Result<Runtime, Error> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.host_supplied_strict {
            return self.build_host_supplied().map_err(Error::from);
        }
        #[cfg(all(not(target_arch = "wasm32"), not(feature = "native-runtime")))]
        {
            if self.host_services.kind() == RuntimeHostServicesKind::NativeStdThread {
                return Err(Error::new(crate::error::ErrorKind::ConfigError).with_message(
                    "native OS worker threads are unavailable without feature `native-runtime`; use RuntimeBuilder::host_supplied() or RuntimeBuilder::caller_driven()",
                ));
            }
            if self.config.blocking.min_threads > 0
                || self.config.blocking.max_threads > 0
                || self.blocking_admission_policy != BlockingAdmissionPolicy::Forbidden
            {
                return Err(Error::new(crate::error::ErrorKind::ConfigError).with_message(
                    "blocking thread pool is unavailable without feature `native-runtime`; configure BlockingAdmissionPolicy::Forbidden",
                ));
            }
        }
        self.build_inner()
    }

    /// Validates that every required embedder service is present and no
    /// runtime-managed OS thread service is requested for a host-supplied
    /// runtime.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn validate_host_supplied(&self) -> Result<(), HostSuppliedServiceError> {
        if self.host_services.kind() != RuntimeHostServicesKind::NativeCallerDriven {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::HostServices,
                "host-supplied runtime requires CallerDrivenHostServices (no runtime-managed worker threads)",
            ));
        }
        if self.config.worker_threads != 1 {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::WorkerThreads,
                format!(
                    "host-supplied runtime requires worker_threads == 1, got {}",
                    self.config.worker_threads
                ),
            ));
        }
        if self.timer_driver.is_none() {
            return Err(HostSuppliedServiceError::missing(
                HostSuppliedServiceKind::Clock,
                "missing supplied clock/timer service: call with_timer_driver(...) explicitly (silent WallClock fallback is forbidden)",
            ));
        }
        if self.reactor.is_none() && self.io_driver.is_none() {
            return Err(HostSuppliedServiceError::missing(
                HostSuppliedServiceKind::Io,
                "missing supplied I/O service: call with_reactor(...) or with_io_driver(...) explicitly (silent OS reactor fallback is forbidden)",
            ));
        }
        if self.wake_notifier.is_none() {
            return Err(HostSuppliedServiceError::missing(
                HostSuppliedServiceKind::WakeNotifier,
                "missing supplied wake/parking hook: call with_wake_notifier(...) explicitly",
            ));
        }
        if self.blocking_admission_policy != BlockingAdmissionPolicy::Forbidden
            || self.config.blocking.min_threads > 0
            || self.config.blocking.max_threads > 0
        {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::BlockingPool,
                "host-supplied runtime forbids blocking pool threads (require blocking_threads(0, 0) and BlockingAdmissionPolicy::Forbidden)",
            ));
        }
        if self.background_io_driver {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::BackgroundIoDriver,
                "host-supplied runtime forbids background_io_driver helper threads",
            ));
        }
        if self
            .config
            .deadline_monitor
            .as_ref()
            .is_some_and(|monitor| monitor.enabled)
        {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::DeadlineMonitor,
                "host-supplied runtime forbids the deadline monitor helper thread",
            ));
        }
        if self.resource_sampling.is_some() {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::ResourceSampling,
                "host-supplied runtime forbids the resource sampling helper thread",
            ));
        }
        if self.config.on_thread_start.is_some() || self.config.on_thread_stop.is_some() {
            return Err(HostSuppliedServiceError::refused(
                HostSuppliedServiceKind::ThreadHooks,
                "host-supplied runtime forbids worker thread start/stop hooks",
            ));
        }
        Ok(())
    }

    /// Builds a host-supplied runtime, returning a typed
    /// [`HostSuppliedServiceError`] whenever a required service (clock, I/O,
    /// wake/parking notifier) is omitted or an unsupported OS-thread service
    /// is requested.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn build_host_supplied(mut self) -> Result<Runtime, HostSuppliedServiceError> {
        self.validate_host_supplied()?;
        self.platform_reactor = false;
        self.host_supplied_strict = false;
        self.build_inner().map_err(|err| {
            HostSuppliedServiceError::refused(HostSuppliedServiceKind::RuntimeInit, err.to_string())
        })
    }

    #[allow(clippy::result_large_err)]
    fn build_inner(self) -> Result<Runtime, Error> {
        let Self {
            config,
            storage_bounds,
            #[cfg(feature = "full-runtime")]
            required_spawn_authorization,
            #[cfg(feature = "full-runtime")]
            spawn_revocations,
            scoped_cpu_worker_limit,
            reactor,
            io_driver,
            background_io_driver,
            io_uring_capability_policy,
            platform_reactor,
            timer_driver,
            entropy_source,
            host_services,
            current_thread,
            #[cfg(feature = "full-runtime")]
            capture_schedules,
            #[cfg(feature = "full-runtime")]
            scheduler_evidence_sink,
            blocking_sized,
            blocking_queue_policy,
            blocking_admission_policy,
            blocking_thread_stack_size,
            resource_sampling,
            #[cfg(not(target_arch = "wasm32"))]
                host_supplied_strict: _,
            #[cfg(not(target_arch = "wasm32"))]
            wake_notifier,
        } = self;
        #[cfg(target_arch = "wasm32")]
        let _ = (platform_reactor, io_uring_capability_policy);
        #[cfg(target_arch = "wasm32")]
        let _ = resource_sampling;
        if background_io_driver
            && (cfg!(target_arch = "wasm32")
                || host_services.kind() != RuntimeHostServicesKind::NativeStdThread)
        {
            return Err(Error::new(crate::error::ErrorKind::ConfigError)
                .with_message("background_io_driver requires native thread host services"));
        }
        #[cfg(feature = "full-runtime")]
        if spawn_revocations.is_some()
            && required_spawn_authorization.is_none()
            && config.security.spawn_authorization_key.is_none()
        {
            return Err(
                Error::new(crate::error::ErrorKind::ConfigError).with_message(
                    "with_spawn_revocations checks nothing without require_spawn_authorization",
                ),
            );
        }
        // br-asupersync-1ajbtl: default builds construct the platform reactor
        // so socket I/O uses readiness wakeups instead of the 1ms timer-paced
        // fallback re-poll path. Explicit with_reactor / with_io_driver
        // injections take precedence, and enable_platform_reactor(false) keeps
        // the fallback regime available for burn-in/debugging.
        #[cfg(not(target_arch = "wasm32"))]
        let (reactor, terminal_io_reactor_snapshot) = if platform_reactor
            && reactor.is_none()
            && io_driver.is_none()
        {
            match crate::runtime::reactor::create_reactor_with_policy(io_uring_capability_policy) {
                Ok(reactor) => (Some(reactor), None),
                Err(err) => {
                    #[cfg(not(feature = "tracing-integration"))]
                    let _ = &err;
                    crate::tracing_compat::warn!(
                        event = "runtime_builder_platform_reactor_unavailable",
                        error = %err,
                        "platform reactor unavailable; falling back to timer-paced I/O polling"
                    );
                    (
                        None,
                        Some(IoReactorCapabilitySnapshot::reactor_unavailable(
                            io_uring_capability_policy,
                        )),
                    )
                }
            }
        } else {
            (reactor, None)
        };
        #[cfg(target_arch = "wasm32")]
        let reactor = reactor;
        #[cfg(target_arch = "wasm32")]
        let terminal_io_reactor_snapshot = None;
        if background_io_driver && reactor.is_none() && io_driver.is_none() {
            return Err(Error::new(crate::error::ErrorKind::ConfigError)
                .with_message("background_io_driver requires an available I/O reactor or driver"));
        }
        // br-asupersync-8fuxnt / br-asupersync-sched-hot-path-perf-bt4y5f.2.2:
        // the Sharded shape is publicly constructible. The former build-time
        // ConfigError gate flipped once its stated preconditions landed:
        // replay-fingerprint identity across Unified|Sharded (11-task corpus
        // x workers={1,2}, order-insensitive canonicalization), ShardGuard
        // label coverage + loom lane, and dispatch-table-aware admission,
        // finalizer, completion, spawn-fallback, snapshot, liveness, and
        // deadline-monitor surfaces (E1.2 subsystems 1-3d + step 4). The
        // default shape remains `Unified`; the default flip is E1.3
        // (br-asupersync-sched-hot-path-perf-bt4y5f.2.3) bake evidence.
        //
        // Caller-driven host services start no scheduler or helper thread.
        // Refuse incompatible configuration instead of silently ignoring it.
        #[cfg(not(target_arch = "wasm32"))]
        if host_services.kind() == RuntimeHostServicesKind::NativeCallerDriven {
            refuse_caller_driven_thread_config(&config, resource_sampling)?;
        }
        let runtime = Runtime::with_config_and_platform_snapshot_and_storage(
            config,
            reactor,
            io_driver,
            timer_driver,
            entropy_source,
            terminal_io_reactor_snapshot,
            host_services.as_ref(),
            current_thread,
            #[cfg(feature = "full-runtime")]
            scheduler_evidence_sink,
            #[cfg(feature = "full-runtime")]
            Some(SpawnAuthorization {
                required_key: required_spawn_authorization,
                revocations: spawn_revocations,
            }),
            blocking_queue_policy,
            blocking_admission_policy,
            blocking_thread_stack_size,
            storage_bounds,
        )?;
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = if background_io_driver {
            runtime.with_background_io_driver_start(RuntimeInner::start_background_io_driver)?
        } else {
            runtime
        };
        #[cfg(feature = "full-runtime")]
        if capture_schedules {
            let trace = runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .trace_handle();
            runtime.inner.scheduler.enable_schedule_capture(trace);
        }
        // The default pool is sized for blocking I/O, so CPU-bound fan-out
        // must not read its cap as a core count (kpmoy5.1.15).
        if !blocking_sized && let Some(pool) = runtime.inner.blocking_pool.as_ref() {
            pool.handle().mark_default_sized();
        }
        if let Some(limit) = scoped_cpu_worker_limit {
            let gateway = {
                let guard = runtime
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.spawn_gateway()
            };
            if let Some(gateway) = gateway {
                gateway.set_scoped_cpu_worker_limit(limit);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(notifier) = wake_notifier {
            runtime.set_wake_notifier(notifier).map_err(|err| {
                Error::new(crate::error::ErrorKind::ConfigError)
                    .with_message(format!("failed to install host wake notifier: {err}"))
            })?;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(interval) = resource_sampling {
            runtime.inner.start_resource_sampling(interval);
        }
        Ok(runtime)
    }

    /// Inspect the truthful browser execution ladder for the current host.
    ///
    /// This surfaces Rust-side lane negotiation diagnostics that stay aligned
    /// with the shared Browser Edition execution-ladder contract without
    /// claiming that a public direct browser-runtime constructor already
    /// exists on every target.
    #[must_use]
    pub fn inspect_browser_execution_ladder(&self) -> BrowserExecutionLadderDiagnostics {
        let _ = self;
        build_browser_execution_ladder_from_probe(None, detect_browser_execution_probe())
    }

    /// Inspect the truthful browser execution ladder for a supplied host snapshot.
    ///
    /// This is intended for deterministic fixtures, documentation examples,
    /// and contract tests that need to preserve Rust-side ladder semantics for
    /// host roles that are not directly executing the runtime.
    #[must_use]
    pub fn inspect_browser_execution_ladder_for_probe(
        &self,
        probe: BrowserExecutionProbe,
    ) -> BrowserExecutionLadderDiagnostics {
        let _ = self;
        build_browser_execution_ladder_from_probe(None, probe)
    }

    /// Inspect the truthful browser execution ladder while requesting a preferred lane.
    ///
    /// When the preferred lane is not truthful for the current host role, the
    /// returned diagnostics preserve the truthful selected lane and annotate
    /// the mismatch in the message and guidance.
    #[must_use]
    pub fn inspect_browser_execution_ladder_with_preferred_lane(
        &self,
        preferred_lane: BrowserExecutionLane,
    ) -> BrowserExecutionLadderDiagnostics {
        let _ = self;
        build_browser_execution_ladder_from_probe(
            Some(preferred_lane),
            detect_browser_execution_probe(),
        )
    }

    /// Inspect the truthful browser execution ladder for a supplied probe while
    /// also requesting a preferred lane.
    #[must_use]
    pub fn inspect_browser_execution_ladder_with_preferred_lane_for_probe(
        &self,
        probe: BrowserExecutionProbe,
        preferred_lane: BrowserExecutionLane,
    ) -> BrowserExecutionLadderDiagnostics {
        let _ = self;
        build_browser_execution_ladder_from_probe(Some(preferred_lane), probe)
    }

    /// Inspect bounded service-worker broker host-class diagnostics for the current host.
    ///
    /// This stays intentionally narrower than the JS helper surface: it only
    /// reports the truthful host-class facts that the Rust browser builder can
    /// inspect locally without widening the shipped direct-runtime contract.
    #[must_use]
    pub fn inspect_browser_service_worker_broker_support(
        &self,
    ) -> BrowserServiceWorkerBrokerSupportDiagnostics {
        let _ = self;
        browser_service_worker_broker_support_from_probe(detect_browser_execution_probe())
    }

    /// Inspect bounded service-worker broker host-class diagnostics for a supplied probe.
    #[must_use]
    pub fn inspect_browser_service_worker_broker_support_for_probe(
        &self,
        probe: BrowserExecutionProbe,
    ) -> BrowserServiceWorkerBrokerSupportDiagnostics {
        let _ = self;
        browser_service_worker_broker_support_from_probe(probe)
    }

    /// Inspect bounded shared-worker coordinator caller-side diagnostics for the current host.
    ///
    /// This reports whether the current caller host is a truthful place to
    /// start a bounded coordinator attach flow while preserving the fail-closed
    /// shared-worker direct-runtime truth.
    #[must_use]
    pub fn inspect_browser_shared_worker_coordinator_support(
        &self,
    ) -> BrowserSharedWorkerCoordinatorSupportDiagnostics {
        let _ = self;
        browser_shared_worker_coordinator_support_from_probe(detect_browser_execution_probe())
    }

    /// Inspect bounded shared-worker coordinator caller-side diagnostics for a supplied probe.
    #[must_use]
    pub fn inspect_browser_shared_worker_coordinator_support_for_probe(
        &self,
        probe: BrowserExecutionProbe,
    ) -> BrowserSharedWorkerCoordinatorSupportDiagnostics {
        let _ = self;
        browser_shared_worker_coordinator_support_from_probe(probe)
    }

    /// Provide a reactor for runtime I/O integration.
    ///
    /// When set, the runtime will attach an `IoDriver` backed by this reactor.
    #[must_use]
    pub fn with_reactor(mut self, reactor: Arc<dyn Reactor>) -> Self {
        self.reactor = Some(reactor);
        self
    }

    /// Provide an explicit I/O driver handle for runtime capability contexts.
    ///
    /// This overrides the default reactor-backed driver creation path and is
    /// useful for platform seam injection (for example, browser adapters).
    #[must_use]
    pub fn with_io_driver(mut self, driver: IoDriverHandle) -> Self {
        self.io_driver = Some(driver);
        self
    }

    /// Drives I/O readiness and shared timers on an additional native thread.
    ///
    /// Disabled by default. Enabling this keeps registered I/O and timer
    /// Wakers progressing when every async worker is inside a long task poll,
    /// including a runtime configured with one worker. The thread shares the
    /// runtime's existing I/O dispatcher and poll election; it does not create
    /// a second reactor or change the configured async worker count.
    ///
    /// This does not preempt a task or execute its future. A task woken while
    /// the sole worker is blocked still waits for that worker to return. The
    /// readiness thread participates in ordinary runtime shutdown and is
    /// joined before teardown completes.
    ///
    /// Requires native thread host services and an available reactor, supplied
    /// explicitly or constructed by the default platform-reactor path. Build
    /// returns an error for a threadless host, missing reactor, or thread spawn
    /// failure. Contended polls and failing callbacks use bounded retry waits;
    /// this option does not promise a real-time wake latency.
    #[must_use]
    pub fn background_io_driver(mut self, enable: bool) -> Self {
        self.background_io_driver = enable;
        self
    }

    /// Sets typed request and force-off policy for advanced io_uring capabilities.
    ///
    /// The policy is consulted only when this builder constructs its default
    /// platform reactor. Explicit [`with_reactor`](Self::with_reactor) or
    /// [`with_io_driver`](Self::with_io_driver) injection takes precedence.
    /// Unrequested capabilities are not probed. Forced-off capabilities are
    /// reported as `URING-FB-FORCED-OFF` without consulting the host.
    #[must_use]
    pub fn io_uring_capability_policy(mut self, policy: IoUringCapabilityPolicy) -> Self {
        self.io_uring_capability_policy = policy;
        self
    }

    /// Enable or disable automatic platform I/O reactor construction.
    ///
    /// Default builds construct the platform backend via
    /// [`create_reactor`](crate::runtime::reactor::create_reactor) — epoll
    /// (or io_uring with the `io-uring` feature) on Linux, kqueue on
    /// BSD/macOS, IOCP on Windows — and attach an `IoDriver` backed by it, so
    /// sockets get readiness wakeups instead of timer-paced re-polls
    /// (br-asupersync-1ajbtl). Passing `false` keeps the old fallback regime
    /// available for narrow debugging and platform bring-up. If the default
    /// reactor cannot be constructed, `build()` logs a warning and falls back
    /// to timer-paced polling rather than failing runtime construction.
    ///
    /// An explicit [`with_reactor`](Self::with_reactor) or
    /// [`with_io_driver`](Self::with_io_driver) takes precedence; this flag
    /// is then a no-op.
    #[must_use]
    pub fn enable_platform_reactor(mut self, enable: bool) -> Self {
        self.platform_reactor = enable;
        self
    }

    /// Provide an explicit timer driver handle for runtime capability contexts.
    ///
    /// When set, this driver is installed into runtime state before root-region
    /// initialization, so spawned tasks inherit it through `Cx`.
    /// Installing a virtual clock changes the time source, not who processes
    /// its timers. For manual timer processing between `block_on` calls, use
    /// the native `RuntimeBuilder::caller_driven()` preset; ordinary workers
    /// can consume due timers as soon as the clock advances.
    #[must_use]
    pub fn with_timer_driver(mut self, driver: TimerDriverHandle) -> Self {
        self.timer_driver = Some(driver);
        self
    }

    /// Enable wall-clock time for this runtime (tokio-compatible convenience).
    ///
    /// [`Self::build`] already installs a wall-clock timer driver by default, so
    /// every standard runtime has one and spawned tasks inherit it through `Cx`.
    /// This method exists as an explicit, discoverable opt-in (mirroring
    /// `tokio::runtime::Builder::enable_time`) so consumers migrating from tokio
    /// — or hardening against the off-driver `Sleep` fallback
    /// (br-asupersync-runtime-cpu-overhaul-5vt09v.3.1 / .3.5) — have a named
    /// method to reach for instead of constructing a [`TimerDriverHandle`] by
    /// hand. It installs a wall-clock driver unless an explicit one was already
    /// provided via [`Self::with_timer_driver`], so the two compose in any
    /// order without clobbering a custom driver.
    #[must_use]
    pub fn enable_time(mut self) -> Self {
        if self.timer_driver.is_none() {
            #[cfg(target_arch = "wasm32")]
            {
                self.timer_driver = Some(TimerDriverHandle::with_browser_clock(Arc::new(
                    crate::time::BrowserMonotonicClock::host_sampled(),
                )));
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                self.timer_driver = Some(TimerDriverHandle::with_wall_clock());
            }
        }
        self
    }

    /// Provide an explicit entropy source for capability-based randomness.
    ///
    /// The runtime forks this source per task and wires it into task contexts,
    /// avoiding implicit ambient entropy.
    #[must_use]
    pub fn with_entropy_source(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.entropy_source = Some(source);
        self
    }

    /// Selects the runtime backing-state shape (Unified vs Sharded).
    ///
    /// br-asupersync-8fuxnt /
    /// br-asupersync-sched-hot-path-perf-bt4y5f.2.2: `Sharded` is a
    /// supported opt-in. `build()` routes it to `ShardedState` +
    /// `ThreeLaneScheduler::new_with_sharded_state`, so workers dispatch
    /// against the Arc-shared shard-A task table while the unified state
    /// remains the region/obligation lifecycle owner. Semantics are
    /// proven identical across shapes by the replay-fingerprint corpus
    /// (11 tasks x workers={1,2}); the default remains `Unified` until
    /// the E1.3 bench/bake evidence lands
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.3).
    #[must_use]
    pub fn with_sharded_state(mut self, enabled: bool) -> Self {
        self.config.runtime_state_shape = if enabled {
            crate::runtime::config::RuntimeStateShape::Sharded
        } else {
            crate::runtime::config::RuntimeStateShape::Unified
        };
        self
    }

    /// Preset: single-threaded runtime.
    ///
    /// One scheduler worker, driven from the thread that calls
    /// [`Runtime::block_on`] for the life of that call (GH#58): while
    /// `block_on` runs, every task spawned on the runtime — through
    /// [`RuntimeHandle::spawn`], [`Cx::spawn`](crate::cx::Cx::spawn) or
    /// [`Cx::spawn_local`](crate::cx::Cx::spawn_local) — is polled on the
    /// calling thread, and the root future is a registered task in the root
    /// region: `Cx::current()` inside it is a real task context with
    /// `spawn_local` authority, [`Runtime::is_quiescent`] is false until the
    /// root completes, and root-region cancellation reaches the root through
    /// its checkpoints. Between `block_on` calls the runtime's background
    /// thread runs the worker, so work spawned through a handle keeps
    /// making progress (unlike Tokio's `current_thread`, which only runs
    /// inside `block_on`). The root future itself is polled in place on the
    /// caller and may be `!Send` and non-`'static`.
    ///
    /// A nested `block_on` on the same runtime from the root future (or from
    /// its destructor) drives the same worker re-entrantly on the same
    /// thread, with its own registered root task and its own bounded
    /// post-root drain. A `block_on` that cannot borrow the worker — from
    /// inside a task poll, from the runtime's background thread, or from
    /// another OS thread while the worker is already on loan — polls its
    /// future directly on the caller as before GH#58: that root is not a
    /// registered task, and `spawn_local` from it is accepted only when the
    /// calling thread is itself a runtime worker.
    ///
    /// Caveat: the worker is parked for the duration of each poll of the
    /// root future, so nothing else on the runtime (spawned tasks, timers,
    /// reactor turns) progresses until that poll returns. A root that blocks
    /// its thread synchronously on a spawned task — a std channel `recv`, a
    /// thread join — deadlocks here, whereas a plain `worker_threads(1)`
    /// runtime keeps that task running on its own worker thread; await the
    /// task instead. After the root completes, `block_on` drains work that is
    /// already runnable under a bounded stop-predicate check budget, without
    /// waiting on timers or I/O. Remaining `Send` tasks resume on the background
    /// thread; local tasks resume when their owning thread drives the runtime.
    ///
    /// Configuring more than one worker after this preset keeps the plain
    /// worker-thread topology (`worker_threads(1)` alone does not enable the
    /// caller-driven mode; only this preset does).
    ///
    /// For tests that advance virtual time and call `process_timers` outside
    /// `block_on`, use the native `RuntimeBuilder::caller_driven()` preset.
    /// This preset's background worker can consume a due timer before the
    /// test does. Alternatively, advance the clock and process its timers in
    /// the same root poll inside `block_on`, while that call owns the worker.
    ///
    /// ```ignore
    /// let rt = RuntimeBuilder::current_thread().build()?;
    /// rt.block_on(async { /* single-threaded execution */ });
    /// ```
    #[must_use]
    pub fn current_thread() -> Self {
        let mut builder = Self::new().worker_threads(1);
        builder.current_thread = true;
        builder
    }

    /// Preset: one scheduler worker that runs only while a caller drives it.
    ///
    /// [`Runtime::pump`], [`Runtime::block_on`] and root-region drains borrow the worker on the
    /// calling thread, with the same registered root, local-task affinity,
    /// re-entry and bounded post-root drain as [`Self::current_thread`]. No
    /// background worker runs between calls: spawned tasks, wheel timers and
    /// reactor readiness wait for the next call. This lets a test advance a
    /// [`VirtualClock`](crate::time::VirtualClock) and process its timers by
    /// hand without racing a runtime worker. Timer wakes enqueue their tasks;
    /// those tasks resume when the runtime is driven again.
    ///
    /// Keep a single owner of manual timer processing: another thread driving
    /// this runtime, or another runtime sharing its timer driver, can still
    /// consume due timers. Virtual time never advances automatically.
    ///
    /// The blocking pool retains its ordinary, separately configured policy:
    /// by default it starts threads on demand, and admitted blocking jobs may
    /// run between calls. To forbid that work as well, select
    /// [`BlockingAdmissionPolicy::Forbidden`] with
    /// [`Self::blocking_admission_policy`].
    ///
    /// Exactly one worker is required after the usual zero-to-one worker-count
    /// normalization. [`Self::build`] rejects larger counts, background I/O,
    /// deadline monitoring, resource sampling, and
    /// worker-thread start/stop hooks rather than starting helper threads or
    /// ignoring those options. This preset is available on native targets.
    ///
    /// ```ignore
    /// let clock = Arc::new(VirtualClock::new());
    /// let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    /// let runtime = RuntimeBuilder::caller_driven()
    ///     .with_timer_driver(timers.clone())
    ///     .build()?;
    /// // Drive tasks until they have registered the timers under test.
    /// runtime.block_on(async { /* spawn and await a registration witness */ });
    /// clock.advance(1_000_000_000);
    /// let fired = timers.process_timers();
    /// runtime.block_on(async { /* join the woken tasks */ });
    /// ```
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn caller_driven() -> Self {
        Self::current_thread().caller_driven_topology()
    }

    /// Supplies an embedder wake/parking notification hook to be installed on
    /// the caller-driven runtime during [`Self::build`] or
    /// [`Self::build_host_supplied`].
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_wake_notifier(mut self, notifier: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.wake_notifier = Some(notifier);
        self
    }

    /// Preset: strict host-supplied runtime with zero ambient threads, zero OS
    /// reactor construction, zero blocking pool threads, and zero system
    /// discovery.
    ///
    /// The embedder must explicitly supply:
    /// - a clock/timer service via [`Self::with_timer_driver`],
    /// - an I/O reactor or driver via [`Self::with_reactor`] or [`Self::with_io_driver`],
    /// - a parking/wake notification callback via [`Self::with_wake_notifier`],
    /// and drives execution and shutdown explicitly through [`Runtime::pump`],
    /// [`Runtime::pump_step`], [`Runtime::native_host`], or
    /// [`Runtime::shutdown_drained`]. Omitting any required service or enabling
    /// an OS-thread service returns a typed [`HostSuppliedServiceError`] from
    /// [`Self::build_host_supplied`] (or `ErrorKind::ConfigError` from
    /// [`Self::build`]) rather than silently falling back.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn host_supplied() -> Self {
        let mut builder = Self::caller_driven()
            .worker_threads(1)
            .enable_platform_reactor(false)
            .blocking_threads(0, 0)
            .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden);
        builder.host_supplied_strict = true;
        builder
    }

    /// Preset: multi-threaded runtime with the deterministic default worker count.
    ///
    /// Equivalent to `RuntimeBuilder::new()`. Worker count defaults to the
    /// host-independent `RuntimeConfig::DEFAULT_WORKER_THREADS`.
    #[must_use]
    pub fn multi_thread() -> Self {
        Self::new()
    }

    /// Preset: high-throughput server.
    ///
    /// Uses 2x the deterministic default worker count and a larger steal batch
    /// size (32) to amortize scheduling overhead.
    ///
    /// ```ignore
    /// let rt = RuntimeBuilder::high_throughput()
    ///     .blocking_threads(4, 256)
    ///     .build()?;
    /// ```
    #[must_use]
    pub fn high_throughput() -> Self {
        let workers = RuntimeConfig::default_worker_threads()
            .saturating_mul(2)
            .max(1);
        Self::new().worker_threads(workers).steal_batch_size(32)
    }

    /// Preset: low-latency interactive application.
    ///
    /// Uses smaller steal batches (4) to reduce tail latency at the cost of
    /// throughput. Its `poll_budget` of 32 only makes a self-waking root back off sooner.
    ///
    /// ```ignore
    /// let rt = RuntimeBuilder::low_latency()
    ///     .worker_threads(2)
    ///     .build()?;
    /// ```
    #[must_use]
    pub fn low_latency() -> Self {
        Self::new().steal_batch_size(4).poll_budget(32)
    }
}

/// Sub-builder for deadline monitoring configuration.
///
/// Obtained through [`RuntimeBuilder::deadline_monitoring`]. Allows fine-grained
/// control over deadline checking intervals, warning thresholds, and adaptive
/// deadline behavior.
///
/// # Example
///
/// ```ignore
/// use std::time::Duration;
///
/// RuntimeBuilder::new()
///     .deadline_monitoring(|m| {
///         m.enabled(true)
///          .check_interval(Duration::from_secs(1))
///          .warning_threshold_fraction(0.2) // warn at 80% of deadline
///          .checkpoint_timeout(Duration::from_secs(30))
///          .adaptive_enabled(true)
///          .adaptive_warning_percentile(0.95)
///          .on_warning(|w| eprintln!("deadline warning: {w:?}"))
///     })
///     .build()?;
/// ```
pub struct DeadlineMonitoringBuilder {
    config: MonitorConfig,
    on_warning: Option<Arc<dyn Fn(DeadlineWarning) + Send + Sync>>,
}

impl DeadlineMonitoringBuilder {
    fn new() -> Self {
        Self {
            config: MonitorConfig::default(),
            on_warning: None,
        }
    }

    /// Use an explicit monitor configuration.
    #[must_use]
    pub fn config(mut self, config: MonitorConfig) -> Self {
        self.config = config;
        self
    }

    /// Set how often the monitor should scan for warnings.
    ///
    /// A zero interval is normalized to the default [`MonitorConfig`] interval
    /// when the runtime is constructed, preventing an unbounded scan loop.
    #[must_use]
    pub fn check_interval(mut self, interval: Duration) -> Self {
        self.config.check_interval = interval;
        self
    }

    /// Set the fraction of deadline remaining that triggers a warning.
    #[must_use]
    pub fn warning_threshold_fraction(mut self, fraction: f64) -> Self {
        self.config.warning_threshold_fraction = fraction;
        self
    }

    /// Set how long a task may go without progress before warning.
    #[must_use]
    pub fn checkpoint_timeout(mut self, timeout: Duration) -> Self {
        self.config.checkpoint_timeout = timeout;
        self
    }

    /// Use an explicit adaptive deadline configuration.
    #[must_use]
    pub fn adaptive_config(mut self, config: AdaptiveDeadlineConfig) -> Self {
        self.config.adaptive = config;
        self
    }

    /// Enable or disable adaptive deadline thresholds.
    #[must_use]
    pub fn adaptive_enabled(mut self, enabled: bool) -> Self {
        self.config.adaptive.adaptive_enabled = enabled;
        self
    }

    /// Set the adaptive warning percentile.
    #[must_use]
    pub fn adaptive_warning_percentile(mut self, percentile: f64) -> Self {
        self.config.adaptive.warning_percentile = percentile;
        self
    }

    /// Set the minimum samples required for adaptive thresholds.
    #[must_use]
    pub fn adaptive_min_samples(mut self, min_samples: usize) -> Self {
        self.config.adaptive.min_samples = min_samples;
        self
    }

    /// Set the maximum history length per task type.
    #[must_use]
    pub fn adaptive_max_history(mut self, max_history: usize) -> Self {
        self.config.adaptive.max_history = max_history;
        self
    }

    /// Set the fallback threshold used before enough samples are collected.
    #[must_use]
    pub fn adaptive_fallback_threshold(mut self, threshold: Duration) -> Self {
        self.config.adaptive.fallback_threshold = threshold;
        self
    }

    /// Enable or disable deadline monitoring.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    /// Register a custom warning handler.
    #[must_use]
    pub fn on_warning<F>(mut self, f: F) -> Self
    where
        F: Fn(DeadlineWarning) + Send + Sync + 'static,
    {
        self.on_warning = Some(Arc::new(f));
        self
    }

    #[allow(clippy::type_complexity)]
    fn finish(
        self,
    ) -> (
        MonitorConfig,
        Option<Arc<dyn Fn(DeadlineWarning) + Send + Sync>>,
    ) {
        (self.config, self.on_warning)
    }
}

/// What the builder hands to the runtime for the check of spawns.
#[cfg(feature = "full-runtime")]
struct SpawnAuthorization {
    required_key: Option<crate::security::key::AuthKey>,
    revocations: Option<crate::cx::macaroon::RevocationSet>,
}

impl Default for RuntimeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

fn scheduler_adaptive_ready_batch_profile(
    config: AdaptiveReadyBatchConfig,
) -> Option<AdaptiveBatchSizingProfile> {
    config.enabled.then_some(AdaptiveBatchSizingProfile {
        enabled: true,
        min_batch_size: config.min_batch_size,
        max_batch_size: config.max_batch_size,
        scale_up_ready_depth: config.scale_up_ready_depth,
        scale_up_in_flight: config.scale_up_in_flight,
        scale_up_claim_failures: config.scale_up_claim_failures,
        cancel_debt_floor: config.cancel_debt_floor,
        cooldown_steps: config.cooldown_steps,
    })
}

/// Result of [`Runtime::drain_root_region`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootDrainOutcome {
    /// The root and its descendants closed after their tasks, obligations,
    /// and finalizers completed the close protocol, with no reserved admission
    /// or unfinished root-drain or deferred cancellation batch remaining.
    Quiescent,
    /// The bound elapsed before close completed. The borrowed drain call
    /// retains unfinished work; subsequent teardown is a separate operation.
    TimedOut,
}

/// Terminal observation from [`Runtime::shutdown_drained`].
///
/// A timed-out report retains the runtime and its unfinished work. It does
/// not certify that a non-cooperative task or pending finalizer was cleaned up.
/// Resource counts can all be zero while a root-drain or previously taken
/// deferred cancellation batch still owns callbacks or target destructors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootDrainReport {
    /// Whether the root close protocol completed within the requested bound.
    pub outcome: RootDrainOutcome,
    /// Wall-clock time spent requesting and observing the drain.
    pub elapsed: Duration,
    /// Non-terminal tasks, including running asynchronous finalizers.
    pub live_tasks: usize,
    /// Obligations still awaiting commit or abort.
    pub pending_obligations: usize,
    /// Regions that have not completed their close protocol.
    pub live_regions: usize,
    /// Finalizers not yet dispatched; running finalizers count in `live_tasks`.
    pub queued_finalizers: usize,
    /// Reserved task admissions that have not been applied.
    pub pending_spawns: usize,
    /// Accepted obligation publications still awaiting application.
    pub has_pending_obligation_posts: bool,
}

/// A snapshot of progress through the runtime's root close protocol.
///
/// Obtain this through [`Runtime::root_drain_progress`] after queuing
/// [`Runtime::request_root_drain`]. Reading progress never polls a task,
/// dispatches a cancellation callback, or retires a captured value. Continue
/// driving the runtime until [`Self::is_quiescent`] returns `true`.
///
/// Zero resource counts alone do not establish quiescence: callbacks or
/// destructors may still own cancellation or cleanup completion credits.
/// Unlike [`RootDrainReport`], this observation does not imply that a deadline
/// has expired. The host owns its waiting policy and deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RootDrainProgress {
    /// The root region has completed its close protocol and left the table.
    pub root_closed: bool,
    /// Non-terminal tasks, including running asynchronous finalizers.
    pub live_tasks: usize,
    /// Obligations still awaiting commit or abort.
    pub pending_obligations: usize,
    /// Regions that have not completed their close protocol.
    pub live_regions: usize,
    /// Finalizers not yet dispatched; running finalizers count in `live_tasks`.
    pub queued_finalizers: usize,
    /// Reserved task admissions that have not been applied.
    pub pending_spawns: usize,
    /// Accepted obligation publications still awaiting application.
    pub has_pending_obligation_posts: bool,
    /// Cancellation batches whose publications or callbacks have not retired.
    pub has_outstanding_cancel_dispatches: bool,
    /// Prepared cleanup storage still queued for or undergoing retirement.
    pub has_prepared_cleanup_retirements: bool,
    /// Region heap retirement or acknowledgement work remains outstanding.
    pub has_heap_retirements: bool,
}

impl RootDrainProgress {
    /// Whether the full root-drain completion predicate held in this snapshot.
    ///
    /// An empty but still-open runtime returns `false`. Cancellation effects,
    /// prepared cleanup, and heap retirements must finish even after all task
    /// and region counts reach zero.
    #[must_use]
    pub const fn is_quiescent(&self) -> bool {
        self.root_closed
            && self.live_tasks == 0
            && self.pending_obligations == 0
            && self.live_regions == 0
            && self.queued_finalizers == 0
            && self.pending_spawns == 0
            && !self.has_pending_obligation_posts
            && !self.has_outstanding_cancel_dispatches
            && !self.has_prepared_cleanup_retirements
            && !self.has_heap_retirements
    }
}

/// High-level scheduling classification for one bounded host pump turn.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePumpOutcome {
    /// No runnable task, timer expiry, admission, or lifecycle maintenance step
    /// executed during this turn (`steps == 0 && !budget_exhausted`).
    Idle,
    /// One or more scheduler steps executed and runnable work drained before
    /// reaching the caller's step allowance (`steps > 0 && !budget_exhausted`).
    Progressed {
        /// Number of scheduler steps executed in this turn.
        steps: usize,
    },
    /// The caller's step allowance was reached (including a zero-step probe
    /// `pump(0)`), so runnable work may still remain and the host should
    /// schedule another turn before sleeping (`budget_exhausted == true`).
    BudgetExhausted {
        /// Number of scheduler steps executed before hitting the allowance.
        steps: usize,
    },
}

/// Observation from one bounded turn of a native caller-driven runtime.
///
/// Idle is a scheduling observation, not a quiescence certificate. Parked
/// tasks, obligations, and regions remain owned by the runtime between turns.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePumpReport {
    /// Successful scheduler steps, including task polls and lifecycle work.
    /// This never exceeds the budget passed to [`Runtime::pump`].
    pub steps: usize,
    /// The entire step budget was consumed. Schedule another host turn before
    /// waiting for an external wake; ready work may still remain.
    pub budget_exhausted: bool,
    /// Maximum suggested delay before the next turn, relative to this report.
    ///
    /// Ready work and an exhausted budget report zero. Otherwise this includes
    /// the earliest timer or scheduler deadline. Registered I/O also caps the
    /// delay at the runtime's native readiness polling interval (250 ms),
    /// because no worker polls the OS reactor between caller-driven turns.
    /// Outstanding cancellation or prepared-cleanup effects also cap the delay
    /// at 250 ms: releasing their completion credits may not publish a wake.
    /// Queued cleanup work requests an immediate turn. `None` means no such
    /// deadline, I/O registration, or outstanding effect was observed.
    ///
    /// This is a snapshot. A host must latch notifications installed through
    /// [`Runtime::set_wake_notifier`] and check that latch before sleeping.
    /// With a virtual clock, the host remains responsible for advancing time.
    pub next_wake_after: Option<Duration>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RuntimePumpReport {
    /// Classifies this turn as idle, progressed, or budget-exhausted.
    #[must_use]
    pub const fn outcome(&self) -> RuntimePumpOutcome {
        if self.budget_exhausted {
            RuntimePumpOutcome::BudgetExhausted { steps: self.steps }
        } else if self.steps == 0 {
            RuntimePumpOutcome::Idle
        } else {
            RuntimePumpOutcome::Progressed { steps: self.steps }
        }
    }

    /// Returns `true` when zero steps ran and the turn did not exhaust its budget.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.steps == 0 && !self.budget_exhausted
    }

    /// Returns `true` when at least one scheduler step ran during this turn.
    #[must_use]
    pub const fn made_progress(&self) -> bool {
        self.steps > 0
    }
}

/// Why a native embedding operation could not drive or configure its runtime.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePumpError {
    /// Only the [`RuntimeBuilder::caller_driven`] topology supports host turns.
    UnsupportedTopology,
    /// Another turn, `block_on`, or root drain currently owns the worker.
    /// Also returned when a native local host belongs to another thread or
    /// its initial binding is attempted after the worker has already run.
    Busy,
    /// Runtime teardown has stopped the scheduler or retired the worker.
    Shutdown,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Display for RuntimePumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedTopology => {
                f.write_str("native pumping requires RuntimeBuilder::caller_driven()")
            }
            Self::Busy => f.write_str("the caller-driven runtime worker is already being driven"),
            Self::Shutdown => f.write_str("the caller-driven runtime has shut down"),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for RuntimePumpError {}

/// A native event loop's thread-bound view of a caller-driven runtime.
///
/// Create this with [`Runtime::native_host`] before driving the runtime for
/// the first time. It allows the host to submit `!Send` futures directly,
/// including between pump turns. The futures remain owned by the runtime's
/// root region and are polled only on the bound host thread.
///
/// The view is neither `Send` nor `Sync`. Its thread binding is permanent for
/// this runtime: dropping a view does not cancel work or release the binding.
/// The same thread can obtain another view, but transferring local execution
/// to a different thread requires a new runtime. For structured cleanup,
/// call [`Self::request_root_drain`] and keep pumping on the owner thread
/// until [`Self::root_drain_progress`] reports quiescence.
///
/// The view cannot be transferred to another thread:
///
/// ```compile_fail
/// use asupersync::runtime::RuntimeBuilder;
///
/// let runtime = RuntimeBuilder::caller_driven().build().unwrap();
/// let host = runtime.native_host().unwrap();
/// std::thread::scope(|scope| {
///     scope.spawn(move || host.pump(1));
/// });
/// ```
#[cfg(not(target_arch = "wasm32"))]
pub struct NativeLocalHost<'runtime> {
    runtime: &'runtime Runtime,
    _thread_affine: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for NativeLocalHost<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeLocalHost").finish_non_exhaustive()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeLocalHost<'_> {
    /// Runs one bounded host turn on this view's owner thread.
    ///
    /// This has the same budget, wake hints, and shutdown behavior as
    /// [`Runtime::pump`]. The budget counts scheduler steps; it does not
    /// preempt a blocking poll or destructor.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimePumpError::Busy`] for recursive or concurrent driving,
    /// or [`RuntimePumpError::Shutdown`] after runtime shutdown.
    pub fn pump(&self, max_steps: usize) -> Result<RuntimePumpReport, RuntimePumpError> {
        self.runtime.pump(max_steps)
    }

    /// Runs a single bounded host pump step (`self.pump(1)`).
    ///
    /// # Errors
    ///
    /// Returns the same [`RuntimePumpError`] variants as [`Self::pump`].
    pub fn pump_step(&self) -> Result<RuntimePumpReport, RuntimePumpError> {
        self.runtime.pump_step()
    }

    /// Returns the host-services profile governing this runtime.
    #[must_use]
    pub fn host_services_kind(&self) -> RuntimeHostServicesKind {
        self.runtime.host_services_kind()
    }

    /// Returns which side owns worker execution for this runtime.
    #[must_use]
    pub fn worker_ownership(&self) -> RuntimeWorkerOwnership {
        self.runtime.worker_ownership()
    }

    /// Queues root shutdown cancellation for a subsequent host turn.
    ///
    /// This does not drive the worker or wait for cleanup. Keep calling
    /// [`Self::pump`] and inspecting [`Self::root_drain_progress`] until the
    /// full close protocol completes. See [`Runtime::request_root_drain`].
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] after runtime admission closes.
    pub fn request_root_drain(&self) -> Result<(), SpawnError> {
        self.runtime.request_root_drain()
    }

    /// Observes root-drain progress without performing cleanup work.
    ///
    /// [`RootDrainProgress::is_quiescent`] includes outstanding cancellation
    /// and retirement credits as well as tasks, obligations, and finalizers.
    #[must_use]
    pub fn root_drain_progress(&self) -> RootDrainProgress {
        self.runtime.root_drain_progress()
    }

    /// Queues a local future in the runtime's root region.
    ///
    /// This may be called before or between turns, outside a task poll. The
    /// future and its output may contain `Rc` or other `!Send` values. The
    /// host's wake notifier is signalled, but the future is not polled until
    /// the owner drives the runtime. Awaiting its join returns
    /// `Result<F::Output, JoinError>`.
    ///
    /// # Panics
    ///
    /// Panics if spawn authority is unavailable or admission is denied.
    pub fn spawn_local<F>(&self, future: F) -> LocalJoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.try_spawn_local(future)
            .expect("failed to spawn native host local task")
    }

    /// Tries to queue a local future without borrowing or driving the worker.
    ///
    /// The normal spawn-authority checks, root-region admission limits,
    /// pending-spawn accounting, and cancellation protocol all apply. This
    /// grants access only to the bound thread's local lane.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] after admission closes, or
    /// the existing spawn-authority and admission errors when refused.
    pub fn try_spawn_local<F>(&self, future: F) -> Result<LocalJoinHandle<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.runtime
            .require_native_pump()
            .map_err(|_| SpawnError::RuntimeUnavailable)?;
        let driver = self
            .runtime
            .inner
            .current_thread_driver
            .get()
            .ok_or(SpawnError::RuntimeUnavailable)?;
        if !driver.native_host_is_owned_by_current_thread() {
            return Err(SpawnError::LocalSchedulerUnavailable);
        }
        self.runtime
            .inner
            .spawn_local_with_host_authority(future, true)
    }
}

/// The runtime owns callbacks; retained task wakers hold only a weak reference
/// to this slot. Capture retirement must happen outside its lock, including
/// when a callback replaces itself or a producer drops the last snapshot.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct NativeHostWake {
    callback: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeHostWake {
    fn contain(effect: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(effect))
            && let Err(secondary) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
        {
            std::mem::forget(secondary);
        }
    }

    fn notify(&self) {
        let callback = self.callback.lock().clone();
        if let Some(callback) = callback {
            Self::contain(|| callback());
            Self::contain(|| drop(callback));
        }
    }

    fn replace(&self, callback: Option<Arc<dyn Fn() + Send + Sync>>) {
        let previous = std::mem::replace(&mut *self.callback.lock(), callback);
        Self::contain(|| drop(previous));
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for NativeHostWake {
    fn drop(&mut self) {
        let previous = self.callback.get_mut().take();
        Self::contain(|| drop(previous));
    }
}

#[cfg(test)]
mod root_drain_tests;

/// A configured Asupersync runtime.
///
/// Created via [`RuntimeBuilder`]. The runtime owns worker threads and a
/// three-lane priority scheduler. Clone is cheap (shared `Arc`).
///
/// # Example
///
/// ```ignore
/// let runtime = RuntimeBuilder::new().worker_threads(2).build()?;
///
/// // Run a future to completion on the current thread.
/// let result = runtime.block_on(async { 1 + 1 });
/// assert_eq!(result, 2);
///
/// // Spawn from outside async context via a handle.
/// let handle = runtime.handle().spawn(async { 42u32 });
/// let value = runtime.block_on(handle);
/// assert_eq!(value, 42);
/// ```
#[derive(Clone)]
pub struct Runtime {
    inner: Arc<dyn ErasedRuntime>,
}

impl Runtime {
    /// Construct a runtime from the given configuration.
    #[allow(clippy::result_large_err)]
    pub fn with_config(config: RuntimeConfig) -> Result<Self, Error> {
        let host_services = default_runtime_host_services();
        Self::with_config_and_platform(config, None, None, None, None, host_services.as_ref())
    }

    /// Construct a runtime from the given configuration and reactor.
    #[allow(clippy::result_large_err)]
    pub fn with_config_and_reactor(
        config: RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
    ) -> Result<Self, Error> {
        let host_services = default_runtime_host_services();
        Self::with_config_and_platform(config, reactor, None, None, None, host_services.as_ref())
    }

    /// Construct a runtime from configuration, explicit platform seams, and
    /// startup host services.
    #[allow(clippy::result_large_err)]
    fn with_config_and_platform(
        config: RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        host_services: &dyn RuntimeHostServices,
    ) -> Result<Self, Error> {
        Self::with_config_and_platform_snapshot(
            config,
            reactor,
            io_driver,
            timer_driver,
            entropy_source,
            None,
            host_services,
            false,
            #[cfg(feature = "full-runtime")]
            None,
            #[cfg(feature = "full-runtime")]
            None,
            BlockingQueuePolicy::Fifo,
            BlockingAdmissionPolicy::Unbounded,
            None,
        )
    }

    /// `current_thread` selects the caller-driven worker topology of
    /// [`RuntimeBuilder::current_thread`] (GH#58); it is honoured only for a
    /// single-worker configuration.
    #[allow(clippy::result_large_err)]
    fn with_config_and_platform_snapshot(
        config: RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        terminal_io_reactor_snapshot: Option<IoReactorCapabilitySnapshot>,
        host_services: &dyn RuntimeHostServices,
        current_thread: bool,
        #[cfg(feature = "full-runtime")] scheduler_evidence_sink: Option<
            Arc<dyn crate::evidence_sink::EvidenceSink>,
        >,
        #[cfg(feature = "full-runtime")] required_spawn_authorization: Option<SpawnAuthorization>,
        blocking_queue_policy: BlockingQueuePolicy,
        blocking_admission_policy: BlockingAdmissionPolicy,
        blocking_thread_stack_size: Option<usize>,
    ) -> Result<Self, Error> {
        Self::with_config_and_platform_snapshot_and_storage(
            config,
            reactor,
            io_driver,
            timer_driver,
            entropy_source,
            terminal_io_reactor_snapshot,
            host_services,
            current_thread,
            #[cfg(feature = "full-runtime")]
            scheduler_evidence_sink,
            #[cfg(feature = "full-runtime")]
            required_spawn_authorization,
            blocking_queue_policy,
            blocking_admission_policy,
            blocking_thread_stack_size,
            None,
        )
    }

    #[allow(clippy::result_large_err)]
    fn with_config_and_platform_snapshot_and_storage(
        mut config: RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        terminal_io_reactor_snapshot: Option<IoReactorCapabilitySnapshot>,
        host_services: &dyn RuntimeHostServices,
        current_thread: bool,
        #[cfg(feature = "full-runtime")] scheduler_evidence_sink: Option<
            Arc<dyn crate::evidence_sink::EvidenceSink>,
        >,
        #[cfg(feature = "full-runtime")] required_spawn_authorization: Option<SpawnAuthorization>,
        blocking_queue_policy: BlockingQueuePolicy,
        blocking_admission_policy: BlockingAdmissionPolicy,
        blocking_thread_stack_size: Option<usize>,
        storage_bounds: Option<RuntimeStorageBounds>,
    ) -> Result<Self, Error> {
        config.normalize();
        if let Some(bounds) = storage_bounds {
            // Only this separately selected checked API bypasses legacy floors.
            config.capacity_hints = Some(bounds.tables());
        }
        if let Some(monitor) = config.deadline_monitor.as_mut()
            && monitor.check_interval.is_zero()
        {
            monitor.check_interval = MonitorConfig::default().check_interval;
        }
        if let Some(mapping) = config.worker_cohort_map.as_ref() {
            mapping
                .validate_for_workers(config.worker_threads)
                .map_err(|message| {
                    Error::new(crate::error::ErrorKind::ConfigError)
                        .with_message(message.to_string())
                })?;
        }
        #[cfg(target_arch = "wasm32")]
        {
            if host_services.kind() != RuntimeHostServicesKind::BrowserMicrotask {
                let _ = (
                    reactor,
                    io_driver,
                    timer_driver,
                    entropy_source,
                    terminal_io_reactor_snapshot,
                    current_thread,
                );
                return Err(Error::new(crate::error::ErrorKind::ConfigError)
                    .with_message(unsupported_browser_bootstrap_message(host_services)));
            }
            config.worker_threads = 1;
            let (inner, workers) = RuntimeInner::new(
                config,
                reactor,
                io_driver,
                timer_driver,
                entropy_source,
                terminal_io_reactor_snapshot,
                host_services,
                #[cfg(feature = "full-runtime")]
                scheduler_evidence_sink,
                blocking_queue_policy,
                blocking_admission_policy,
                blocking_thread_stack_size,
                storage_bounds,
            );
            #[cfg(feature = "full-runtime")]
            inner.install_required_spawn_authorization(required_spawn_authorization);
            let inner = Arc::new(inner);
            if let Some(pump) = host_services.browser_pump() {
                let _ = inner.browser_pump.set(pump);
            }
            let _ = host_services.spawn_workers(&inner, workers).map_err(|e| {
                Error::new(crate::error::ErrorKind::Internal)
                    .with_message(format!("runtime init: {e}"))
            })?;
            Ok(Self { inner })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (inner, workers) = RuntimeInner::new(
                config,
                reactor,
                io_driver,
                timer_driver,
                entropy_source,
                terminal_io_reactor_snapshot,
                host_services,
                #[cfg(feature = "full-runtime")]
                scheduler_evidence_sink,
                blocking_queue_policy,
                blocking_admission_policy,
                blocking_thread_stack_size,
                storage_bounds,
            );
            #[cfg(feature = "full-runtime")]
            inner.install_required_spawn_authorization(required_spawn_authorization);
            let inner = Arc::new(inner);
            if let Some(pump) = host_services.browser_pump() {
                let _ = inner.browser_pump.set(pump);
            }
            // GH#58: install the current-thread driver before the worker
            // thread exists, so that thread runs the loan protocol from its
            // first dispatch loop. A browser pump owns its worker instead:
            // installing a loan driver there would wait forever for a native
            // background thread that BrowserHostServices never starts.
            if current_thread
                && inner.config.worker_threads == 1
                && inner.browser_pump.get().is_none()
            {
                let gateway = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .spawn_gateway();
                let _ = inner.current_thread_driver.set(Arc::new(
                    crate::runtime::current_thread::CurrentThreadDriver::new(
                        gateway,
                        inner.scheduler.local_store_key(),
                    ),
                ));
            }
            let worker_threads = host_services.spawn_workers(&inner, workers).map_err(|e| {
                Error::new(crate::error::ErrorKind::Internal)
                    .with_message(format!("runtime init: {e}"))
            })?;
            *lock_state(&inner.worker_threads) = worker_threads;
            Ok(Self { inner })
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::result_large_err)]
    fn with_background_io_driver_start(
        self,
        start: impl FnOnce(&Arc<RuntimeInner>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let started = start(&Arc::clone(&self.inner).into_concrete());
        if let Err(error) = started {
            // A worker's start hook can already have retained a strong handle
            // or spawned a task holding one. Dropping this Runtime alone need
            // not stop those workers. Use the explicit shutdown/reaper path
            // even when the helper's thread could not be created.
            self.shutdown_background();
            return Err(error);
        }
        Ok(self)
    }

    /// Returns a handle that can spawn tasks from outside the runtime.
    #[must_use]
    pub fn handle(&self) -> RuntimeHandle {
        RuntimeHandle::strong(Arc::clone(&self.inner))
    }

    /// Returns the host-services profile that constructed this runtime.
    #[must_use]
    pub fn host_services_kind(&self) -> RuntimeHostServicesKind {
        self.inner.host_services_kind
    }

    /// Returns which side owns execution of this runtime's scheduler worker(s).
    #[must_use]
    pub fn worker_ownership(&self) -> RuntimeWorkerOwnership {
        self.inner.host_services_kind.worker_ownership()
    }

    /// Returns the browser worker pump if this runtime was constructed with [`BrowserHostServices`].
    #[must_use]
    pub fn browser_pump(&self) -> Option<Arc<BrowserWorkerPump>> {
        self.inner.browser_pump.get().map(Arc::clone)
    }

    /// Binds native local execution to this thread and returns a host view.
    ///
    /// Requires [`RuntimeBuilder::caller_driven`]. Establish the binding before
    /// the first nonzero [`Self::pump`], [`Self::block_on`], or root-drain drive.
    /// Queuing `Send` tasks, installing a notifier, and inspecting `pump(0)`
    /// before binding are allowed. Binding after a drive is refused because a
    /// previous thread may already own parked local work.
    ///
    /// The binding lasts for the runtime's lifetime, even when every view has
    /// been dropped. Repeated calls on the owner thread return new views.
    /// Other threads may publish `Send` work and request shutdown, but cannot
    /// pump the bound worker. Calls through raw `Runtime` clones obey the same
    /// ownership check. An unbound runtime keeps its existing driving behavior.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimePumpError::UnsupportedTopology`] for other runtime
    /// topologies, [`RuntimePumpError::Busy`] if first binding is too late,
    /// the worker is unavailable, or another thread owns the binding, and
    /// [`RuntimePumpError::Shutdown`] after shutdown.
    ///
    /// # Example
    ///
    /// ```
    /// use asupersync::runtime::RuntimeBuilder;
    /// use std::{cell::Cell, rc::Rc};
    ///
    /// let runtime = RuntimeBuilder::caller_driven().build().unwrap();
    /// let host = runtime.native_host().unwrap();
    /// let value = Rc::new(Cell::new(41));
    /// let task_value = Rc::clone(&value);
    /// let task = host.spawn_local(async move {
    ///     task_value.set(task_value.get() + 1);
    /// });
    /// while !task.is_finished() {
    ///     host.pump(16).unwrap();
    /// }
    /// assert_eq!(value.get(), 42);
    /// ```
    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_host(&self) -> Result<NativeLocalHost<'_>, RuntimePumpError> {
        use crate::runtime::current_thread::DriverHostBindError;

        self.require_native_pump()?;
        let driver = self
            .inner
            .current_thread_driver
            .get()
            .ok_or(RuntimePumpError::Shutdown)?;
        driver.try_bind_native_host().map_err(|error| match error {
            DriverHostBindError::Busy => RuntimePumpError::Busy,
            DriverHostBindError::Closed => RuntimePumpError::Shutdown,
        })?;
        self.require_native_pump()?;
        Ok(NativeLocalHost {
            runtime: self,
            _thread_affine: std::marker::PhantomData,
        })
    }

    /// Runs one bounded, non-parking turn of a native caller-driven runtime.
    ///
    /// This requires [`RuntimeBuilder::caller_driven`]. Each nonzero turn
    /// checks native I/O readiness without waiting, processes due timers, and
    /// performs at most `max_steps` scheduler steps. A zero budget polls
    /// nothing and reports an exhausted budget. Steps can include admission
    /// and lifecycle work as well as polling a task; this is not a wall-clock
    /// limit on user code, destructors, or internal synchronization.
    ///
    /// A turn retains parked tasks and pending local spawns for later turns.
    /// Drive on the same thread that owns any `!Send` tasks. Their futures
    /// cannot migrate merely because another thread calls this method. Bind
    /// a [native local host](Self::native_host) before the first drive to
    /// enforce that ownership and submit local futures between turns.
    /// Concurrent or recursive driving returns [`RuntimePumpError::Busy`]
    /// without waiting for the borrowed worker or taking it from another
    /// thread. The worker is returned even if task code unwinds.
    ///
    /// Inspect both fields of the report that describe the next turn. An
    /// exhausted budget requires another turn; otherwise wait for a latched
    /// host notification or `next_wake_after`, whichever comes first. Native
    /// I/O requires that timed turn even when no callback fires. Virtual time
    /// advances only when the host advances its supplied clock.
    ///
    /// This does not request root close. Use [`Self::request_root_drain`],
    /// continue pumping, and inspect [`Self::root_drain_progress`] for a host
    /// that must retain control between cleanup turns. Blocking callers may
    /// instead use [`Self::shutdown_drained`] and inspect its terminal report.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimePumpError::UnsupportedTopology`] for worker-driven or
    /// browser runtimes, [`RuntimePumpError::Busy`] while the worker is already
    /// borrowed or bound to another thread, or [`RuntimePumpError::Shutdown`]
    /// after scheduler shutdown.
    /// Observing shutdown also retires this thread's retained local admissions
    /// and parked local futures before returning the error.
    ///
    /// # Example
    ///
    /// ```
    /// use asupersync::runtime::{BlockingAdmissionPolicy, RuntimeBuilder};
    /// use std::sync::Arc;
    ///
    /// let runtime = RuntimeBuilder::caller_driven()
    ///     .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
    ///     .build().unwrap();
    /// let (signal, turns) = std::sync::mpsc::channel();
    /// runtime.set_wake_notifier(Arc::new(move || {
    ///     let _ = signal.send(());
    /// })).unwrap();
    /// let task = runtime.handle().spawn(async { 42 });
    /// let report = runtime.pump(32).unwrap();
    /// assert!(report.steps <= 32);
    /// assert!(task.is_finished());
    /// runtime.clear_wake_notifier().unwrap();
    /// drop(turns);
    /// ```
    #[cfg(not(target_arch = "wasm32"))]
    pub fn pump(&self, max_steps: usize) -> Result<RuntimePumpReport, RuntimePumpError> {
        use crate::runtime::current_thread::DriverPumpOutcome;

        if let Err(error) = self.require_native_pump() {
            if error == RuntimePumpError::Shutdown {
                self.inner.retire_stopped_local_work_on_current_thread();
            }
            return Err(error);
        }
        let driver = self
            .inner
            .current_thread_driver
            .get()
            // Teardown uses the driver's strong count to wait for every
            // caller-owned worker loan before retiring shared task storage.
            .cloned()
            .ok_or(RuntimePumpError::Shutdown)?;
        let _runtime = ScopedRuntimeHandle::new(RuntimeHandle::weak(Arc::downgrade(&self.inner)));
        let outcome = driver.try_pump(max_steps);
        // Shutdown can arrive during the final permitted poll, after the
        // driver's last pre-poll check. Retire this thread's local work while
        // its driver Arc still keeps shared task storage behind the loan fence.
        if self.inner.scheduler.is_shutdown() {
            self.inner.retire_stopped_local_work_on_current_thread();
            return Err(RuntimePumpError::Shutdown);
        }
        let (steps, budget_exhausted) = match outcome {
            DriverPumpOutcome::Idle => (0, false),
            DriverPumpOutcome::Progress(steps) => (steps, false),
            DriverPumpOutcome::BudgetExhausted(steps) => (steps, true),
            DriverPumpOutcome::Busy => return Err(RuntimePumpError::Busy),
            DriverPumpOutcome::Closed => {
                self.inner.retire_stopped_local_work_on_current_thread();
                return Err(RuntimePumpError::Shutdown);
            }
        };
        let next_wake_after = if budget_exhausted {
            Some(Duration::ZERO)
        } else {
            let io_pending = self
                .inner
                .io_service
                .as_ref()
                .is_some_and(|driver| !driver.is_empty());
            self.inner.scheduler.host_next_wake_after(io_pending)
        };
        Ok(RuntimePumpReport {
            steps,
            budget_exhausted,
            next_wake_after,
        })
    }

    /// Runs a single bounded, non-parking worker pump step (`self.pump(1)`).
    ///
    /// A step polls native I/O readiness without waiting, processes due timers,
    /// and executes at most one scheduler step. Inspect
    /// [`RuntimePumpReport::outcome`] to distinguish [`RuntimePumpOutcome::Idle`]
    /// from [`RuntimePumpOutcome::BudgetExhausted`] (one step executed, hitting
    /// the single-step allowance).
    ///
    /// # Errors
    ///
    /// Returns the same [`RuntimePumpError`] variants as [`Self::pump`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn pump_step(&self) -> Result<RuntimePumpReport, RuntimePumpError> {
        self.pump(1)
    }

    /// Installs or replaces a native caller-driven host's wake notification.
    ///
    /// The callback runs on the thread publishing work, possibly another OS
    /// thread. It must be short and nonblocking: latch an event or queue a
    /// host-loop turn. Do not synchronously drive the runtime from it, because
    /// the worker may still be borrowed or a producer may own an internal
    /// lock. The callback is invoked once on installation so existing work
    /// cannot be missed. Later calls may coalesce; they are wake hints, not
    /// task counts. Earlier timer publication also signals this boundary.
    /// New registrations through [`IoDriverHandle::register`] signal it as well,
    /// including registrations made through an independently constructed handle.
    ///
    /// Invocation and capture destruction occur outside the callback-slot
    /// lock; panics are contained. A callback already in flight may finish
    /// after replacement, clearing, or shutdown. Retained task wakers do not
    /// retain the callback after the runtime is dropped. Avoid capturing a
    /// strong clone of this runtime in its own callback.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimePumpError::UnsupportedTopology`] unless the runtime
    /// is caller-driven, or [`RuntimePumpError::Shutdown`] if it has stopped.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_wake_notifier(
        &self,
        notifier: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), RuntimePumpError> {
        let host = self.require_native_pump()?;
        host.replace(Some(notifier));
        host.notify();
        Ok(())
    }

    /// Removes a native host's wake callback and retires it outside the slot
    /// lock. An invocation already in flight may finish. Clearing is allowed
    /// after shutdown and does not cancel pending work.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimePumpError::UnsupportedTopology`] unless the runtime
    /// was constructed with [`RuntimeBuilder::caller_driven`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn clear_wake_notifier(&self) -> Result<(), RuntimePumpError> {
        let host = self
            .inner
            .native_host_wake
            .as_ref()
            .ok_or(RuntimePumpError::UnsupportedTopology)?;
        host.replace(None);
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn require_native_pump(&self) -> Result<&Arc<NativeHostWake>, RuntimePumpError> {
        let host = self
            .inner
            .native_host_wake
            .as_ref()
            .ok_or(RuntimePumpError::UnsupportedTopology)?;
        if self.inner.scheduler.is_shutdown() {
            return Err(RuntimePumpError::Shutdown);
        }
        Ok(host)
    }

    /// Configure bounded startup preparation of root async cleanup.
    ///
    /// This reserves task/Cx storage for accepted callbacks. It does not make
    /// arbitrary callback polling, timers, or scheduler wake queues OOM-safe.
    pub fn configure_prepared_cleanup(
        &self,
        capacity: usize,
    ) -> Result<(), crate::runtime::state::PreparedCleanupError> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .configure_prepared_cleanup(capacity)
    }

    /// Register root cleanup while startup allocation and normal admission
    /// remain available, before tightening ordinary task/heap quotas.
    ///
    /// Accepted task generations remain dormant until the existing LIFO
    /// finalization path activates them. Refusal returns the original future.
    pub fn prepare_async_cleanup<F>(
        &self,
        future: F,
    ) -> Result<(), (crate::runtime::state::PreparedCleanupError, F)>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let dispatch = self.inner.scheduler.dispatch_task_table();
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut tasks = dispatch.as_ref().map_or(
            crate::runtime::state::AdmissionTaskTarget::Embedded,
            |table| {
                crate::runtime::state::AdmissionTaskTarget::External(
                    table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            },
        );
        state.prepare_async_cleanup_in(self.inner.root_region, future, &mut tasks, dispatch.clone())
    }

    /// Spawns a local `!Send` future pinned to the runtime's single worker thread.
    ///
    /// # Panics
    ///
    /// Panics if the runtime is no longer available or admission is denied.
    pub fn spawn_local<F>(&self, future: F) -> LocalJoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.try_spawn_local(future)
            .expect("failed to spawn local task")
    }

    /// Tries to spawn a local `!Send` future pinned to the runtime's single worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] if the runtime has shut down,
    /// or other admission errors if rejected.
    pub fn try_spawn_local<F>(&self, future: F) -> Result<LocalJoinHandle<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.inner.spawn_local(future)
    }

    /// Run a future to completion on the current thread.
    ///
    /// While the future is being polled, a thread-local [`RuntimeHandle`] is
    /// available via [`Runtime::current_handle`]. This allows futures inside
    /// `block_on` to spawn tasks onto the real scheduler without having to
    /// thread the handle through every layer.
    ///
    /// How the future runs depends on the runtime flavor:
    ///
    /// - On a [`RuntimeBuilder::current_thread`] runtime the calling thread
    ///   borrows the runtime's single worker for the life of the call: the
    ///   root future is a registered task with `spawn_local` authority, every
    ///   task, timer and reactor turn of the runtime runs on the caller, and
    ///   nothing else progresses while the root itself is being polled. See
    ///   the preset's docs for the nesting rules and the synchronous-blocking
    ///   caveat. After the root completes, already-runnable work is drained
    ///   for a bounded number of dispatch turns before this returns.
    /// - Other flavors poll the future on the caller as a registered root task
    ///   with checked obligation authority and root cancellation. The record
    ///   retires after the future's destructor, including on panic. Spawned
    ///   tasks run on workers and may outlive this call. If root admission fails
    ///   (closed region or task limit), the compatibility fallback runs without
    ///   checked holder authority.
    ///
    /// A future of more than 2 KiB is moved to the heap once. An unoptimized
    /// build would otherwise keep a copy of it on the caller's stack for every
    /// layer between this call and the poll.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        // Decided here as well: passing it on by value is one more copy.
        if std::mem::size_of::<F>() > LARGE_ROOT_FUTURE {
            return self.block_on_root(Budget::INFINITE, Box::pin(future));
        }
        self.block_on_root(Budget::INFINITE, future)
    }

    /// Run a future to completion with an explicit root budget.
    ///
    /// Uses the same task ownership, worker borrowing, and panic behavior as
    /// [`Self::block_on`], and moves a large future to the heap as it does.
    /// The future may borrow from the caller and need not be `Send` or
    /// `'static`. [`Cx::current`](crate::cx::Cx::current) exposes the root's
    /// live budget; tasks spawned through it inherit the remaining budget and
    /// spend their own poll quotas.
    ///
    /// Each actual poll of the root consumes one finite quota unit. A poll
    /// attempted after exhaustion requests [`CancelKind::PollQuota`](crate::types::CancelKind::PollQuota);
    /// a checkpoint can also observe exhaustion on the poll that spends the
    /// last unit. Admission and retirement of the current-thread root's
    /// accounting task do not consume quota. `Budget::INFINITE` preserves
    /// [`Self::block_on`]'s unlimited root budget.
    /// Finite deadlines also wake parked cancel-aware roots through the
    /// runtime's timer driver, including when root admission is refused.
    ///
    /// Cancellation is cooperative: this returns the future's own output,
    /// after its cleanup completes. It cannot preempt a poll that does not
    /// yield. Once cancellation or terminal cleanup begins, the driver stops
    /// charging polls and does not replace an existing cancellation reason.
    /// Explicit checkpoints retain their usual budget-exhaustion checks.
    pub fn block_on_with_budget<F: Future>(&self, budget: Budget, future: F) -> F::Output {
        if std::mem::size_of::<F>() > LARGE_ROOT_FUTURE {
            return self.block_on_root(budget, Box::pin(future));
        }
        self.block_on_root(budget, future)
    }

    fn block_on_root<F: Future>(&self, budget: Budget, future: F) -> F::Output {
        let _guard = ScopedRuntimeHandle::new(self.handle());
        // #41: install an ambient Cx backed by this runtime's drivers (IO, timer, blocking pool,
        // observability). Without it `Cx::current()` is None inside the polled future, and public
        // async networking (e.g. `TcpListener::accept`) spins on `WouldBlock` instead of waiting
        // through the reactor. `_cx_guard` installs it for the poll and removes it on return, as
        // `block_on_with_cx` does for a caller that has a request-scoped Cx.
        let request_cx = self.request_cx_with_budget(budget);
        let _cx_guard = crate::cx::Cx::set_current(Some(request_cx.clone()));
        // GH#58 / br-asupersync-94jh37: on a `RuntimeBuilder::current_thread()`
        // runtime the calling thread drives the single worker for the life
        // of this call and the root is a registered task (see
        // `crate::runtime::current_thread`). A nested call from the root
        // future drives the worker re-entrantly. The driver hands the future
        // back untouched when the worker cannot be borrowed (a call from
        // inside a task poll, a concurrent call from another thread while the
        // worker is on loan, the worker thread itself, shutdown), in which
        // case the caller-polled path below admits its own ownership record.
        // Retain a driver owner through the whole loan, including root drop
        // and unwind. The shutdown reaper waits for these owners before
        // retiring shared task storage after the background worker exits.
        let future = match self.inner.current_thread_driver.get().cloned() {
            Some(driver) => match driver.drive(&self.inner.scheduler, &request_cx, future, || {
                self.inner.retire_tasks_from_stopped_loan();
            }) {
                Ok(output) => return output,
                Err(future) => future,
            },
            None => future,
        };
        // Admit synchronously: this fallback also runs when block_on is nested
        // inside a worker poll. Waiting for a spawned accounting task here could
        // require the very worker occupied by the caller. The actual future
        // remains pinned on this thread and need not be Send or 'static.
        let mut registration = CallerTaskRegistration::new(&self.inner, &request_cx).ok();
        let _caller_cx_guard = registration
            .as_ref()
            .map(|registration| crate::cx::Cx::set_current(Some(registration.cx.clone())));
        // Workers drive the tasks this root spawns, so the root may wait for them as a worker
        // would: a race whose winner panics joins its losers instead of polling them once.
        let _driven = (self.inner.current_thread_driver.get().is_none()
            && self.inner.config.worker_threads > 0)
            .then(crate::runtime::scheduler::three_lane::ScopedSchedulerDriven::enter);
        let output = run_future_with_budget(
            future,
            self.inner.config.poll_budget,
            Some(
                registration
                    .as_ref()
                    .map_or(&request_cx, |registration| &registration.cx),
            ),
        );
        if let Some(registration) = registration.as_mut() {
            registration.returned = true;
        }
        output
    }

    /// Run a future to completion with an ambient [`Cx`](crate::cx::Cx).
    ///
    /// This is for execution paths that are polled directly by `block_on`
    /// rather than through the scheduler, but still need `Cx::current()` to
    /// reflect the active request/task context.
    /// The driver charges this context's poll quota and arms its deadline
    /// after installing the caller's cancellation wake.
    #[allow(dead_code)]
    // Exposed to native integration tests (which drive real runtime scenarios
    // with a caller-supplied Cx, the companion to the public
    // `request_cx_with_budget`) under the opt-in test-internals feature, not the
    // stable public API. br-asupersync-ymj7j3.
    #[cfg_attr(feature = "test-internals", visibility::make(pub))]
    pub(crate) fn block_on_with_cx<F: Future>(
        &self,
        request_cx: crate::cx::Cx,
        future: F,
    ) -> F::Output {
        let _runtime_guard = ScopedRuntimeHandle::new(self.handle());
        let _cx_guard = crate::cx::Cx::set_current(Some(request_cx.clone()));
        run_future_with_budget(future, self.inner.config.poll_budget, Some(&request_cx))
    }

    /// Run a future to completion using the currently installed runtime handle
    /// while temporarily overriding the ambient [`Cx`](crate::cx::Cx).
    ///
    /// Unlike [`block_on_with_cx`](Self::block_on_with_cx), this preserves the
    /// existing thread-local runtime handle instead of replacing it. That is
    /// required for framework adapter paths that are invoked from within an
    /// already-running runtime task and must not sever deadline/cancellation
    /// propagation by switching to a detached helper runtime.
    /// It uses the same quota and deadline enforcement as `block_on_with_cx`.
    #[allow(dead_code)]
    pub(crate) fn block_on_current_with_cx<F: Future>(
        request_cx: crate::cx::Cx,
        future: F,
    ) -> Option<F::Output> {
        let handle = Self::current_handle()?;
        let inner = handle.try_inner().ok()?;
        let _cx_guard = crate::cx::Cx::set_current(Some(request_cx.clone()));
        Some(run_future_with_budget(
            future,
            inner.config.poll_budget,
            Some(&request_cx),
        ))
    }

    /// Create a request-scoped [`Cx`](crate::cx::Cx) backed by this runtime's
    /// drivers, tracing, and logical clock configuration.
    ///
    /// This is the ambient-free production entry point for an external
    /// consumer that must begin an operation with explicit runtime authority.
    /// The caller supplies the operation budget; the resulting context is
    /// bound to this runtime rather than manufacturing test-only authority.
    /// Construction alone does not arm a deadline timer. Runtime admission
    /// and direct adapter execution provide that boundary.
    #[must_use]
    pub fn request_cx_with_budget(&self, budget: Budget) -> crate::cx::Cx {
        build_request_cx_from_inner(&self.inner, budget)
    }

    /// Create a request-scoped [`Cx`](crate::cx::Cx) from the currently
    /// installed runtime handle, if one exists.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn current_request_cx_with_budget(budget: Budget) -> Option<crate::cx::Cx> {
        let handle = Self::current_handle()?;
        let inner = handle.try_inner().ok()?;
        Some(build_request_cx_from_inner(&inner, budget))
    }

    /// Returns a handle to the current runtime, if called from within
    /// [`Runtime::block_on`] or a worker thread.
    ///
    /// Returns `None` when called outside of a runtime context.
    ///
    /// # Example
    ///
    /// ```ignore
    /// runtime.block_on(async {
    ///     let handle = Runtime::current_handle()
    ///         .expect("inside block_on");
    ///     handle.spawn(async { do_work().await });
    /// });
    /// ```
    ///
    /// Returns `None` when no runtime is installed on the current thread and
    /// during thread-local teardown, where the ambient handle is no longer
    /// accessible.
    #[must_use]
    pub fn current_handle() -> Option<RuntimeHandle> {
        CURRENT_RUNTIME_HANDLE
            .try_with(|cell| cell.borrow().clone())
            .unwrap_or(None)
    }

    /// Returns a reference to the runtime configuration.
    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.inner.config
    }

    /// Returns the immutable reactor selection and advanced-capability receipt.
    #[must_use]
    pub fn io_reactor_capability_snapshot(&self) -> IoReactorCapabilitySnapshot {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .io_reactor_capability_snapshot()
    }

    /// Returns the latest worker-local fairness certificate for each runtime worker.
    ///
    /// Entries are ordered by worker id. Busy workers publish snapshots at a
    /// bounded dispatch cadence and publish their final dispatch state before
    /// idle parking and shutdown.
    ///
    /// This is an aggregate of worker-local dispatch-step observations. It does
    /// not prove wall-clock latency, bounded task poll duration, global priority
    /// ordering, or cross-worker fairness.
    #[must_use]
    pub fn preemption_fairness_certificates(&self) -> Vec<PreemptionFairnessCertificate> {
        self.inner.scheduler.preemption_fairness_certificates()
    }

    /// Shut down the runtime, waiting at most `timeout` for teardown to finish.
    ///
    /// Ordinary `Runtime` drop from outside its workers performs a blocking
    /// teardown: it signals the scheduler, then joins every worker thread with
    /// no bound. A final owner dropped by an async or blocking-pool worker
    /// transfers those joins and the retained runtime state to a teardown
    /// thread so that its own poll or blocking closure can finish. A future
    /// that blocks inside `poll` (in violation of the cooperative contract)
    /// keeps its worker from returning, so plain drop can wait forever ([#60]).
    ///
    /// This method is the bounded alternative. It synchronously closes every
    /// runtime-owned spawn gateway, then a background reaper waits for any
    /// already-started publication, coordinates scheduler and blocking-pool
    /// shutdown, and runs the normal teardown. The caller waits at most
    /// `timeout` for that teardown to complete.
    ///
    /// Pending local admissions owned by the calling thread are cancelled
    /// after its spawn gateway closes. Their `!Send` captures must be destroyed
    /// on that thread; arbitrary capture destructors can extend the call beyond
    /// the timeout. Native host threads retire their parked local futures when
    /// they next observe shutdown through `Runtime::pump` or exit.
    ///
    /// Returns `true` when teardown fully completed within the bound.
    /// Returns `false` when the bound elapsed first or the reaper thread could
    /// not be created. After a timeout, teardown continues on the background
    /// reaper thread, which retains a strong runtime reference while any cloned
    /// `Runtime` or strong [`RuntimeHandle`] remains. This ensures the final,
    /// potentially unbounded destructor also runs on the reaper rather than on
    /// whichever application thread releases the last external owner. If
    /// thread creation itself fails, new spawn admission remains closed and a
    /// bounded best effort signals the scheduler after any in-flight
    /// publication that finishes within the bound. Blocking-pool admission
    /// closes synchronously in every case, while scheduler shutdown follows
    /// the admitted publication boundary. The reaper performs the pool's
    /// potentially blocking condition-variable coordination. A blocking
    /// wrapper that has reached the scheduler but not yet submitted its closure
    /// may therefore observe pool shutdown; the blocking submission boundary
    /// handles that rejection through its deterministic fallback.
    /// The runtime is then intentionally retained until process exit instead of
    /// running an unbounded destructor on this caller. In either case,
    /// scheduler state, runtime state, timer/IO drivers, and the blocking pool
    /// remain alive for as long as a blocked worker can still touch them. Join
    /// handles for unfinished tasks observe cancellation exactly as with
    /// ordinary runtime drop.
    ///
    /// Cloned `Runtime`s and strong [`RuntimeHandle`]s keep the runtime alive as
    /// usual. The reaper waits until they are released; if that happens within
    /// the bound, this method can still return `true`. A successful `true`
    /// result therefore always means that final teardown actually completed,
    /// including the exit of every blocking-pool thread. Ordinary drop waits
    /// for those threads at most five seconds; this method waits for them up
    /// to its bound, so a blocking job that is still running yields `false`.
    /// So does a strong handle the caller itself keeps across this call, such
    /// as one from [`Runtime::handle`]: it is never released in time, so drop
    /// it first.
    ///
    /// The reaper retires stopped `Send` tasks before waiting for those owners. Once
    /// the workers have exited, it drops task futures as ordinary drop would,
    /// so a task holding a strong `RuntimeHandle` releases it. On a multi-thread
    /// runtime a `block_on` caller waiting for a task sees that join end. On a
    /// current-thread or caller-driven runtime, a `block_on` root between polls
    /// retires its stopped children on the thread holding the worker loan. A
    /// root stuck inside a poll can still outlive the shutdown bound.
    ///
    /// Without the `native-runtime` feature, as in a browser, there is no reaper.
    /// The call tears the runtime down itself and returns `true` when it held the
    /// last reference. Otherwise it waits for the other owners up to `timeout`, in
    /// a browser not at all because nothing else runs during the call, and returns
    /// `false`; the last owner to let go then finishes the teardown.
    ///
    /// [#60]: https://github.com/Dicklesworthstone/asupersync/issues/60
    #[must_use = "the return value reports whether teardown completed within the bound"]
    pub fn shutdown_timeout(self, timeout: Duration) -> bool {
        #[cfg(feature = "native-runtime")]
        {
            self.shutdown_timeout_with_spawner(timeout, false, |job| {
                std::thread::Builder::new()
                    .name("asupersync-shutdown".into())
                    .spawn(job)
                    .map(crate::runtime::spawn_blocking::reap_spawned_thread)
                    .is_ok()
            })
        }
        #[cfg(not(feature = "native-runtime"))]
        {
            self.shutdown_timeout_with_spawner(timeout, true, |job| {
                job();
                true
            })
        }
    }

    /// `on_caller` says that `spawn` runs the job in place because there is no
    /// thread to give it to. The job then keeps to the caller's bound.
    fn shutdown_timeout_with_spawner(
        self,
        timeout: Duration,
        on_caller: bool,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send + 'static>) -> bool,
    ) -> bool {
        let started = Instant::now();

        // Close every runtime-wired spawn gateway before handing teardown to
        // the reaper. A producer that already acquired a publication guard is
        // allowed to finish; the reaper waits for those guards before stopping
        // the scheduler. New RuntimeHandle spawns fail closed. So do spawns from
        // a retained Cx once no publisher holds a guard; until then one more can
        // still get in, and the reaper waits for its guard as well.
        let spawn_publishers = self.inner.close_spawn_admission();
        // The pool is independently safe to close now: an admitted
        // Cx::spawn_blocking wrapper that reaches the pool after this boundary
        // uses the blocking bridge's deterministic inline fallback. Closing it
        // synchronously also prevents a previously issued BlockingPoolHandle
        // from admitting unrelated work while shutdown waits for a scheduler
        // publication to finish.
        if let Some(pool) = self.inner.blocking_pool.as_ref() {
            pool.close_admission();
        }
        // A reaper cannot retire this thread's queued !Send captures. Resolve
        // them here after closing admission, including when another publisher
        // delays scheduler shutdown. Captures may themselves hold the strong
        // RuntimeHandle that would otherwise keep the reaper alive forever.
        crate::runtime::spawn_mailbox::cancel_local_spawns_for_mailbox(
            &self.inner.local_lane_mailbox,
        );
        if spawn_publishers
            .as_ref()
            .is_some_and(|publishers| publishers.strong_count() == 0)
        {
            // With no admitted scheduler publication in flight, stop scheduler
            // admission now too. Otherwise the reaper defers that signal until
            // the publication boundary completes.
            self.inner.begin_shutdown();
        }
        let fallback_publishers = spawn_publishers.clone();
        let shutdown_complete = Arc::clone(&self.inner.shutdown_completion);

        // The token owner is the sole teardown reaper. A concurrent or later
        // shutdown call must release its strong Runtime reference and wait on
        // the shared final-teardown latch; starting another retaining reaper
        // would leave both reapers waiting forever for Arc uniqueness.
        if spawn_publishers.is_none() {
            // Without a reaper the earlier call has let go of the runtime, and
            // this may be its last owner.
            match Arc::try_unwrap(self.inner.into_concrete()) {
                Ok(inner) => inner.finish_shutdown(&shutdown_complete),
                Err(inner) => drop(inner),
            }
            return shutdown_complete.wait_with_budget(started, timeout);
        }

        // Keep one caller-owned reference outside the spawn closure. If the OS
        // refuses the thread, `Builder::spawn` drops its closure; moving `self`
        // directly into that closure would therefore run the unbounded runtime
        // destructor on this caller and defeat the method's central guarantee.
        let retained = Arc::new(Mutex::new(Some(self)));
        let reaper_retained = Arc::clone(&retained);
        let reaper_completion = Arc::clone(&shutdown_complete);
        let job = Box::new(move || {
            let Some(runtime) = reaper_retained.lock().take() else {
                return;
            };
            let mut inner = runtime.inner.into_concrete();
            RuntimeInner::wait_for_spawn_publishers(spawn_publishers.as_ref());
            inner.signal_shutdown();
            inner.retire_stopped_tasks_after_shutdown();
            loop {
                match Arc::try_unwrap(inner) {
                    Ok(inner) => {
                        inner.finish_shutdown(&reaper_completion);
                        break;
                    }
                    // In a browser nothing else runs during this call, so no other
                    // owner can let go. The last one to do so ends the teardown.
                    Err(_)
                        if on_caller
                            && (cfg!(target_arch = "wasm32") || started.elapsed() >= timeout) =>
                    {
                        break;
                    }
                    Err(retained_inner) => {
                        inner = retained_inner;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        });
        if !spawn(job) {
            // Thread creation failed, so make a bounded best effort to let an
            // in-flight publication finish before stopping the scheduler. If
            // it does not finish within the caller's bound, retain the still-
            // live runtime rather than stranding that publication or running
            // the unbounded destructor inline.
            while fallback_publishers
                .as_ref()
                .is_some_and(|publishers| publishers.strong_count() > 0)
                && started.elapsed() < timeout
            {
                std::thread::yield_now();
            }
            if fallback_publishers
                .as_ref()
                .is_none_or(|publishers| publishers.strong_count() == 0)
                && let Some(runtime) = retained.lock().as_ref()
            {
                runtime.inner.begin_shutdown();
            }
            std::mem::forget(retained);
            return false;
        }
        drop(retained);

        // The shared latch is signalled only after RuntimeInner::drop returns
        // normally, after worker joins and mailbox cleanup both completed.
        shutdown_complete.wait_with_budget(started, timeout)
    }

    /// Shut down the runtime without waiting for teardown to finish.
    ///
    /// Equivalent to [`shutdown_timeout`](Self::shutdown_timeout) with a zero
    /// bound: new spawn admission closes synchronously, teardown proceeds on a
    /// background thread, and this call returns immediately. Without the
    /// `native-runtime` feature the teardown runs in this call instead. See
    /// [`shutdown_timeout`](Self::shutdown_timeout) for the ownership rules
    /// that keep a still-blocked worker's state alive.
    pub fn shutdown_background(self) {
        let _ = self.shutdown_timeout(Duration::ZERO);
    }

    /// Returns true if the runtime is quiescent (no live tasks or I/O).
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.is_quiescent() {
            return false;
        }
        // E1.2 subsystem 3d (E1.1 row B02): a dispatch-table runtime's live
        // tasks reside in the external shard-A table; consult it under the
        // held state lock (canonical B → A, A released before B).
        self.inner
            .scheduler
            .dispatch_task_table()
            .is_none_or(|table| {
                table
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .live_task_count()
                    == 0
            })
    }

    /// Queues shutdown cancellation for the root without waiting for a drain.
    ///
    /// The request is applied through the runtime's region-command lane on a
    /// subsequent worker turn. This call does not itself poll tasks, dispatch
    /// cancellation callbacks, or run finalizers. A configured wake notifier
    /// may run to schedule the next host turn.
    ///
    /// Once the worker applies the request, root close rejects new admissions
    /// and cancels remaining work through the normal request/drain/finalize
    /// protocol. Concurrent publications retain their existing admission and
    /// cancellation ordering. Repeated requests are safe; they do not restart
    /// cleanup or release ownership of unfinished work.
    ///
    /// A native event loop can request once, keep running bounded
    /// `Runtime::pump` turns, and inspect [`Self::root_drain_progress`].
    /// An idle turn is not a completion certificate. The host chooses its own
    /// deadline and may retain an unfinished drain for later turns. This does
    /// not stop scheduler or blocking-pool threads; teardown remains separate.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] if shutdown has already
    /// stopped the scheduler or closed publication admission.
    pub fn request_root_drain(&self) -> Result<(), SpawnError> {
        if self.inner.scheduler.is_shutdown() {
            return Err(SpawnError::RuntimeUnavailable);
        }
        // Share the publication fence with spawning: teardown may not stop
        // the consumer between accepting this command and waking its worker.
        let publication = self.inner.spawn_liveness_guard()?;
        self.inner.local_lane_mailbox.enqueue_region_command(
            crate::runtime::spawn_mailbox::RegionCommand::Cancel {
                region_id: self.inner.root_region,
                reason: crate::types::CancelReason::new(crate::types::CancelKind::Shutdown),
            },
        );
        if let Some(pump) = self.inner.browser_pump.get() {
            pump.schedule_pump();
        } else {
            self.inner.scheduler.notify_spawn_enqueued();
        }
        drop(publication);
        Ok(())
    }

    /// Requests cancellation of every task owned by the root region and waits
    /// up to `bound` for the region to reach quiescence.
    ///
    /// Until this method existed, nothing closed the root region: `block_on`
    /// returns as soon as its future completes and runtime teardown joins the
    /// workers and drops state, so root-region tasks that outlived the entry
    /// future were abort-by-dropped and their cleanup never ran. This is the
    /// request -> drain -> finalize protocol applied to the root: every live
    /// root-region task receives [`CancelKind::Shutdown`](crate::types::CancelKind::Shutdown),
    /// is scheduled on the cancel lane, and is given until `bound` to reach a
    /// terminal state. The entry macros call this after the entry future
    /// returns (`drain_ms = N` to change the bound, `0` to skip).
    ///
    /// Returns [`RootDrainOutcome::Quiescent`] only after the root region and
    /// its descendants have closed, including synchronous and asynchronous
    /// finalizers, with no reserved admission or unfinished root-drain or
    /// deferred cancellation batch remaining. Unrelated I/O registrations are
    /// outside this predicate.
    /// A timeout leaves unfinished work alive; ordinary runtime teardown still
    /// has its established abort-by-drop semantics. Use
    /// [`Self::shutdown_drained`] to receive counts and a terminal trace record.
    /// This method does not return the counts, so with the feature
    /// `tracing-integration` a timeout is also one warning event with them.
    ///
    /// Call it from outside the root's live tasks. Inside [`Self::block_on`] or a
    /// task of this runtime it can only time out, because it waits for its caller.
    pub fn drain_root_region(&self, bound: Duration) -> RootDrainOutcome {
        let report = self.shutdown_drained(bound);
        if report.outcome == RootDrainOutcome::TimedOut {
            crate::tracing_compat::warn!(
                bound_ms = bound.as_millis(),
                live_tasks = report.live_tasks,
                pending_obligations = report.pending_obligations,
                live_regions = report.live_regions,
                queued_finalizers = report.queued_finalizers,
                pending_spawns = report.pending_spawns,
                "the root region did not drain within its bound"
            );
        }
        report.outcome
    }

    /// Requests a structured shutdown of the root and reports its actual drain.
    ///
    /// Every region-owned task receives shutdown cancellation, and the workers
    /// keep progressing children, obligations, and finalizers until the root
    /// closes or `bound` expires. Closing the root rejects new work admitted to
    /// that region. Before reporting quiescence, the caller also publishes any
    /// residual cancellation callbacks parked by state-threaded stop or failed
    /// bootstrap paths, even when no worker can take another turn. Batches
    /// already being dispatched by another caller remain live until their
    /// callbacks and retained targets finish. The report is also recorded as
    /// a `root_drain` user trace.
    ///
    /// This borrowed API keeps worker threads and runtime ownership alive. A
    /// timeout neither drops unfinished tasks nor claims they were cleaned up;
    /// the caller may release a blocked resource and drain again. Call
    /// [`Self::shutdown_timeout`] separately to request bounded thread teardown.
    /// Runtime `Drop` behavior is unchanged. The bound limits waiting, not a
    /// user future that blocks a worker inside one poll or a synchronous
    /// cancellation callback that blocks its dispatching caller.
    ///
    /// Call it from outside the root's live tasks. Inside [`Self::block_on`] or a
    /// task of this runtime it can only time out, because it waits for its caller.
    ///
    /// In a browser this call runs the tasks itself. Timers, messages and I/O come
    /// only after it has returned, so it reports [`RootDrainOutcome::TimedOut`]
    /// before `bound` as soon as the rest waits for one of them. To let such work
    /// finish, call [`Self::request_root_drain`] and follow
    /// [`Self::root_drain_progress`] while the page goes on.
    #[must_use = "inspect the drain outcome before treating shutdown as complete"]
    pub fn shutdown_drained(&self, bound: Duration) -> RootDrainReport {
        let started = Instant::now();
        let reason = crate::types::CancelReason::new(crate::types::CancelKind::Shutdown);
        let dispatch_table = self.inner.scheduler.dispatch_task_table();
        let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
        observers.prepare_completion_time(|| {
            self.inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .completion_time_source()
        });
        let now = observers.completion_time();
        let cancelled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = observers.completion_time_guard(
                self.inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            if guard.region(self.inner.root_region).is_some() {
                guard.close_region_command_deferred(
                    self.inner.root_region,
                    &reason,
                    None,
                    dispatch_table.as_ref(),
                    Some(now),
                    &mut observers,
                );
            }
            guard.take_deferred_cancel_dispatches()
        }));
        let batches = match cancelled {
            Ok(batches) => batches,
            Err(panic) => {
                observers.dispatch();
                std::panic::resume_unwind(panic);
            }
        };
        let mut cancel_wakes = Vec::with_capacity(batches.len());
        for effects in batches {
            let (tasks_to_schedule, wakes) = effects.into_parts();
            for (task_id, priority) in tasks_to_schedule {
                self.inner.scheduler.inject_cancel(task_id, priority);
            }
            cancel_wakes.push(wakes);
        }
        // Publish all cancel lanes before callbacks or potentially blocking heap
        // destructors. Both callback families now run after state/table unlock.
        for wakes in cancel_wakes {
            wakes.dispatch();
        }
        observers.dispatch();
        // An otherwise empty root can own only finalizers. Cancellation puts
        // it into Finalizing without publishing a task, so wake parked workers
        // to discover the finalizer queue before observing quiescence.
        self.inner.scheduler.wake_all();

        // GH#58: on a current-thread runtime this thread drives the worker
        // while it waits, so cancelled tasks — including `!Send` tasks whose
        // future lives on this thread — make progress here; the observation
        // loop below is the fallback when the worker cannot be borrowed.
        // As in block_on, retain the driver until the loan has been returned;
        // shutdown must not retire task storage while this drain uses it.
        let driven = self
            .inner
            .current_thread_driver
            .get()
            .cloned()
            .and_then(|driver| {
                driver.drain_until(&self.inner.scheduler, started, bound, &mut || {
                    self.work_is_drained()
                })
            })
            .or_else(|| cfg!(target_arch = "wasm32").then(|| self.drain_on_pump(started, bound)));
        let drained_in_time = driven.unwrap_or_else(|| {
            loop {
                if self.work_is_drained() {
                    break true;
                }
                if started.elapsed() >= bound {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let mut report = self.root_drain_snapshot(started.elapsed());
        if !drained_in_time {
            report.outcome = RootDrainOutcome::TimedOut;
        }
        let status = match report.outcome {
            RootDrainOutcome::Quiescent => "drain_completed",
            RootDrainOutcome::TimedOut => "drain_timed_out",
        };
        let message = format!(
            "root_drain outcome={status} elapsed_ms={} live_tasks={} pending_obligations={} live_regions={} queued_finalizers={} pending_spawns={} pending_obligation_posts={}",
            report.elapsed.as_millis(),
            report.live_tasks,
            report.pending_obligations,
            report.live_regions,
            report.queued_finalizers,
            report.pending_spawns,
            report.has_pending_obligation_posts,
        );
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.record_trace_event(|seq| {
            crate::trace::TraceEvent::user_trace(seq, guard.now, message)
        });
        report
    }

    /// Drains the root by driving the browser pump on this thread, and gives up at
    /// `bound` or when the pump has nothing ready. What is left then waits for the
    /// host, which cannot go on before this call has returned.
    fn drain_on_pump(&self, started: Instant, bound: Duration) -> bool {
        let mut idle_turns = 0;
        loop {
            if self.work_is_drained() {
                return true;
            }
            let Some(pump) = self.inner.browser_pump.get() else {
                return false;
            };
            if started.elapsed() >= bound {
                return false;
            }
            match pump.drain_batch(pump.microtask_burst_limit()) {
                PumpDrainOutcome::Completed(_) | PumpDrainOutcome::BurstLimitReached(_) => {
                    idle_turns = 0;
                }
                // An idle turn can leave lifecycle work for the next one.
                PumpDrainOutcome::Idle
                    if idle_turns < 2
                        && self.inner.scheduler.host_next_wake_after(false)
                            == Some(Duration::ZERO) =>
                {
                    idle_turns += 1;
                }
                PumpDrainOutcome::Idle
                | PumpDrainOutcome::ReentrantPrevented
                | PumpDrainOutcome::WorkerUnavailable => return self.work_is_drained(),
            }
        }
    }

    /// True after root close, including all finalizers, with no live task
    /// (embedded or dispatch-table resident), pending obligation, reserved
    /// admission, or unfinished root-drain or deferred cancellation batch.
    ///
    /// Spawns travel through the admission mailbox, so a task spawned just
    /// before `block_on` returned may not have a record yet; counting only
    /// live records would report an empty runtime while work is still
    /// queued for admission (observed under parallel test load).
    fn work_is_drained(&self) -> bool {
        retire_prepared_cleanup_batch(&self.inner.state);
        self.dispatch_completed_root_cancellations();
        self.root_drain_snapshot(Duration::ZERO).outcome == RootDrainOutcome::Quiescent
    }

    /// Completes the callback half of cancellation after every root-owned task
    /// has retired. A state-threaded stop can close an empty region while its
    /// cancellation effects are still parked for a later worker turn. Waiting
    /// for that turn would make an otherwise complete drain depend on worker
    /// availability (br-asupersync-wcc1f5).
    ///
    /// Live-task batches remain scheduler-owned: their cancel lanes must be
    /// published before their Wakers run, including pinned `!Send` routes. Once
    /// the root is gone and both task tables have no live work, every route in
    /// the batch is already terminal and needs no lane insertion. The remaining
    /// observers and Wakers still require their normal, panic-contained dispatch
    /// outside both RuntimeState and task-table locks.
    fn dispatch_completed_root_cancellations(&self) {
        let batches = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.has_deferred_cancel_dispatches()
                || guard.region(self.inner.root_region).is_some()
                || guard.live_task_count() != 0
            {
                return;
            }
            if self
                .inner
                .scheduler
                .dispatch_task_table()
                .is_some_and(|table| {
                    table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .live_task_count()
                        != 0
                })
            {
                return;
            }
            guard.take_deferred_cancel_dispatches()
        };
        for batch in batches {
            let (_terminal_tasks, wakes) = batch.into_parts();
            // No task is being made runnable here, so dispatch can stamp each
            // observer inside its unwind boundary. A separate stamp_drains()
            // would call a user-supplied clock outside that containment.
            wakes.dispatch();
        }
    }

    /// Observes the root close protocol without driving or retiring work.
    ///
    /// This takes the existing state and task-table locks for a consistent
    /// snapshot, but does not wait for tasks to finish, poll futures, dispatch
    /// cancellation callbacks, or run captured destructors. Call
    /// [`Self::request_root_drain`] to begin close and continue driving the
    /// runtime while [`RootDrainProgress::is_quiescent`] is false.
    ///
    /// Counts can reach zero before cancellation and retirement effects have
    /// completed. Those outstanding credits remain visible in the report and
    /// prevent it from certifying quiescence.
    #[must_use]
    pub fn root_drain_progress(&self) -> RootDrainProgress {
        // Keep B held through the external task-table read (B -> A) so a
        // finalizer's publication/completion cannot disappear between counts.
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let external_live = self
            .inner
            .scheduler
            .dispatch_task_table()
            .map_or(0, |table| {
                table
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .live_task_count()
            });
        let mut progress = RootDrainProgress {
            root_closed: guard.region(self.inner.root_region).is_none(),
            live_tasks: guard.live_task_count().saturating_add(external_live),
            pending_obligations: guard.pending_obligation_count(),
            live_regions: guard.live_region_count(),
            queued_finalizers: 0,
            pending_spawns: self
                .inner
                .root_pending_spawns
                .as_ref()
                .map_or(0, |pending| pending.count() as usize),
            has_pending_obligation_posts: guard.has_pending_obligation_posts(),
            has_outstanding_cancel_dispatches: guard.has_outstanding_cancel_dispatches(),
            has_prepared_cleanup_retirements: guard.has_prepared_cleanup_retirements(),
            has_heap_retirements: guard.has_heap_retirements(),
        };
        for (_, region) in guard.regions_iter() {
            progress.queued_finalizers = progress
                .queued_finalizers
                .saturating_add(region.finalizer_count());
            if region.id != self.inner.root_region {
                progress.pending_spawns = progress
                    .pending_spawns
                    .saturating_add(region.pending_spawn_count() as usize);
            }
            progress.has_pending_obligation_posts |= region.pending_obligation_post_count() != 0;
        }
        progress
    }

    fn root_drain_snapshot(&self, elapsed: Duration) -> RootDrainReport {
        let progress = self.root_drain_progress();
        RootDrainReport {
            outcome: if progress.is_quiescent() {
                RootDrainOutcome::Quiescent
            } else {
                RootDrainOutcome::TimedOut
            },
            elapsed,
            live_tasks: progress.live_tasks,
            pending_obligations: progress.pending_obligations,
            live_regions: progress.live_regions,
            queued_finalizers: progress.queued_finalizers,
            pending_spawns: progress.pending_spawns,
            has_pending_obligation_posts: progress.has_pending_obligation_posts,
        }
    }

    /// Snapshot of the runtime's bounded trace buffer.
    ///
    /// The production runtime records canonical lifecycle events (`Spawn`,
    /// `Complete`, cancellation, regions, timers and `UserTrace`) into a ring buffer.
    /// [`RuntimeBuilder::capture_schedules`] additionally enables `Schedule`,
    /// `Poll`, `Wake`, `Yield` and `CancelAck`. The buffer is
    /// sized by the [`RuntimeBuilder::trace_storage_profile`] (default 4096
    /// events; the oldest are overwritten). This returns a copy of what the
    /// buffer currently holds, in sequence order, so a production trace can
    /// be saved and fed to the lab analysis tools
    /// ([`crate::trace::normalize_trace_default`],
    /// [`crate::trace::RaceDetector::from_trace`],
    /// [`crate::trace::HappensBeforeGraph::from_trace`]) offline.
    ///
    /// The snapshot is a point-in-time copy; it does not stop recording and
    /// it does not include events that the ring has already overwritten.
    #[must_use]
    pub fn trace_snapshot(&self) -> Vec<crate::trace::TraceEvent> {
        let handle = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .trace_handle();
        handle.snapshot()
    }

    /// Snapshot opt-in native scheduling capture and its bounded-storage metadata.
    ///
    /// `None` means [`RuntimeBuilder::capture_schedules`] was not enabled.
    /// The returned immutable receipt reports storage loss and can reject an
    /// incomplete projection through its `production_schedule` method. This
    /// snapshot does not stop live workers or certify their terminal outcomes.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn schedule_capture_snapshot(&self) -> Option<crate::trace::ScheduleCaptureSnapshot> {
        self.inner.scheduler.schedule_capture_snapshot()
    }

    /// Snapshot opt-in bounded formal lifecycle observations for this runtime.
    ///
    /// Returns `None` when [`RuntimeBuilder::lifecycle_observation`] was not
    /// enabled. When enabled, the returned snapshot preserves `(slot, generation)`
    /// entity identity and explicit bounded truncation metadata.
    #[must_use]
    pub fn lifecycle_trace_snapshot(&self) -> Option<crate::trace::LifecycleTraceSnapshot> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lifecycle_trace_snapshot()
    }

    /// Snapshot lock acquisition/contention metrics for the runtime's
    /// `RuntimeState` mutex. Returns live counters when built with the
    /// `lock-metrics` feature and a zeroed `"disabled"` snapshot otherwise.
    #[must_use]
    pub fn runtime_state_lock_metrics(&self) -> crate::sync::LockMetricsSnapshot {
        self.inner.state.snapshot()
    }

    /// Reset lock acquisition/contention metrics on the runtime's
    /// `RuntimeState` mutex (no-op when `lock-metrics` is disabled).
    pub fn reset_runtime_state_lock_metrics(&self) {
        self.inner.state.reset_metrics();
    }

    /// Build a [`TaskInspector`] bound to this runtime's live task state.
    ///
    /// Every inspector query locks the runtime state (and, on the sharded
    /// state shape, the shard-A task table and shard-C obligation table in the
    /// canonical B -> A -> C order) for exactly the duration of that query,
    /// copies plain data out, and releases the locks before returning. It
    /// never runs user code or awaits under those locks, so it is safe to call
    /// from any thread, including from a task running on this runtime. The
    /// returned inspector holds a strong reference to the runtime state and
    /// stays valid until it is dropped; queries after runtime teardown observe
    /// an empty task table.
    ///
    /// This is the production counterpart of
    /// [`TaskInspector::new`](crate::observability::task_inspector::TaskInspector::new),
    /// which inspects a detached [`RuntimeState`] that nothing else mutates.
    #[must_use]
    pub fn task_inspector(&self, config: TaskInspectorConfig) -> TaskInspector {
        TaskInspector::from_source(
            RuntimeStateSource::Shared {
                state: Arc::clone(&self.inner.state),
                tasks: self.inner.scheduler.dispatch_task_table(),
                obligations: self
                    .inner
                    .sharded_state
                    .as_ref()
                    .map(|shards| Arc::clone(&shards.obligations)),
            },
            None,
            config,
        )
    }

    /// Captures scheduler lane depths and published worker fairness observations.
    ///
    /// Collection is O(workers), reads existing counters, and does not scan or
    /// lock runtime record tables. Queue depths are approximate; workers and
    /// queues are sampled independently. See [`SchedulerSnapshot`] for limits.
    #[must_use]
    pub fn scheduler_snapshot(&self) -> SchedulerSnapshot {
        self.inner.scheduler.scheduler_snapshot()
    }

    /// Captures live runtime records together with scheduler observations.
    ///
    /// The existing record snapshot is preserved inside an additive envelope.
    /// Record locks are released before scheduler queues are observed; the
    /// components do not form one atomic snapshot. Use
    /// [`Self::scheduler_snapshot`] when task/region/obligation records are not
    /// needed, to avoid their capture cost.
    #[must_use]
    pub fn inspector_snapshot(&self, profile: InspectorProfile) -> RuntimeInspectorSnapshot {
        self.inner.inspector_snapshot(profile)
    }

    /// Build a [`Diagnostics`] engine bound to this runtime's live state.
    ///
    /// `explain_task_blocked`, `explain_region_open`, `explain_cancellation`,
    /// `find_leaked_obligations`, and the structural/deadlock analyses read the
    /// live task, region, and obligation tables under the same per-query lock
    /// discipline as [`Runtime::task_inspector`].
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn diagnostics(&self) -> Diagnostics {
        Diagnostics::from_source(RuntimeStateSource::Shared {
            state: Arc::clone(&self.inner.state),
            tasks: self.inner.scheduler.dispatch_task_table(),
            obligations: self
                .inner
                .sharded_state
                .as_ref()
                .map(|shards| Arc::clone(&shards.obligations)),
        })
    }

    /// Returns the current number of regions in the draining/finalizing cleanup path.
    ///
    /// This is a runtime-local observability signal for cleanup debt. It is not
    /// an admission oracle by itself; callers should compare it with the
    /// configured region-capacity envelope for the runtime.
    #[must_use]
    pub fn draining_region_count(&self) -> usize {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.draining_region_count_for_snapshot()
    }

    /// Returns this runtime's resource monitor for runtime-local pressure snapshots.
    #[must_use]
    pub fn resource_monitor(&self) -> Arc<ResourceMonitor> {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.resource_monitor()
    }

    /// Returns the configured hot trace-ring capacity for this runtime.
    #[must_use]
    pub fn trace_buffer_capacity(&self) -> usize {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.trace_buffer_capacity()
    }

    /// Spawns a blocking task on the blocking pool.
    ///
    /// Returns `None` if the blocking pool is not configured (max_threads = 0).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let runtime = RuntimeBuilder::new()
    ///     .blocking_threads(1, 4)
    ///     .build()?;
    ///
    /// let handle = runtime.spawn_blocking(|| {
    ///     std::fs::read_to_string("/etc/hosts")
    /// });
    /// ```
    pub fn spawn_blocking<F>(
        &self,
        f: F,
    ) -> Option<crate::runtime::blocking_pool::BlockingTaskHandle>
    where
        F: FnOnce() + Send + 'static,
    {
        let _spawn_guard = self.inner.spawn_liveness_guard().ok()?;
        self.inner.blocking_pool.as_ref().map(|pool| pool.spawn(f))
    }

    /// Spawns a blocking task with an explicit preferred cohort hint.
    ///
    /// Returns `None` if the blocking pool is not configured (max_threads = 0).
    pub fn spawn_blocking_on_cohort<F>(
        &self,
        cohort: usize,
        f: F,
    ) -> Option<crate::runtime::blocking_pool::BlockingTaskHandle>
    where
        F: FnOnce() + Send + 'static,
    {
        let _spawn_guard = self.inner.spawn_liveness_guard().ok()?;
        self.inner
            .blocking_pool
            .as_ref()
            .map(|pool| pool.spawn_on_cohort(cohort, f))
    }

    /// Spawn blocking work owned by this runtime's root region.
    ///
    /// Unlike [`Self::spawn_blocking`], the returned task participates in
    /// [`Self::shutdown_drained`]: the root stays live until the closure and its
    /// captures retire. The closure receives its actual task `Cx`, and a
    /// started closure's exact result survives cancellation. This requires a
    /// blocking pool and never executes the closure inline.
    ///
    /// Cancellation cannot interrupt a running synchronous closure. A bounded
    /// root drain reports timeout and retains unfinished work until it returns.
    pub fn spawn_blocking_drained<F, T>(
        &self,
        f: F,
    ) -> Result<crate::runtime::spawn_blocking::DrainedBlockingHandle<T>, SpawnError>
    where
        F: FnOnce(crate::cx::Cx) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.request_cx_with_budget(Budget::INFINITE)
            .spawn_blocking_drained(f)
    }

    /// Admit charged blocking work owned by this runtime's root region.
    ///
    /// Waits for queue and byte capacity and reports permanent pool refusal
    /// explicitly. Root drain retains the controller through capture and
    /// panic-payload destruction and pool byte retirement, including after
    /// the submission or returned handle is dropped. See
    /// [`crate::cx::Cx::submit_blocking_drained_charged`] for the charge and
    /// cancellation contract.
    pub async fn submit_blocking_drained_charged<F, T>(
        &self,
        declared_heap_bytes: usize,
        f: F,
    ) -> Result<
        crate::runtime::spawn_blocking::DrainedBlockingHandle<T>,
        crate::runtime::DrainedBlockingSubmitError,
    >
    where
        F: FnOnce(crate::cx::Cx) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.request_cx_with_budget(Budget::INFINITE)
            .submit_blocking_drained_charged(declared_heap_bytes, f)
            .await
    }

    /// Returns a handle to the blocking pool, if configured.
    #[must_use]
    pub fn blocking_handle(&self) -> Option<crate::runtime::blocking_pool::BlockingPoolHandle> {
        self.inner.blocking_handle()
    }

    /// The threads this runtime owns, from its own bookkeeping: the worker
    /// handle list (the audit of a caller-driven profile requires it empty),
    /// the deadline-monitor and resource-sampler threads, and whether the
    /// current-thread driver exists. It does not count the blocking pool, which
    /// has its own handle, the short-lived shutdown helpers, or any thread the
    /// application started.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn thread_census(&self) -> ThreadCensus {
        ThreadCensus {
            worker_thread_handles: self.inner.worker_threads.lock().len(),
            deadline_monitor: self.inner.deadline_monitor_thread.is_some(),
            resource_sampler: self.inner.resource_sampler.get().is_some(),
            loan_driver: self.inner.current_thread_driver.get().is_some(),
        }
    }

    /// Returns the approximate number of ready tasks in the shared global
    /// scheduler queue.
    ///
    /// This is an observability hint, not an admission oracle: worker-local
    /// ready queues and in-flight worker prefetch buffers are intentionally not
    /// included.
    #[must_use]
    pub fn scheduler_global_ready_depth(&self) -> usize {
        self.inner.scheduler.global_injector().ready_count()
    }
}

/// Handle for spawning tasks onto a runtime from outside async context.
///
/// Cheap to clone (shared `Arc`). Use [`Runtime::handle`] to obtain one.
///
/// ```ignore
/// let runtime = RuntimeBuilder::new().build()?;
/// let handle = runtime.handle();
///
/// // Spawn from any thread.
/// let join = handle.spawn(async { compute_result().await });
/// let result = runtime.block_on(join);
/// ```
#[derive(Clone)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
enum RuntimeHandleRef {
    Strong(Arc<dyn ErasedRuntime>),
    Weak(Weak<dyn ErasedRuntime>),
}

/// Handle for spawning tasks onto a runtime from outside async context.
///
/// Cheap to clone (shared handle backing). Use [`Runtime::handle`] to obtain one.
///
/// ```ignore
/// let runtime = RuntimeBuilder::new().build()?;
/// let handle = runtime.handle();
///
/// // Spawn from any thread.
/// let join = handle.spawn(async { compute_result().await });
/// let result = runtime.block_on(join);
/// ```
#[derive(Clone)]
pub struct RuntimeHandle {
    inner: RuntimeHandleRef,
}

impl RuntimeHandle {
    fn strong(inner: Arc<dyn ErasedRuntime>) -> Self {
        Self {
            inner: RuntimeHandleRef::Strong(inner),
        }
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn weak(inner: Weak<dyn ErasedRuntime>) -> Self {
        Self {
            inner: RuntimeHandleRef::Weak(inner),
        }
    }

    /// Build a [`TaskInspector`] bound to the runtime behind this handle.
    ///
    /// Returns `None` when this is a weak handle whose runtime has already
    /// been torn down. See [`Runtime::task_inspector`] for the per-query lock
    /// discipline; the same rules apply here.
    #[must_use]
    pub fn task_inspector(&self, config: TaskInspectorConfig) -> Option<TaskInspector> {
        let inner = self.try_inner().ok()?;
        Some(TaskInspector::from_source(
            RuntimeStateSource::Shared {
                state: Arc::clone(&inner.state),
                tasks: inner.scheduler.dispatch_task_table(),
                obligations: inner
                    .sharded_state
                    .as_ref()
                    .map(|shards| Arc::clone(&shards.obligations)),
            },
            None,
            config,
        ))
    }

    /// Captures scheduler observations without scanning runtime record tables.
    ///
    /// Returns `None` if a weak handle's runtime has been torn down. See
    /// [`Runtime::scheduler_snapshot`] for cost and consistency limits.
    #[must_use]
    pub fn scheduler_snapshot(&self) -> Option<SchedulerSnapshot> {
        let inner = self.try_inner().ok()?;
        Some(inner.scheduler.scheduler_snapshot())
    }

    /// Captures live records and independently sampled scheduler observations.
    ///
    /// Returns `None` if a weak handle's runtime has been torn down. See
    /// [`Runtime::inspector_snapshot`] for locking and consistency limits.
    #[must_use]
    pub fn inspector_snapshot(
        &self,
        profile: InspectorProfile,
    ) -> Option<RuntimeInspectorSnapshot> {
        let inner = self.try_inner().ok()?;
        Some(inner.inspector_snapshot(profile))
    }

    /// Snapshot of the trace buffer of the runtime behind this handle.
    ///
    /// Returns `None` when this is a weak handle whose runtime has already
    /// been torn down. See [`Runtime::trace_snapshot`].
    #[must_use]
    pub fn trace_snapshot(&self) -> Option<Vec<crate::trace::TraceEvent>> {
        let inner = self.try_inner().ok()?;
        let handle = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .trace_handle();
        Some(handle.snapshot())
    }

    /// Snapshot opt-in bounded formal lifecycle observations via this handle.
    ///
    /// Returns `None` if observation was not enabled or if this weak handle's
    /// runtime has already been dropped.
    #[must_use]
    pub fn lifecycle_trace_snapshot(&self) -> Option<crate::trace::LifecycleTraceSnapshot> {
        let inner = self.try_inner().ok()?;
        inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lifecycle_trace_snapshot()
    }

    /// Build a [`Diagnostics`] engine bound to the runtime behind this handle.
    ///
    /// Returns `None` when this is a weak handle whose runtime has already
    /// been torn down. See [`Runtime::diagnostics`].
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn diagnostics(&self) -> Option<Diagnostics> {
        let inner = self.try_inner().ok()?;
        Some(Diagnostics::from_source(RuntimeStateSource::Shared {
            state: Arc::clone(&inner.state),
            tasks: inner.scheduler.dispatch_task_table(),
            obligations: inner
                .sharded_state
                .as_ref()
                .map(|shards| Arc::clone(&shards.obligations)),
        }))
    }

    /// Register a real finalizer on an open native region for lifecycle tests.
    ///
    /// This uses the owning runtime's ordinary finalizer admission and returns
    /// false if the runtime or region is gone, or the region has begun closing.
    /// It does not synthesize a cleanup result or bypass region ownership.
    #[cfg(any(test, feature = "test-internals"))]
    #[doc(hidden)]
    pub fn register_sync_finalizer_for_testing<F>(
        &self,
        region_id: crate::types::RegionId,
        f: F,
    ) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        let Ok(inner) = self.try_inner() else {
            return false;
        };
        inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_sync_finalizer(region_id, f)
    }

    fn try_inner(&self) -> Result<Arc<dyn ErasedRuntime>, SpawnError> {
        match &self.inner {
            RuntimeHandleRef::Strong(inner) => Ok(Arc::clone(inner)),
            RuntimeHandleRef::Weak(inner) => inner.upgrade().ok_or(SpawnError::RuntimeUnavailable),
        }
    }

    /// Returns the immutable reactor receipt while the runtime remains alive.
    #[must_use]
    pub fn io_reactor_capability_snapshot(&self) -> Option<IoReactorCapabilitySnapshot> {
        let inner = self.try_inner().ok()?;
        Some(
            inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .io_reactor_capability_snapshot(),
        )
    }

    /// Returns the latest worker-local fairness certificate for each runtime worker.
    ///
    /// Entries are ordered by worker id. The optional result matches this
    /// handle's existing strong-or-weak lifetime model: public strong handles
    /// keep the runtime alive, while an expired runtime-internal weak handle
    /// returns `None`.
    ///
    /// This is an aggregate of worker-local dispatch-step observations. It does
    /// not prove wall-clock latency, bounded task poll duration, global priority
    /// ordering, or cross-worker fairness.
    #[must_use]
    pub fn preemption_fairness_certificates(&self) -> Option<Vec<PreemptionFairnessCertificate>> {
        let inner = self.try_inner().ok()?;
        Some(inner.scheduler.preemption_fairness_certificates())
    }

    /// Spawn a task into the runtime's root region, from outside async context.
    ///
    /// Called inside a task, it escapes that task's region (prefer `Cx::spawn` there):
    /// only root drain or shutdown cancels it. Panics if the runtime is unavailable or
    /// admission is rejected; [`RuntimeHandle::try_spawn`] returns those errors instead.
    /// Having no way to report a refusal, it also admits work that a resource pressure
    /// policy refuses to `try_spawn`.
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.try_inner()
            .and_then(|inner| inner.spawn(future, false))
            .expect("failed to create runtime task")
    }

    /// Like [`RuntimeHandle::spawn`] (root region, cancelled only by root drain or
    /// shutdown), but returns runtime-availability or admission errors instead of panicking.
    ///
    /// While a [`PolicyAction::RejectNewWork`] policy that the application installed is in
    /// force, it returns [`SpawnError::RegionAtCapacity`] with `limit` and `live` 0.
    ///
    /// [`PolicyAction::RejectNewWork`]: crate::runtime::resource_monitor::PolicyAction::RejectNewWork
    pub fn try_spawn<F>(&self, future: F) -> Result<JoinHandle<F::Output>, SpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.try_inner()?.spawn(future, true)
    }

    /// Requests the same structured root close as [`Runtime::shutdown_drained`].
    ///
    /// The call retains the runtime while observing cleanup and leaves worker
    /// teardown to its owner. Call from outside the root's live tasks so the
    /// caller itself is not part of the work being awaited.
    ///
    /// # Errors
    /// Returns [`SpawnError::RuntimeUnavailable`] when a weak handle's runtime
    /// has already been released.
    pub fn shutdown_drained(&self, bound: Duration) -> Result<RootDrainReport, SpawnError> {
        let runtime = Runtime {
            inner: self.try_inner()?,
        };
        Ok(runtime.shutdown_drained(bound))
    }

    /// Returns the browser worker pump if the underlying runtime was constructed with [`BrowserHostServices`].
    #[must_use]
    pub fn browser_pump(&self) -> Option<Arc<BrowserWorkerPump>> {
        self.try_inner()
            .ok()
            .and_then(|inner| inner.browser_pump.get().map(Arc::clone))
    }

    /// Spawns a local `!Send` future pinned to the runtime's single worker thread, into
    /// the root region: like [`RuntimeHandle::spawn`], it outlives the caller's region.
    ///
    /// # Panics
    /// Panics if the runtime is no longer available or admission is denied.
    pub fn spawn_local<F>(&self, future: F) -> LocalJoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.try_spawn_local(future)
            .expect("failed to spawn local task")
    }

    /// Tries to spawn a local `!Send` root-region task; see [`RuntimeHandle::spawn_local`].
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] if the runtime has shut down,
    /// or other admission errors if rejected.
    pub fn try_spawn_local<F>(&self, future: F) -> Result<LocalJoinHandle<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.try_inner()?.spawn_local(future)
    }

    /// Spawn a task with a [`Cx`](crate::cx::Cx) from outside async context.
    ///
    /// Creates a Cx in the runtime's root region (never the caller's region) and
    /// passes it to the factory closure. The Cx observes shutdown cancellation when
    /// [`Runtime::shutdown_drained`] or [`Runtime::drain_root_region`] runs.
    /// Dropping a runtime or calling `shutdown_timeout` alone does not run
    /// cooperative cancellation cleanup.
    ///
    /// Panics if the runtime is no longer available or if the root region
    /// rejects admission. Use [`RuntimeHandle::try_spawn_with_cx`] to handle
    /// those failures explicitly.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let handle = runtime.handle();
    /// handle.spawn_with_cx(|cx| async move {
    ///     while !cx.is_cancel_requested() {
    ///         // do work
    ///     }
    /// });
    /// ```
    pub fn spawn_with_cx<F, Fut>(&self, f: F)
    where
        F: FnOnce(crate::cx::Cx) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.try_spawn_with_cx(f)
            .expect("failed to spawn task with cx");
    }

    /// Spawn a task with a [`Cx`](crate::cx::Cx) from outside async context,
    /// returning runtime-availability or admission errors instead of panicking.
    ///
    /// Creates a Cx in the runtime's root region (never the caller's region) and
    /// passes it to the factory closure. The Cx observes shutdown cancellation when
    /// [`Runtime::shutdown_drained`] or [`Runtime::drain_root_region`] runs.
    /// Dropping a runtime or calling `shutdown_timeout` alone does not run
    /// cooperative cancellation cleanup.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let handle = runtime.handle();
    /// handle.try_spawn_with_cx(|cx| async move {
    ///     while !cx.is_cancel_requested() {
    ///         // do work
    ///     }
    /// })?;
    /// ```
    pub fn try_spawn_with_cx<F, Fut>(&self, f: F) -> Result<(), SpawnError>
    where
        F: FnOnce(crate::cx::Cx) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.try_inner()?.spawn_with_cx(f)
    }

    /// Spawns a blocking task on the blocking pool.
    ///
    /// Returns `None` if the blocking pool is not configured or if this handle
    /// is a stale weak handle whose runtime has already been dropped.
    pub fn spawn_blocking<F>(
        &self,
        f: F,
    ) -> Option<crate::runtime::blocking_pool::BlockingTaskHandle>
    where
        F: FnOnce() + Send + 'static,
    {
        let inner = self.try_inner().ok()?;
        let _spawn_guard = inner.spawn_liveness_guard().ok()?;
        inner.blocking_pool.as_ref().map(|pool| pool.spawn(f))
    }

    /// Spawns a blocking task with an explicit preferred cohort hint.
    ///
    /// Returns `None` if the blocking pool is not configured or if this handle
    /// is stale.
    pub fn spawn_blocking_on_cohort<F>(
        &self,
        cohort: usize,
        f: F,
    ) -> Option<crate::runtime::blocking_pool::BlockingTaskHandle>
    where
        F: FnOnce() + Send + 'static,
    {
        let inner = self.try_inner().ok()?;
        let _spawn_guard = inner.spawn_liveness_guard().ok()?;
        inner
            .blocking_pool
            .as_ref()
            .map(|pool| pool.spawn_on_cohort(cohort, f))
    }

    /// Returns a handle to the blocking pool, if configured and the runtime is
    /// still alive.
    #[must_use]
    pub fn blocking_handle(&self) -> Option<crate::runtime::blocking_pool::BlockingPoolHandle> {
        self.try_inner().ok()?.blocking_handle()
    }

    /// Root-region-owned counterpart of [`Runtime::spawn_blocking_drained`].
    /// A stale handle or missing blocking pool returns `RuntimeUnavailable`.
    /// The work remains part of root drain even when this handle is dropped.
    pub fn spawn_blocking_drained<F, T>(
        &self,
        f: F,
    ) -> Result<crate::runtime::spawn_blocking::DrainedBlockingHandle<T>, SpawnError>
    where
        F: FnOnce(crate::cx::Cx) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.try_request_cx_with_budget(Budget::INFINITE)?
            .spawn_blocking_drained(f)
    }

    /// Root-region-owned counterpart of
    /// [`Runtime::submit_blocking_drained_charged`]. A stale runtime handle
    /// returns a spawn error; the controller retains root ownership after
    /// this handle or the pending submission is dropped.
    pub async fn submit_blocking_drained_charged<F, T>(
        &self,
        declared_heap_bytes: usize,
        f: F,
    ) -> Result<
        crate::runtime::spawn_blocking::DrainedBlockingHandle<T>,
        crate::runtime::DrainedBlockingSubmitError,
    >
    where
        F: FnOnce(crate::cx::Cx) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.try_request_cx_with_budget(Budget::INFINITE)?
            .submit_blocking_drained_charged(declared_heap_bytes, f)
            .await
    }
}

/// A join handle returned by [`RuntimeHandle::spawn`].
pub struct JoinHandle<T> {
    state: Arc<Mutex<JoinState<T>>>,
    completed: bool,
}

impl<T> JoinHandle<T> {
    fn new(state: Arc<Mutex<JoinState<T>>>) -> Self {
        Self {
            state,
            completed: false,
        }
    }

    /// Returns true if the task has completed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        if self.completed {
            return true;
        }
        let guard = lock_state(&self.state);
        guard.is_terminal() || Arc::strong_count(&self.state) == 1
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        assert!(
            !this.completed,
            "runtime::JoinHandle polled after completion"
        );
        let mut incoming = None;
        loop {
            let mut guard = lock_state(&this.state);
            match guard.result.take() {
                None => {
                    if guard.cancel_reason.is_some() || Arc::strong_count(&this.state) == 1 {
                        // The executor side was dropped without producing a result or panic payload
                        // (e.g. the runtime was shut down and tasks were force-cancelled).
                        this.completed = true;
                        drop(guard);
                        panic!("task was dropped or cancelled before completion"); // ubs:ignore - runtime shutdown panic
                    }
                    if park_joiner(guard, &mut incoming, cx.waker()) {
                        return Poll::Pending;
                    }
                }
                Some(Ok(output)) => {
                    this.completed = true;
                    return Poll::Ready(output);
                }
                Some(Err(payload)) => {
                    this.completed = true;
                    drop(guard);
                    std::panic::resume_unwind(payload)
                }
            }
        }
    }
}

/// A join handle returned by [`Runtime::spawn_local`] or [`RuntimeHandle::spawn_local`].
///
/// Supports caller-supplied `!Send` futures executed on the runtime's single worker thread.
/// Resolves to `Result<T, crate::runtime::JoinError>` where cancellation or shutdown drop
/// is reported as an error rather than panicking, while task panics are resumed via `resume_unwind`.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct LocalJoinHandle<T> {
    state: Arc<Mutex<JoinState<T>>>,
    completed: bool,
}

impl<T> LocalJoinHandle<T> {
    fn new(state: Arc<Mutex<JoinState<T>>>) -> Self {
        Self {
            state,
            completed: false,
        }
    }

    /// Returns `true` if the local task has completed or terminated.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        if self.completed {
            return true;
        }
        let guard = lock_state(&self.state);
        guard.is_terminal() || Arc::strong_count(&self.state) == 1
    }
}

impl<T> Future for LocalJoinHandle<T> {
    type Output = Result<T, crate::runtime::JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.completed {
            return Poll::Ready(Err(crate::runtime::JoinError::PolledAfterCompletion));
        }
        let mut incoming = None;
        loop {
            let mut guard = lock_state(&this.state);
            if let Some(reason) = guard.cancel_reason.take() {
                this.completed = true;
                return Poll::Ready(Err(crate::runtime::JoinError::Cancelled(reason)));
            }
            match guard.result.take() {
                None => {
                    if Arc::strong_count(&this.state) == 1 {
                        this.completed = true;
                        return Poll::Ready(Err(crate::runtime::JoinError::Cancelled(
                            crate::types::CancelReason::shutdown(),
                        )));
                    }
                    if park_joiner(guard, &mut incoming, cx.waker()) {
                        return Poll::Pending;
                    }
                }
                Some(Ok(output)) => {
                    this.completed = true;
                    return Poll::Ready(Ok(output));
                }
                Some(Err(payload)) => {
                    this.completed = true;
                    drop(guard);
                    std::panic::resume_unwind(payload)
                }
            }
        }
    }
}

impl<T> std::fmt::Debug for LocalJoinHandle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalJoinHandle")
            .field("completed", &self.completed)
            .finish()
    }
}

struct CatchUnwind<F> {
    inner: F,
}

impl<F: Future> Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    #[allow(unsafe_code)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `inner` is structurally pinned and never moved out.
        let mut inner = unsafe { self.map_unchecked_mut(|this| &mut this.inner) };
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.as_mut().poll(cx)));
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// The outcome a handle-spawned task records for the runtime. A caught panic
/// is recorded Panicked, as for `Cx::spawn`, while the payload itself goes to
/// the `JoinHandle`, which re-raises it (asupersync-6hewgp).
fn handle_spawn_outcome<T>(result: &std::thread::Result<T>) -> crate::types::Outcome<(), ()> {
    match result {
        Ok(_) => crate::types::Outcome::Ok(()),
        Err(payload) => crate::types::Outcome::Panicked(crate::types::PanicPayload::new(
            crate::cx::scope::payload_to_string(payload),
        )),
    }
}

struct RuntimeShutdownCompletion {
    completed_at: Mutex<Option<Instant>>,
    condvar: Condvar,
}

impl RuntimeShutdownCompletion {
    fn new() -> Self {
        Self {
            completed_at: Mutex::new(None),
            condvar: Condvar::new(),
        }
    }

    fn signal(&self) {
        let mut completed_at = self.completed_at.lock();
        if completed_at.is_none() {
            *completed_at = Some(Instant::now());
        }
        self.condvar.notify_all();
    }

    #[cfg(test)]
    fn wait_timeout(&self, timeout: Duration) -> bool {
        let started = Instant::now();
        self.wait_with_budget(started, timeout)
    }

    fn wait_with_budget(&self, started: Instant, timeout: Duration) -> bool {
        let mut completed_at = self.completed_at.lock();
        loop {
            if let Some(completed_at) = *completed_at {
                return completed_at.saturating_duration_since(started) <= timeout;
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            // A browser's only thread is in this call, so nobody could signal.
            if remaining.is_zero() || cfg!(target_arch = "wasm32") {
                return false;
            }
            if self
                .condvar
                .wait_for(&mut completed_at, remaining)
                .timed_out()
            {
                return completed_at.as_ref().is_some_and(|completed_at| {
                    completed_at.saturating_duration_since(started) <= timeout
                });
            }
        }
    }
}

struct RuntimeInner {
    config: RuntimeConfig,
    /// Refuses tokenless runtime-handle task producers in explicit strict mode.
    #[cfg(feature = "full-runtime")]
    required_spawn_authorization: std::sync::OnceLock<()>,
    state: Arc<crate::sync::ContendedMutex<RuntimeState>>,
    /// Sharded backing whose Arc-shared shard A the scheduler dispatches
    /// against when `RuntimeStateShape::Sharded` is selected (E1.2
    /// subsystem 3d). `None` in the default unified shape. The B/C shards
    /// stay dormant until task minting moves off the unified lifecycle
    /// owner; holding the Arc here keeps shard identity stable for
    /// diagnostics and the replay-fingerprint proof lanes.
    sharded_state: Option<Arc<crate::runtime::ShardedState>>,
    scheduler: ThreeLaneScheduler,
    /// Per-runtime readiness participant, retained separately so stopping
    /// admission never needs the runtime-state lock. Context clones do not
    /// extend this participant's service lifetime.
    io_service: Option<IoDriverHandle>,
    worker_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    root_region: crate::types::RegionId,
    /// Decides whether `try_spawn` admits, without the state lock.
    degradation: Arc<DegradationEngine>,
    /// Lock-free spawn intake (Some only in `SpawnAdmissionMode::Mailbox`).
    spawn_mailbox: Option<Arc<crate::runtime::spawn_mailbox::SpawnMailbox>>,
    /// The mailbox every worker of this runtime owns its thread-local `!Send`
    /// lane under, kept regardless of the admission mode so `spawn_local` can
    /// tell whether the calling thread's lane is one this runtime drains.
    local_lane_mailbox: Arc<crate::runtime::spawn_mailbox::SpawnMailbox>,
    /// Root-region pending-spawn counter handle for mailbox-mode producers.
    root_pending_spawns: Option<Arc<crate::record::region::PendingSpawnCounter>>,
    /// Timer handle for producer-side enqueue timestamps in mailbox mode.
    spawn_clock: Option<TimerDriverHandle>,
    /// Keeps the producer-side spawn gateway live exactly as long as the
    /// runtime inner remains live. Retained `Cx` values hold only weak tokens.
    spawn_liveness: Mutex<Option<Arc<()>>>,
    /// Blocking pool for synchronous operations.
    blocking_pool: Option<crate::runtime::blocking_pool::BlockingPool>,
    /// Shutdown sender for the deadline monitor thread.
    deadline_monitor_shutdown: Option<std::sync::mpsc::Sender<()>>,
    /// Deadline monitor background thread handle.
    deadline_monitor_thread: Option<std::thread::JoinHandle<()>>,
    /// Resource pressure sampler started by
    /// [`RuntimeBuilder::resource_sampling`]; stopped in `Drop`.
    #[cfg(not(target_arch = "wasm32"))]
    resource_sampler: std::sync::OnceLock<crate::runtime::resource_monitor::ResourceSampler>,
    /// Per-runtime monotonic counter for request-scoped task IDs.
    ///
    /// br-asupersync-3lk5n2: every request-scoped Cx built via
    /// [`build_request_cx_from_inner`] used to mint its TaskId via
    /// `TaskId::new_ephemeral()`, which draws from a process-global
    /// `EPHEMERAL_TASK_COUNTER`. That counter is non-replayable
    /// across processes and is shared by every runtime instance in
    /// the same process. Two replays of the same lab scenario, or
    /// two ostensibly-isolated lab runtimes in the same process,
    /// produced different request-scoped TaskIds — defeating
    /// crashpack-hash determinism and leaving the request task
    /// invisible to oracle/deadline-monitor walks of `state.tasks`.
    /// This per-runtime counter restores at-least intra-runtime
    /// determinism. The TaskId is still not in the runtime's task
    /// arena (which would require a deeper structured-spawn
    /// refactor) but the determinism breach is closed.
    request_task_counter: std::sync::atomic::AtomicU32,
    /// Shared success latch for every bounded-shutdown caller. The sole reaper
    /// signals it only after `RuntimeInner::drop` returns normally.
    shutdown_completion: Arc<RuntimeShutdownCompletion>,
    /// Worker loan protocol of a `RuntimeBuilder::current_thread()` runtime
    /// (GH#58); unset for every other topology.
    current_thread_driver:
        std::sync::OnceLock<Arc<crate::runtime::current_thread::CurrentThreadDriver>>,
    /// Browser worker pump if initialized with `BrowserHostServices`.
    browser_pump: std::sync::OnceLock<Arc<BrowserWorkerPump>>,
    /// Host-services profile that initialized this runtime.
    host_services_kind: RuntimeHostServicesKind,
    /// Runtime-owned callback slot for bounded native embedding turns.
    #[cfg(not(target_arch = "wasm32"))]
    native_host_wake: Option<Arc<NativeHostWake>>,
}

/// What the owners of a runtime hold instead of the concrete [`RuntimeInner`].
///
/// A future that captures a [`Runtime`], a [`RuntimeHandle`] or a request context must be
/// `Send` to be spawned. The compiler proves that by walking through every type below the
/// captured value, again in each crate that spawns such a future. With the concrete type
/// that walk took about a hundred of the 128 steps that a crate has by default, and the
/// layers of the future itself went past the rest. That is a warning today and an error in
/// a later compiler (br-asupersync-bi2462.317). The bounds of this trait are proven once,
/// here, and the walk ends at the trait object.
trait ErasedRuntime: Send + Sync {
    fn concrete(&self) -> &RuntimeInner;

    /// For the teardown, which takes the runtime out of its last `Arc`.
    fn into_concrete(self: Arc<Self>) -> Arc<RuntimeInner>;
}

impl ErasedRuntime for RuntimeInner {
    fn concrete(&self) -> &Self {
        self
    }

    fn into_concrete(self: Arc<Self>) -> Arc<Self> {
        self
    }
}

impl std::ops::Deref for dyn ErasedRuntime {
    type Target = RuntimeInner;

    fn deref(&self) -> &RuntimeInner {
        self.concrete()
    }
}

/// Weak provenance carried only by externally constructed request contexts. It
/// refers to the runtime's own allocation and cannot prolong its lifetime.
#[derive(Clone)]
#[cfg(any(not(feature = "slim-runtime-profile"), feature = "service-protocols"))]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) struct RequestRuntime(Weak<dyn ErasedRuntime>);

#[cfg(any(not(feature = "slim-runtime-profile"), feature = "service-protocols"))]
impl std::fmt::Debug for RequestRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestRuntime")
    }
}

#[cfg(any(not(feature = "slim-runtime-profile"), feature = "service-protocols"))]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl RequestRuntime {
    fn new(inner: &Arc<dyn ErasedRuntime>) -> Self {
        Self(Arc::downgrade(inner))
    }

    pub(crate) fn register(
        &self,
        parent: &crate::cx::Cx,
    ) -> Result<CallerTaskRegistration, SpawnError> {
        let owner = self.0.upgrade().ok_or(SpawnError::RuntimeUnavailable)?;
        CallerTaskRegistration::new(&owner, parent)
    }
}

/// A real task record for a future polled outside the scheduler. The future
/// itself stays on its caller's stack; only its ownership record is shared
/// with workers. No ready entry or stored future is installed.
pub(crate) struct CallerTaskRegistration {
    inner: Arc<dyn ErasedRuntime>,
    cx: crate::cx::Cx,
    /// The caller's future has returned. A destructor may call `block_on` while
    /// its thread unwinds, so `thread::panicking()` alone does not say that this
    /// future panicked.
    returned: bool,
}

impl CallerTaskRegistration {
    #[cfg(any(not(feature = "slim-runtime-profile"), feature = "service-protocols"))]
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn cx(&self) -> &crate::cx::Cx {
        &self.cx
    }

    fn new(inner: &Arc<dyn ErasedRuntime>, parent: &crate::cx::Cx) -> Result<Self, SpawnError> {
        let spawn_guard = inner.spawn_liveness_guard()?;
        let dispatch_table = inner.scheduler.dispatch_task_table();
        let (cx, handle, result_tx, spawn_effects) = {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut target = dispatch_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |table| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );
            let (task_id, handle, cx, result_tx, spawn_effects) = state
                .create_task_infrastructure_in::<()>(
                    parent,
                    parent.region_id(),
                    parent.budget(),
                    false,
                    &mut target,
                    &crate::runtime::state::AdmissionRegionTarget::Embedded,
                )?;
            match &mut target {
                crate::runtime::state::AdmissionTaskTarget::Embedded => {
                    let _ = state.update_task(task_id, crate::record::TaskRecord::start_running);
                }
                crate::runtime::state::AdmissionTaskTarget::External(table) => {
                    let _ = table.update_task(task_id, crate::record::TaskRecord::start_running);
                }
            }
            (cx, handle, result_tx, spawn_effects)
        };
        let registration = Self {
            inner: Arc::clone(inner),
            cx,
            returned: false,
        };
        // These internal channel owners have no consumers. Retire them outside
        // the state lock, after the task-lifetime guard is established.
        drop((handle, result_tx));
        drop(spawn_guard);
        spawn_effects.dispatch();
        inner.scheduler.note_caller_task(registration.cx.task_id());
        Ok(registration)
    }

    fn retire(&self, outcome: crate::record::task::TaskOutcome) {
        let mut retirement = CallerTaskRetirement {
            registration: self,
            record: None,
            waiters: smallvec::SmallVec::new(),
            protocol_retired: false,
            completed: false,
            obligation_observers: crate::runtime::state::LifecycleObserverBatch::default(),
        };
        retirement.finish(outcome, std::thread::panicking());
    }
}

/// Retains ownership across a configured leak panic in either the mailbox
/// drain or the completion audit. Its unwind path runs after all state/table
/// guards have released and finishes the remaining retirement work.
struct CallerTaskRetirement<'a> {
    registration: &'a CallerTaskRegistration,
    record: Option<crate::record::TaskRecord>,
    waiters: smallvec::SmallVec<[crate::types::TaskId; 4]>,
    protocol_retired: bool,
    completed: bool,
    obligation_observers: crate::runtime::state::LifecycleObserverBatch,
}

impl CallerTaskRetirement<'_> {
    fn finish(&mut self, outcome: crate::record::task::TaskOutcome, unwinding: bool) {
        let registration = self.registration;
        // Fence admission before capturing mailbox ownership. A retained clone
        // can never publish a new reservation behind the completion sweep.
        registration.cx.revoke_obligation_admission();
        let task_id = registration.cx.task_id();
        let dispatch_table = registration.inner.scheduler.dispatch_task_table();
        self.obligation_observers.prepare_completion_time(|| {
            registration
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .completion_time_source()
        });
        let completion_time = self.obligation_observers.completion_time();
        let (observer, retirements, cancel_wakes, finalizers) = {
            let mut state = self.obligation_observers.completion_time_guard(
                registration
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            // The finite sweep still dequeues one post at a time. Preserve
            // earlier successful observations on this retirement guard if a
            // later configured leak-policy panic interrupts the drain.
            let _ = state.drain_obligation_posts_before_completion_deferred(
                dispatch_table.as_ref(),
                &mut self.obligation_observers,
            );
            let (ack, mut cancel_wakes) = if self.record.is_none() {
                let complete = |tasks: &mut crate::runtime::TaskTable| {
                    let effects = tasks
                        .update_task(
                            task_id,
                            crate::record::TaskRecord::consume_checkpoint_cancel_ack,
                        )
                        .unwrap_or_else(|| {
                            crate::types::task_context::CancellationEffects::ready(None)
                        });
                    let (ack, wakes) = effects.into_parts();
                    let _ = tasks.update_task(task_id, |record| {
                        ThreeLaneWorker::complete_polled_record(
                            record,
                            outcome,
                            ack.is_some(),
                            completion_time,
                        );
                    });
                    (tasks.remove_task(task_id), ack, wakes)
                };
                let (record, ack, wakes) = match dispatch_table.as_ref() {
                    Some(table) => complete(
                        &mut table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    ),
                    None => complete(&mut state.tasks),
                };
                self.record = record;
                if let Some(receipt) = ack.as_ref() {
                    if receipt.newly_materialized() {
                        let cleanup_budget = receipt.effective_reason.cleanup_budget();
                        state.record_lifecycle_event(
                            completion_time,
                            crate::trace::LifecycleEventKind::TaskCancelRequested {
                                task: crate::trace::SlotIdentity::from_task(task_id),
                                region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                                reason_kind: receipt.effective_reason.kind.into(),
                                cleanup_poll_quota: cleanup_budget.poll_quota,
                                cleanup_cost_quota: cleanup_budget.cost_quota,
                            },
                        );
                    }
                    state.record_lifecycle_event(
                        completion_time,
                        crate::trace::LifecycleEventKind::TaskCancelAcknowledged {
                            task: crate::trace::SlotIdentity::from_task(task_id),
                            region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                            reason_kind: receipt.effective_reason.kind.into(),
                        },
                    );
                }
                (ack, wakes)
            } else {
                // A completion audit already committed the terminal record
                // before panicking. Preserve that result during cleanup.
                (None, crate::types::task_context::CancelWakeEffects::empty())
            };
            let Some(record) = self.record.as_mut() else {
                self.completed = true;
                drop(state);
                std::mem::take(&mut self.obligation_observers).dispatch();
                return;
            };
            if let Some(receipt) = ack.as_ref()
                && let Some(violation) = state
                    .external_checkpoint_cancel_materialization_violation(task_id, receipt, true)
            {
                cancel_wakes.push_cancel_protocol_violation(
                    "caller task cancellation materialization",
                    violation,
                );
            }
            // The record is detached in both layouts. Cross-cutting completion
            // can now audit obligations and advance the region without holding
            // the dispatch-table lock or retiring user wakers beneath it.
            self.waiters.extend(std::mem::take(&mut record.waiters));
            let effects = state.task_completed_from_external_record_resuming_with_observers(
                record,
                &mut self.protocol_retired,
                &mut self.obligation_observers,
            );
            let (observer, retirements) = if unwinding {
                let (waiters, retirements) =
                    effects.into_waiters_and_retirements_without_observers();
                self.waiters.extend(waiters);
                (None, Some(retirements))
            } else {
                let (waiters, observer) = effects.into_parts();
                self.waiters.extend(waiters);
                (Some(observer), None)
            };
            let mut target = dispatch_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |table| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );
            let finalizers = state.drain_ready_async_finalizers_in(
                &crate::runtime::state::AdmissionRegionTarget::Embedded,
                &mut target,
            );
            (observer, retirements, cancel_wakes, finalizers)
        };
        self.completed = true;
        ThreeLaneWorker::retire_detached_task_record(self.record.take());
        for waiter in self.waiters.drain(..) {
            registration
                .inner
                .scheduler
                .wake(waiter, Budget::INFINITE.priority);
        }
        for (task, priority, spawn_effects) in finalizers {
            registration.inner.scheduler.inject_ready(task, priority);
            spawn_effects.dispatch();
        }
        std::mem::take(&mut self.obligation_observers).dispatch();
        if let Some(observer) = observer {
            observer.dispatch();
        }
        if let Some(retirements) = retirements {
            retirements.retire();
        }
        cancel_wakes.dispatch();
    }
}

impl Drop for CallerTaskRetirement<'_> {
    fn drop(&mut self) {
        if !self.completed && std::thread::panicking() {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.finish(
                    crate::types::Outcome::Panicked(crate::types::PanicPayload::new(
                        "block_on caller retirement panicked",
                    )),
                    true,
                );
            })) {
                std::mem::forget(payload);
            }
        }
        ThreeLaneWorker::retire_detached_task_record(self.record.take());
    }
}

impl Drop for CallerTaskRegistration {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let outcome = if self.returned {
                crate::types::Outcome::Ok(())
            } else {
                crate::types::Outcome::Panicked(crate::types::PanicPayload::new(
                    "block_on caller panicked",
                ))
            };
            // Preserve the original caller panic even if an observer or leak
            // policy also panics during ownership retirement.
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.retire(outcome);
            })) {
                std::mem::forget(payload);
            }
        } else {
            self.retire(crate::types::Outcome::Ok(()));
        }
    }
}

impl RuntimeInner {
    fn inspector_snapshot(&self, profile: InspectorProfile) -> RuntimeInspectorSnapshot {
        let records = TaskInspector::from_source(
            RuntimeStateSource::Shared {
                state: Arc::clone(&self.state),
                tasks: self.scheduler.dispatch_task_table(),
                obligations: self
                    .sharded_state
                    .as_ref()
                    .map(|shards| Arc::clone(&shards.obligations)),
            },
            None,
            TaskInspectorConfig::default(),
        )
        .runtime_snapshot(profile);
        // Capture completed and released B -> A -> C before touching queue locks.
        let scheduler = self.scheduler.scheduler_snapshot();
        RuntimeInspectorSnapshot {
            schema_version: RUNTIME_INSPECTOR_SNAPSHOT_SCHEMA_V1.to_string(),
            records,
            scheduler,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::result_large_err)]
    fn start_background_io_driver(self: &Arc<Self>) -> Result<(), Error> {
        #[cfg(not(feature = "native-runtime"))]
        {
            Err(Error::new(crate::error::ErrorKind::ConfigError)
                .with_message("background_io_driver requires feature `native-runtime`"))
        }
        #[cfg(feature = "native-runtime")]
        {
            let (io, timers) = {
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (state.io_driver_handle(), state.timer_driver_handle())
            };
            let io = io.ok_or_else(|| {
                Error::new(crate::error::ErrorKind::ConfigError)
                    .with_message("background_io_driver requires an attached I/O driver")
            })?;
            let shutdown = self.scheduler.shutdown_signal();
            let weak_runtime = Arc::downgrade(self);
            let runtime_handle = RuntimeHandle::weak(weak_runtime);
            let mut builder =
                std::thread::Builder::new().name(format!("{}-io", self.config.thread_name_prefix));
            if self.config.thread_stack_size > 0 {
                builder = builder.stack_size(self.config.thread_stack_size);
            }
            let thread = builder
                .spawn(move || {
                    // The thread holds only a weak runtime handle. The independent
                    // driver and shutdown token cannot keep RuntimeInner alive.
                    let _runtime = ScopedRuntimeHandle::new(runtime_handle);
                    background_io::run(io, timers, shutdown);
                })
                .map_err(|error| {
                    Error::new(crate::error::ErrorKind::Internal)
                        .with_message(format!("failed to spawn background I/O driver: {error}"))
                })?;
            // A readiness/timer Waker may drop the last Runtime on this thread.
            // The shared join list makes existing teardown detect that thread ID
            // and transfer all joins to its off-thread reaper instead of self-join.
            self.worker_threads.lock().push(thread);
            Ok(())
        }
    }

    /// Must run before creating any RuntimeHandle or starting host workers:
    /// on_thread_start callbacks receive an ambient handle immediately.
    #[cfg(feature = "full-runtime")]
    fn install_required_spawn_authorization(&self, authorization: Option<SpawnAuthorization>) {
        let Some(SpawnAuthorization {
            required_key,
            revocations,
        }) = authorization
        else {
            return;
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(key) = required_key {
            let gateway = state
                .spawn_gateway()
                .expect("constructed runtime has a spawn gateway");
            if let Some(revocations) = &revocations {
                gateway.refuse_revoked_spawns(revocations.clone());
            }
            gateway.require_spawn_authorization(key);
            assert!(self.required_spawn_authorization.set(()).is_ok());
        }
        state.set_spawn_revocations(revocations);
    }

    fn check_unscoped_spawn_authority(&self) -> Result<(), SpawnError> {
        #[cfg(feature = "full-runtime")]
        if self.required_spawn_authorization.get().is_some() {
            return Err(SpawnError::AuthorizationDenied {
                region: self.root_region,
                cx_id: "runtime handle without caller capability".to_owned(),
            });
        }
        Ok(())
    }

    /// Starts the resource sampler; from then on every task context the
    /// runtime builds carries its pressure (asupersync-1ir2em). A sampler that
    /// cannot start leaves `Cx::pressure()` unset instead of frozen.
    #[cfg(not(target_arch = "wasm32"))]
    fn start_resource_sampling(&self, interval: Duration) {
        let monitor = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resource_monitor();
        let Some(sampler) =
            crate::runtime::resource_monitor::ResourceSampler::start(monitor, interval)
        else {
            crate::tracing_compat::warn!(
                "resource sampling did not start; region admission and Cx::pressure() stay unsampled"
            );
            return;
        };
        let pressure = sampler.system_pressure();
        if self.resource_sampler.set(sampler).is_ok() {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_task_pressure(Some(pressure));
        }
    }

    fn spawn_liveness_guard(&self) -> Result<Arc<()>, SpawnError> {
        self.spawn_liveness
            .lock()
            .as_ref()
            .map(Arc::clone)
            .ok_or(SpawnError::RuntimeUnavailable)
    }

    fn close_spawn_admission(&self) -> Option<Weak<()>> {
        self.spawn_liveness.lock().take().map(|token| {
            let publishers = Arc::downgrade(&token);
            drop(token);
            publishers
        })
    }

    fn wait_for_spawn_publishers(publishers: Option<&Weak<()>>) {
        while publishers.is_some_and(|publishers| publishers.strong_count() > 0) {
            std::thread::park_timeout(Duration::from_millis(1));
        }
    }

    fn begin_shutdown(&self) {
        // Only the owner of the admission token gets here, after every
        // previously admitted publisher has released its guard.
        if let Some(driver) = self.current_thread_driver.get() {
            driver.request_stopped_task_retirement();
        }
        if let Some(driver) = &self.io_service {
            // This path runs on the bounded caller: publish revocation only.
            // Waker callbacks and driver locking belong to the reaper below.
            driver.revoke_runtime_service();
        }
        self.scheduler.shutdown();
        if let Some(driver) = self.current_thread_driver.get() {
            driver.shutdown();
        }
        // Threads that drove this runtime's worker from `block_on` and still
        // hold `!Send` tasks parked in its keyed local store drop that store
        // on their next local-store operation (asupersync-1fyc8f).
        crate::runtime::local::publish_retired_local_store_key(self.scheduler.local_store_key());
        if let Some(pool) = self.blocking_pool.as_ref() {
            // The bounded caller must not wait on the pool's coordination
            // mutex. Atomically close admission here; the reaper performs the
            // mutex-coordinated condition-variable wake below.
            pool.close_admission();
        }
    }

    /// Tears the runtime down as its last owner and reports it to every shutdown
    /// call that waits. The final drop waits at most 5 s for blocking-pool threads
    /// and discards the result, so this waits for all of them, after that drop has
    /// retired the tasks their jobs may wait on. Completion then means that the
    /// teardown has completed (br-asupersync-1pi7ne M1).
    fn finish_shutdown(mut self, completion: &RuntimeShutdownCompletion) {
        let blocking_pool = self.blocking_pool.take();
        drop(self);
        if let Some(pool) = blocking_pool {
            let _ = pool.shutdown_and_wait(Duration::MAX);
        }
        completion.signal();
    }

    fn signal_shutdown(&self) {
        self.begin_shutdown();
        if let Some(pool) = self.blocking_pool.as_ref() {
            pool.shutdown();
        }
        self.notify_revoked_io();
    }

    fn notify_revoked_io(&self) {
        if let Some(driver) = &self.io_service
            && let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                driver.notify_revoked_service();
            }))
        {
            // The driver notifies every detached waiter before re-raising a
            // callback panic. One external waker must not prevent worker and
            // task teardown; opaque payloads may themselves panic on drop.
            std::mem::forget(payload);
        }
    }

    /// After [`Self::signal_shutdown`], retires a native runtime's stopped
    /// tasks while other owners may still hold the runtime
    /// (br-asupersync-1pi7ne H1).
    ///
    /// Tasks are otherwise dropped only by `RuntimeInner::drop`, which needs
    /// the last strong reference. Two common owners never let it go:
    /// - a `block_on` caller on a cloned `Runtime` that waits for one of
    ///   those tasks;
    /// - a task that holds a strong `RuntimeHandle`, such as an accept loop
    ///   that spawns through a handle.
    /// Joins then hang, task-owned sockets and files stay open, and the
    /// reaper polls `Arc::try_unwrap` every millisecond forever.
    ///
    /// Once the workers have exited and any current-thread worker loan has
    /// returned, dropping the task tables is the same abort-by-drop
    /// `RuntimeInner::drop` performs: joins observe cancellation, and a
    /// dropped future releases what it held. A caller still driving a loan
    /// must finish before this retirement can proceed.
    fn retire_stopped_tasks_after_shutdown(&self) {
        if let Some(pump) = self.browser_pump.get() {
            // The pump's worker and local futures belong to the thread that
            // drives it. In a browser that is this one.
            if cfg!(target_arch = "wasm32") {
                pump.retire_stopped_worker();
                crate::runtime::local::retire_local_store(self.scheduler.local_store_key());
                self.retire_shared_stopped_tasks();
            }
            return;
        }
        let handles = {
            let mut workers = self.worker_threads.lock();
            let current = std::thread::current().id();
            if workers.iter().any(|handle| handle.thread().id() == current) {
                // A worker cannot join itself; the final drop retires these.
                return;
            }
            std::mem::take(&mut *workers)
        };
        for handle in handles {
            let _ = handle.join();
        }
        if let Some(driver) = self.current_thread_driver.get() {
            // shutdown permanently closed the loan slot before the joins.
            // Every block_on/drain call retains a cloned driver Arc through
            // worker return, including nested drives and unwind. The joined
            // background thread has released its Arc too, so sole ownership
            // here proves no caller can still dispatch or retire through the
            // worker. New calls see Closed; re-entry requires an outer loan
            // whose Arc keeps this count above one. Wait outside all runtime
            // and driver locks, without touching another thread's !Send store.
            while Arc::strong_count(driver) > 1 {
                std::thread::park_timeout(Duration::from_millis(1));
            }
            // strong_count loads Relaxed; acquire the loan guards' release
            // decrements before observing the state their workers left behind.
            std::sync::atomic::fence(Ordering::Acquire);
        }
        self.retire_shared_stopped_tasks();
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn retire_stopped_local_work_on_current_thread(&self) {
        // Touch only the caller's TLS ownership. Shared task tables remain the
        // reaper's responsibility, behind worker joins and the driver Arc fence.
        // Both helpers detach storage before running captured destructors.
        crate::runtime::spawn_mailbox::cancel_local_spawns_for_mailbox(&self.local_lane_mailbox);
        crate::runtime::local::retire_local_store(self.scheduler.local_store_key());
    }

    fn retire_tasks_from_stopped_loan(&self) {
        crate::runtime::spawn_mailbox::cancel_local_spawns_for_mailbox(&self.local_lane_mailbox);
        crate::runtime::local::retire_local_store(self.scheduler.local_store_key());
        self.retire_shared_stopped_tasks();
    }

    fn retire_shared_stopped_tasks(&self) {
        let gateway_mailbox = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .spawn_gateway()
            .map(|gateway| Arc::clone(gateway.mailbox()));
        retire_stopped_tasks(
            &self.state,
            self.sharded_state.as_ref(),
            gateway_mailbox.as_deref(),
        );
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    #[cfg(test)]
    fn initialize_runtime_state(
        config: &RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        terminal_io_reactor_snapshot: Option<IoReactorCapabilitySnapshot>,
    ) -> RuntimeState {
        Self::initialize_runtime_state_with_storage(
            config,
            reactor,
            io_driver,
            timer_driver,
            entropy_source,
            terminal_io_reactor_snapshot,
            None,
        )
    }

    fn initialize_runtime_state_with_storage(
        config: &RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        terminal_io_reactor_snapshot: Option<IoReactorCapabilitySnapshot>,
        storage_bounds: Option<RuntimeStorageBounds>,
    ) -> RuntimeState {
        let capacity_hints = config.resolved_capacity_hints();
        let trace_capacity = storage_bounds.map_or_else(
            || config.trace_storage_profile.trace_buffer_capacity(),
            RuntimeStorageBounds::trace_events,
        );
        let mut runtime_state = reactor.map_or_else(
            || {
                RuntimeState::with_capacity_hints_and_trace_capacity(
                    capacity_hints.task_capacity,
                    capacity_hints.region_capacity,
                    capacity_hints.obligation_capacity,
                    trace_capacity,
                    config.metrics_provider.clone(),
                )
            },
            |reactor| {
                let mut state = RuntimeState::with_capacity_hints_and_trace_capacity(
                    capacity_hints.task_capacity,
                    capacity_hints.region_capacity,
                    capacity_hints.obligation_capacity,
                    trace_capacity,
                    config.metrics_provider.clone(),
                );
                state.set_io_driver(IoDriverHandle::new(reactor).for_runtime());
                #[cfg(target_arch = "wasm32")]
                state.set_timer_driver(TimerDriverHandle::with_browser_clock(Arc::new(
                    crate::time::BrowserMonotonicClock::host_sampled(),
                )));
                #[cfg(not(target_arch = "wasm32"))]
                state.set_timer_driver(TimerDriverHandle::with_wall_clock());
                state.set_logical_clock_mode(LogicalClockMode::Hybrid);
                state
            },
        );
        if let Some(snapshot) = terminal_io_reactor_snapshot {
            runtime_state.set_unavailable_io_reactor_capability_snapshot(snapshot);
        }
        if let Some(driver) = io_driver {
            // A foreign runtime cannot drive our timer wheel: share the
            // dispatcher but allocate a distinct polling participant.
            runtime_state.set_io_driver(driver.for_runtime());
        }
        if let Some(driver) = timer_driver {
            runtime_state.set_timer_driver(driver);
        }
        if let Some(source) = entropy_source {
            runtime_state.set_entropy_source(source);
        }
        #[cfg(feature = "full-runtime")]
        runtime_state.set_spawn_authorization_key(config.security.spawn_authorization_key.clone());
        runtime_state.set_read_biased_region_snapshot(config.enable_read_biased_region_snapshot);
        // Nothing replays a native runtime's oracle histories; unbounded, they
        // grew with every region close and every drain-correct race.
        runtime_state.bound_oracle_histories(NATIVE_ORACLE_HISTORY_LIMIT);
        runtime_state
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn initialize_root_region(
        config: &RuntimeConfig,
        state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
    ) -> crate::types::RegionId {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(observability) = config.observability.clone() {
            guard.set_observability_config(observability);
        }
        if let Some(mode) = config.logical_clock_mode.clone() {
            guard.set_logical_clock_mode(mode);
        }
        guard.set_cancel_attribution_config(config.cancel_attribution);
        guard.set_obligation_leak_response(config.obligation_leak_response);
        guard.set_leak_escalation(config.leak_escalation);
        if guard.timer_driver().is_none() {
            #[cfg(target_arch = "wasm32")]
            guard.set_timer_driver(TimerDriverHandle::with_browser_clock(Arc::new(
                crate::time::BrowserMonotonicClock::host_sampled(),
            )));
            #[cfg(not(target_arch = "wasm32"))]
            guard.set_timer_driver(TimerDriverHandle::with_wall_clock());
        }
        if let Some(obs_cfg) = config.lifecycle_observation {
            guard.enable_lifecycle_observation(
                crate::trace::LifecycleRuntimeKind::Native,
                None,
                obs_cfg,
            );
        }
        let root = guard.create_root_region(Budget::INFINITE);
        if let Some(limits) = config.root_region_limits.clone() {
            let _ = guard.set_region_limits(root, limits);
        }
        root
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn new(
        config: RuntimeConfig,
        reactor: Option<Arc<dyn Reactor>>,
        io_driver: Option<IoDriverHandle>,
        timer_driver: Option<TimerDriverHandle>,
        entropy_source: Option<Arc<dyn EntropySource>>,
        terminal_io_reactor_snapshot: Option<IoReactorCapabilitySnapshot>,
        host_services: &dyn RuntimeHostServices,
        #[cfg(feature = "full-runtime")] scheduler_evidence_sink: Option<
            Arc<dyn crate::evidence_sink::EvidenceSink>,
        >,
        blocking_queue_policy: BlockingQueuePolicy,
        blocking_admission_policy: BlockingAdmissionPolicy,
        blocking_thread_stack_size: Option<usize>,
        storage_bounds: Option<RuntimeStorageBounds>,
    ) -> (Self, Vec<ThreeLaneWorker>) {
        // br-asupersync-8fuxnt: RuntimeConfig::runtime_state_shape routes
        // internally below — the Sharded shape constructs a ShardedState
        // whose Arc-shared shard A the scheduler dispatches against, and
        // the admission, finalizer, completion, spawn-fallback, snapshot,
        // liveness, and deadline-monitor surfaces are dispatch-table-aware
        // (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 subsystems 1-3d).
        // PUBLIC opt-in is still rejected at RuntimeBuilder::build() until
        // the unified|sharded replay-fingerprint identity proof and the
        // ShardGuard label-test coverage land (parent ACs 2/3); in-repo
        // proof lanes reach this arm through the internal constructor.
        let runtime_state = Self::initialize_runtime_state_with_storage(
            &config,
            reactor,
            io_driver,
            timer_driver,
            entropy_source,
            terminal_io_reactor_snapshot,
            storage_bounds,
        );
        let io_service = runtime_state.io_driver_handle();
        let state = Arc::new(crate::sync::ContendedMutex::new(
            "runtime_state",
            runtime_state,
        ));
        let root_region = Self::initialize_root_region(&config, &state);

        // E1.2 subsystem 3d: sharded construction. Reachable both through
        // the public builder (`with_sharded_state(true)` — the 8fuxnt gate
        // flipped once the replay-fingerprint identity proof and label/loom
        // coverage landed) and Runtime::with_config_and_platform. The
        // unified state remains the B/C/D lifecycle owner; the scheduler
        // dispatches against ShardedState's Arc-shared shard A, which
        // activates the admission, finalizer, completion, spawn-fallback,
        // and snapshot seams landed in E1.2 subsystems 1-3d.
        let sharded_state = if matches!(
            config.runtime_state_shape,
            crate::runtime::config::RuntimeStateShape::Sharded
        ) {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let shards = Arc::new(crate::runtime::ShardedState::new(
                guard.trace_handle(),
                guard.metrics_provider(),
                guard.sharded_construction_config(),
            ));
            // E2 S4c-2c-iv (br-asupersync-m9wsza, fork option C): hand the
            // unified state its shard-table bundle in the same lock scope,
            // before any scheduler/worker exists — obligation lifecycle
            // wrappers resolve shard C (and the shard-A read side) from it.
            // Region records deliberately stay embedded this round.
            guard.install_shard_tables(Arc::clone(&shards));
            Some(shards)
        } else {
            None
        };
        // E1.2 T01/T02: one brief builder-time acquisition extracts the E/D
        // handle bundle (the state is the source of truth for driver handles
        // — `initialize_runtime_state` and `initialize_root_region` may have
        // installed reactor-derived or wall-clock drivers the builder's own
        // parameters never saw). Construction itself then takes no state
        // lock, and the parked-worker notifier is installed before any
        // worker thread exists. Both arms return with the coordinator
        // installed (`new_with_sharded_state` installs it internally).
        let mut scheduler = if let Some(shards) = sharded_state.as_deref() {
            ThreeLaneScheduler::new_with_sharded_state(
                config.worker_threads,
                &state,
                shards,
                config.cancel_lane_max_streak,
                config.enable_governor,
                config.governor_interval,
            )
        } else {
            let construction_handles = SchedulerConstructionHandles::extract_from_unified(&state);
            let scheduler = ThreeLaneScheduler::new_with_options_task_table_and_handles(
                config.worker_threads,
                &state,
                None,
                construction_handles,
                config.cancel_lane_max_streak,
                config.enable_governor,
                config.governor_interval,
            );
            scheduler.install_pending_cancel_dispatch_coordinator(&state);
            scheduler
        };
        scheduler.set_steal_batch_size(config.steal_batch_size);
        scheduler.set_enable_parking(config.enable_parking);
        scheduler.set_global_queue_limit(config.global_queue_limit);
        scheduler.set_browser_ready_handoff_limit(config.browser_ready_handoff_limit);
        scheduler.set_scheduler_placement_mode(config.scheduler_placement_mode);
        scheduler.set_adaptive_cancel_streak(
            config.enable_adaptive_cancel_streak,
            config.adaptive_cancel_streak_epoch_steps,
        );
        scheduler.set_adaptive_batch_profile(scheduler_adaptive_ready_batch_profile(
            config.adaptive_ready_batch,
        ));
        if let Some(mapping) = config.worker_cohort_map.as_ref() {
            scheduler
                .set_worker_cohort_map(&mapping.worker_to_cohort)
                .expect("validated worker cohort map should apply to scheduler");
        }
        // The spawn mailbox + producer gateway always exist so the
        // Cx::spawn surface works in every mode (workers' drain costs one
        // atomic emptiness check when idle); SpawnAdmissionMode only
        // selects RuntimeHandle::spawn routing (br-asupersync-hwjqyo / A2.2).
        let spawn_liveness = Arc::new(());
        let (mailbox, root_pending_spawns, spawn_clock) = {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mailbox = Arc::new(crate::runtime::spawn_mailbox::SpawnMailbox::with_trace(
                guard.trace_handle(),
            ));
            let pending = guard
                .region(root_region)
                .map(crate::record::RegionRecord::pending_spawn_handle);
            let clock = guard.timer_driver_handle();
            scheduler.attach_spawn_mailbox(Arc::clone(&mailbox));
            if let Some(observer) = guard.lifecycle_observer_handle() {
                scheduler.attach_lifecycle_observer(observer);
            }
            guard.set_spawn_gateway(Arc::new(crate::runtime::spawn_mailbox::SpawnGateway::new(
                Arc::clone(&mailbox),
                scheduler.spawn_enqueued_notifier(),
                clock.clone(),
                Arc::downgrade(&spawn_liveness),
            )));
            // Obligation mailbox (bi2462.13), drained next to spawn admissions; checked lock-free.
            let om = Arc::new(crate::runtime::obligation_mailbox::ObligationMailbox::new());
            scheduler.attach_obligation_mailbox(&om);
            guard.set_obligation_gateway(Arc::new(
                crate::runtime::obligation_mailbox::ObligationGateway::new(
                    Arc::clone(&om),
                    scheduler.obligation_posted_notifier(),
                    Arc::downgrade(&spawn_liveness),
                ),
            ));
            (mailbox, pending, clock)
        };
        // Every worker owns its thread-local `!Send` lane under this mailbox
        // whatever the admission mode; `spawn_local` identifies the lane by it.
        let local_lane_mailbox = Arc::clone(&mailbox);
        let spawn_mailbox =
            if config.spawn_admission == crate::runtime::config::SpawnAdmissionMode::Mailbox {
                Some(mailbox)
            } else {
                None
            };
        #[cfg_attr(not(feature = "full-runtime"), allow(unused_mut))]
        let mut workers = scheduler.take_workers();
        #[cfg(feature = "full-runtime")]
        if let Some(sink) = scheduler_evidence_sink {
            for worker in &mut workers {
                worker.set_evidence_sink(Arc::clone(&sink));
            }
        }

        let deadline_monitor =
            host_services.start_deadline_monitor(&config, &state, scheduler.dispatch_task_table());

        let degradation = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resource_monitor()
            .engine();
        let blocking_pool = Self::create_blocking_pool(
            &config,
            blocking_queue_policy,
            blocking_admission_policy,
            blocking_thread_stack_size,
        );
        if let Some(pool) = blocking_pool.as_ref() {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_blocking_pool(pool.handle());
        }

        #[cfg(not(target_arch = "wasm32"))]
        let native_host_wake =
            (host_services.kind() == RuntimeHostServicesKind::NativeCallerDriven).then(|| {
                let host = Arc::new(NativeHostWake::default());
                let weak = Arc::downgrade(&host);
                let shutdown = scheduler.shutdown_signal();
                let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    if !shutdown.load(Ordering::Acquire)
                        && let Some(host) = weak.upgrade()
                    {
                        host.notify();
                    }
                });
                scheduler.set_host_wake_notifier(Arc::clone(&notify));
                if let Some(timer) = spawn_clock.as_ref() {
                    timer.register_deadline_notifier(Arc::downgrade(&notify));
                }
                if let Some(io) = io_service.as_ref() {
                    io.register_host_notifier(Arc::downgrade(&notify));
                }
                host
            });

        (
            Self {
                config,
                #[cfg(feature = "full-runtime")]
                required_spawn_authorization: std::sync::OnceLock::new(),
                state,
                sharded_state,
                scheduler,
                io_service,
                worker_threads: Mutex::new(Vec::new()),
                root_region,
                degradation,
                spawn_mailbox,
                local_lane_mailbox,
                root_pending_spawns,
                spawn_clock,
                spawn_liveness: Mutex::new(Some(spawn_liveness)),
                blocking_pool,
                deadline_monitor_shutdown: deadline_monitor.shutdown,
                deadline_monitor_thread: deadline_monitor.thread,
                #[cfg(not(target_arch = "wasm32"))]
                resource_sampler: std::sync::OnceLock::new(),
                request_task_counter: std::sync::atomic::AtomicU32::new(1),
                shutdown_completion: Arc::new(RuntimeShutdownCompletion::new()),
                current_thread_driver: std::sync::OnceLock::new(),
                browser_pump: std::sync::OnceLock::new(),
                host_services_kind: host_services.kind(),
                #[cfg(not(target_arch = "wasm32"))]
                native_host_wake,
            },
            workers,
        )
    }

    /// br-asupersync-3lk5n2: returns a fresh request-scoped TaskId
    /// minted from a per-runtime monotonic counter. The ID is still
    /// not in the runtime's task arena (closing that gap requires a
    /// deeper structured-spawn refactor — see the bead notes), but
    /// it is now replay-deterministic within a single runtime
    /// instance: two LabRuntimes in the same process no longer share
    /// a counter, and two replays of the same scenario produce the
    /// same sequence of request-scoped IDs.
    #[inline]
    fn next_request_task_id(&self) -> crate::types::TaskId {
        let index = self
            .request_task_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Use generation 1 as the "request-scoped" marker, matching
        // the bootstrap convention from types/id.rs::next_bootstrap_task_id.
        crate::types::TaskId::from_arena(crate::util::ArenaIndex::new(index, 1))
    }

    /// Creates the blocking pool if configured with non-zero max threads, or
    /// if the admission policy is `Forbidden`, which keeps a pool that admits
    /// nothing so that contexts inherit the decision.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn create_blocking_pool(
        config: &RuntimeConfig,
        queue_policy: BlockingQueuePolicy,
        admission_policy: BlockingAdmissionPolicy,
        thread_stack_size: Option<usize>,
    ) -> Option<crate::runtime::blocking_pool::BlockingPool> {
        if admission_policy == BlockingAdmissionPolicy::Forbidden {
            // A pool needs a ceiling of at least one thread; this one never uses it. Every submission is
            // refused before it is queued, so no thread is ever started.
            let options = crate::runtime::blocking_pool::BlockingPoolOptions {
                thread_name_prefix: format!("{}-blocking", config.thread_name_prefix),
                ..Default::default()
            };
            return Some(
                crate::runtime::blocking_pool::BlockingPool::with_config_and_policies(
                    0,
                    1,
                    options,
                    queue_policy,
                    admission_policy,
                ),
            );
        }
        if config.blocking.max_threads == 0 {
            return None;
        }
        let options = crate::runtime::blocking_pool::BlockingPoolOptions {
            idle_timeout: Duration::from_secs(10),
            thread_name_prefix: format!("{}-blocking", config.thread_name_prefix),
            on_thread_start: config.on_thread_start.clone(),
            on_thread_stop: config.on_thread_stop.clone(),
            affinity_profile: config.blocking.affinity_profile,
            cohort_count: config
                .worker_cohort_map
                .as_ref()
                .map(crate::runtime::config::WorkerCohortMapping::cohort_count),
            ..Default::default()
        };
        Some(
            crate::runtime::blocking_pool::BlockingPool::with_config_policies_and_stack_size(
                config.blocking.min_threads,
                config.blocking.max_threads,
                options,
                queue_policy,
                admission_policy,
                thread_stack_size,
            ),
        )
    }

    fn spawn_local<F>(&self, future: F) -> Result<LocalJoinHandle<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.spawn_local_with_host_authority(future, false)
    }

    fn spawn_local_with_host_authority<F>(
        &self,
        future: F,
        native_host: bool,
    ) -> Result<LocalJoinHandle<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.check_unscoped_spawn_authority()?;
        let spawn_guard = self.spawn_liveness_guard()?;
        // A `!Send` request parks on the calling thread's lane and is only
        // admitted by a worker driving that thread. The browser pump drives
        // the single wasm thread, so any caller there is served; on a native
        // runtime a caller outside this runtime's worker threads or its
        // current-thread `block_on` root would strand the request and its
        // join handle forever, so refuse it the way `Cx::spawn_local` does.
        // NativeLocalHost proves a permanent owner-thread binding before
        // granting between-turn access; it does not fabricate worker TLS or
        // bypass the authority and liveness checks above.
        if !native_host
            && self.browser_pump.get().is_none()
            && (crate::runtime::scheduler::three_lane::current_worker_id().is_none()
                || !crate::runtime::spawn_mailbox::local_spawn_lane_is_owned_by_mailbox(
                    &self.local_lane_mailbox,
                ))
        {
            return Err(SpawnError::LocalSchedulerUnavailable);
        }
        let join_state = Arc::new(Mutex::new(JoinState::new()));
        let task_producer = JoinProducer::new(Arc::clone(&join_state));

        let wrapped = async move {
            let result = CatchUnwind { inner: future }.await;
            let outcome = handle_spawn_outcome(&result);
            task_producer.complete(result);
            outcome
        };

        let provisional = self.next_request_task_id();
        let factory: crate::runtime::spawn_mailbox::LocalSpawnFactoryFn =
            Box::new(move |_cx| Box::pin(wrapped));

        let cancel_producer = JoinProducer::new(Arc::clone(&join_state));
        let error_producer = JoinProducer::new(Arc::clone(&join_state));
        let on_unadmitted_cancel: Option<crate::runtime::spawn_mailbox::LocalUnadmittedCancelFn> =
            Some(Box::new(move |reason| {
                cancel_producer.cancel(reason);
            }));
        let on_admission_error: Option<crate::runtime::spawn_mailbox::LocalAdmissionErrorFn> =
            Some(Box::new(move |error| {
                let mut reason = crate::types::CancelReason::user("spawn admission failed");
                reason.message = Some(error.to_string());
                error_producer.cancel(reason);
            }));

        let pending_reservation = self
            .root_pending_spawns
            .as_ref()
            .map(|counter| counter.reserve());

        let request = crate::runtime::spawn_mailbox::LocalSpawnRequest {
            task_id: provisional,
            region: self.root_region,
            budget: Budget::new(),
            factory,
            on_unadmitted_cancel,
            on_admission_error,
            pending_reservation,
            admitted_slot: None,
        };

        crate::runtime::spawn_mailbox::enqueue_local_spawn_for_mailbox(
            request,
            &self.local_lane_mailbox,
        );

        if let Some(pump) = self.browser_pump.get() {
            pump.schedule_pump();
        } else {
            self.scheduler.notify_spawn_enqueued();
        }

        drop(spawn_guard);
        Ok(LocalJoinHandle::new(join_state))
    }

    /// Admits `future` to the root region. Resource pressure policies apply only to a
    /// `refusable` task, one whose caller gets the error.
    fn spawn<F>(&self, future: F, refusable: bool) -> Result<JoinHandle<F::Output>, SpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.check_unscoped_spawn_authority()?;
        let spawn_guard = self.spawn_liveness_guard()?;
        if refusable && self.degradation.refuses_root_task() {
            return Err(SpawnError::RegionAtCapacity {
                region: self.root_region,
                limit: 0,
                live: 0,
            });
        }
        // Mailbox admission mode (br-asupersync-dx-core-api-v2-u1z5hn.1.3):
        // reserve the root region's pending-spawn credit, then enqueue the
        // erased request without touching the RuntimeState lock. Scheduler
        // workers admit at dispatch time; cancel-before-admission resolves
        // the join handle through the inline JoinCancelLease (backed directly
        // by the existing `Arc<Mutex<JoinState<T>>>`, avoiding an extra Box).
        if let Some(mailbox) = &self.spawn_mailbox {
            let join_state = Arc::new(Mutex::new(JoinState::with_producers(2)));
            let task_producer = JoinProducer::from_reserved(Arc::clone(&join_state));
            let cancel_lease =
                crate::runtime::spawn_mailbox::JoinCancelLease::new(Arc::clone(&join_state)
                    as Arc<dyn crate::runtime::spawn_mailbox::JoinCancelTarget>);
            let wrapped = async move {
                let result = CatchUnwind { inner: future }.await;
                let outcome = handle_spawn_outcome(&result);
                task_producer.complete(result);
                outcome
            };
            let reservation = self
                .root_pending_spawns
                .as_ref()
                .map(|counter| counter.reserve());
            let provisional = mailbox.allocate_task_id();
            let mut request = crate::runtime::spawn_mailbox::SpawnRequest::new_join_task(
                provisional,
                self.root_region,
                Budget::new(),
                crate::runtime::stored_task::StoredTask::new_with_id(wrapped, provisional),
                cancel_lease,
            );
            if let Some(reservation) = reservation {
                request = request.with_pending_reservation(reservation);
            }
            let now = self
                .spawn_clock
                .as_ref()
                .map_or(crate::types::Time::ZERO, TimerDriverHandle::now);
            mailbox.enqueue(request, now);
            self.scheduler.notify_spawn_enqueued();
            drop(spawn_guard);
            return Ok(JoinHandle::new(join_state));
        }

        let join_state = Arc::new(Mutex::new(JoinState::with_producers(1)));
        let task_producer = JoinProducer::from_reserved(Arc::clone(&join_state));
        let wrapped = async move {
            // Ensure panics in the spawned task don't take down a worker thread. If the join
            // handle is awaited, we re-raise the original panic payload on the awaiter. The
            // task record still gets the Panicked outcome (metrics, capture, region close).
            let result = CatchUnwind { inner: future }.await;
            let outcome = handle_spawn_outcome(&result);
            task_producer.complete(result);
            outcome
        };

        let dispatch_table = self.scheduler.dispatch_task_table();
        let (task_id, spawn_effects) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // E1.2 subsystem 3d (E1.1 row B09): the legacy fallback mints
            // into the table the scheduler dispatches against. Lock order is
            // unified state (B) then dispatch table (A); scope exit releases
            // A before B.
            let mut target = dispatch_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |tt| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );
            // Store `wrapped` itself so the record keeps its outcome. The
            // state-task wrapper would record Ok for the panic `wrapped`
            // already caught; its TaskHandle here was always discarded.
            let system_cx = crate::runtime::RuntimeState::unread_caller_cx();
            let (task_id, _cx, spawn_effects) = guard.create_task_record_in(
                system_cx,
                self.root_region,
                Budget::new(),
                false,
                &mut target,
                &crate::runtime::state::AdmissionRegionTarget::Embedded,
            )?;
            guard.store_spawned_task_in(
                &mut target,
                task_id,
                crate::runtime::StoredTask::new_with_id(wrapped, task_id),
            );
            (task_id, spawn_effects)
        };

        self.scheduler.inject_ready(task_id, Budget::new().priority);
        drop(spawn_guard);
        spawn_effects.dispatch();

        Ok(JoinHandle::new(join_state))
    }

    /// Spawn a task with a [`Cx`](crate::cx::Cx) passed to the factory closure.
    ///
    /// The Cx is created in the root region and linked to its cancellation
    /// tree. Explicit root drain publishes shutdown cancellation; ordinary
    /// runtime drop alone does not perform cooperative cleanup.
    fn spawn_with_cx<F, Fut>(&self, f: F) -> Result<(), SpawnError>
    where
        F: FnOnce(crate::cx::Cx) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        use crate::runtime::StoredTask;
        use crate::types::Outcome;

        self.check_unscoped_spawn_authority()?;
        let spawn_guard = self.spawn_liveness_guard()?;
        let dispatch_table = self.scheduler.dispatch_task_table();
        let (task_id, spawn_effects) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // E1.2 subsystem 3d (E1.1 row B10): mint and store into the table
            // the scheduler dispatches against. Lock order is unified state
            // (B) then dispatch table (A); A is released before B below.
            let mut target = dispatch_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |tt| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );

            let system_cx = crate::runtime::RuntimeState::unread_caller_cx();
            let (task_id, cx, spawn_effects) = guard.create_task_record_in(
                system_cx,
                self.root_region,
                Budget::new(),
                false,
                &mut target,
                &crate::runtime::state::AdmissionRegionTarget::Embedded,
            )?;

            let wrapped = async move {
                // Both factory construction and future polling are inside the
                // task-panic boundary. The factory therefore cannot orphan the
                // already-published TaskRecord or unwind a state lock.
                match (CatchUnwind {
                    inner: async move { f(cx).await },
                })
                .await
                {
                    Ok(()) => Outcome::Ok(()),
                    Err(payload) => {
                        let message = crate::cx::scope::payload_to_string(&payload);
                        std::mem::forget(payload);
                        Outcome::Panicked(crate::types::PanicPayload::new(message))
                    }
                }
            };

            guard.store_spawned_task_in(
                &mut target,
                task_id,
                StoredTask::new_with_id(wrapped, task_id),
            );
            drop(target);
            drop(guard);

            (task_id, spawn_effects)
        };

        self.scheduler.inject_ready(task_id, Budget::new().priority);
        drop(spawn_guard);
        spawn_effects.dispatch();

        Ok(())
    }

    /// Returns a handle to the blocking pool, if configured.
    fn blocking_handle(&self) -> Option<crate::runtime::blocking_pool::BlockingPoolHandle> {
        let _spawn_guard = self.spawn_liveness_guard().ok()?;
        self.blocking_pool
            .as_ref()
            .map(crate::runtime::blocking_pool::BlockingPool::handle)
    }

    fn finish_teardown_off_worker(teardown: impl FnOnce() + Send + 'static) {
        #[cfg(feature = "native-runtime")]
        {
            Self::finish_teardown_with_spawner(teardown, |job| {
                std::thread::Builder::new()
                    .name("asupersync-worker-teardown".into())
                    .spawn(job)
                    .map(|_| ())
            });
        }
        #[cfg(not(feature = "native-runtime"))]
        {
            teardown();
        }
    }

    #[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
    fn finish_teardown_with_spawner(
        teardown: impl FnOnce() + Send + 'static,
        mut spawn: impl FnMut(Box<dyn FnOnce() + Send + 'static>) -> io::Result<()>,
    ) {
        // A refused spawn drops its closure on this worker. Keep ownership of
        // the joins and state outside that closure so refusal cannot detach
        // workers, drop their state, or re-enter teardown on the current worker.
        let retained = Arc::new(Mutex::new(Some(teardown)));
        loop {
            let reaper_retained = Arc::clone(&retained);
            let job = Box::new(move || {
                let teardown = reaper_retained.lock().take();
                if let Some(teardown) = teardown {
                    teardown();
                }
            });
            if spawn(job).is_ok() {
                return;
            }
            // Ordinary drop has no timeout. Under thread-resource exhaustion,
            // retain teardown ownership and wait for capacity; do not report a
            // completed teardown or silently discard a worker's join handle.
            std::thread::park_timeout(Duration::from_millis(1));
        }
    }
}

impl Drop for RuntimeInner {
    fn drop(&mut self) {
        let spawn_liveness = self.close_spawn_admission();
        let gateway_mailbox = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state
                .spawn_gateway()
                .map(|gateway| Arc::clone(gateway.mailbox()))
        };

        // A producer that upgraded the liveness token before drop began is
        // entitled to finish publishing while workers can still admit the
        // request. Waiting only after scheduler shutdown and worker joins
        // leaves a race where the producer publishes into a stopped runtime;
        // mailbox mode can clean that request up later, but the legacy direct
        // path has already stored and scheduled a task. Close admission first,
        // then let every admitted publication reach its scheduling boundary
        // before stopping any consumer.
        if let Some(liveness) = spawn_liveness.as_ref() {
            Self::wait_for_spawn_publishers(Some(liveness));
        }

        // Signal consumers before transferring their join handles. In the
        // worker-owned case the current poll or blocking closure must return
        // before it can join.
        let deadline_monitor_shutdown = self.deadline_monitor_shutdown.take();
        if let Some(driver) = &self.io_service {
            driver.revoke_runtime_service();
        }
        self.scheduler.shutdown();
        if let Some(driver) = self.current_thread_driver.get() {
            driver.shutdown();
        }
        self.notify_revoked_io();
        // Native host turns and browser pumps can retain local admissions
        // between turns. Cancel this runtime's owner-thread requests before
        // destroying its mailbox, leaving other runtimes' lanes intact.
        crate::runtime::spawn_mailbox::cancel_local_spawns_for_mailbox(&self.local_lane_mailbox);
        if let Some(pump) = self.browser_pump.get() {
            // Browser hosts have no worker exit loop to retire parked futures.
            pump.retire_stopped_worker();
            crate::runtime::local::retire_local_store(self.scheduler.local_store_key());
        } else {
            crate::runtime::local::publish_retired_local_store_key(
                self.scheduler.local_store_key(),
            );
        }
        let handles = std::mem::take(self.worker_threads.get_mut());
        let current_thread = std::thread::current().id();
        let on_worker = handles
            .iter()
            .any(|handle| handle.thread().id() == current_thread)
            || self
                .blocking_pool
                .as_ref()
                .is_some_and(crate::runtime::blocking_pool::BlockingPool::is_current_worker);
        let deadline_monitor = self.deadline_monitor_thread.take();
        #[cfg(not(target_arch = "wasm32"))]
        let resource_sampler = self.resource_sampler.take();
        let blocking_pool = self.blocking_pool.take();
        if let Some(pool) = &blocking_pool {
            pool.close_admission();
        }
        // Workers retain their scheduler handles. Also retain the runtime's
        // unified and sharded state until every worker has exited and pending
        // mailbox publications have been resolved, including during unwind.
        let state = Arc::clone(&self.state);
        let sharded_state = self.sharded_state.clone();
        let teardown = move || {
            // Dropping the sampler stops and joins its thread.
            #[cfg(not(target_arch = "wasm32"))]
            drop(resource_sampler);
            let blocking_pool =
                blocking_pool.inspect(crate::runtime::blocking_pool::BlockingPool::shutdown);
            for handle in handles {
                let _ = handle.join();
            }
            retire_stopped_tasks(&state, sharded_state.as_ref(), gateway_mailbox.as_deref());
            // Worker and stopped-task completion effects have now published.
            // Keep the monitor alive until this point so its final drain can
            // process every accepted completion without racing new producers.
            if let Some(shutdown) = deadline_monitor_shutdown {
                let _ = shutdown.send(());
            }
            if let Some(thread) = deadline_monitor {
                let _ = thread.join();
            }
            drop(sharded_state);
            drop(state);
            drop(blocking_pool); // Joined last: its jobs may wait on retired values.
        };
        if on_worker {
            Self::finish_teardown_off_worker(teardown);
        } else {
            teardown();
        }
    }
}

/// Retires manually consumed prepared task storage outside runtime locks.
pub(crate) fn retire_prepared_cleanup_batch(
    state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
) {
    let mut batch = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take_prepared_cleanup_retirements();
    // Neither runtime nor queue/table locks are held during foreign Drop.
    // Each item retains its outstanding credit through destructor completion.
    for retirement in batch.drain(..) {
        drop(retirement);
    }
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .recycle_prepared_cleanup_retirement_storage(&mut batch);
}

/// Retires tasks, finalizers and pending spawns after workers have exited.
fn retire_stopped_tasks(
    state: &Arc<crate::sync::ContendedMutex<RuntimeState>>,
    sharded_state: Option<&Arc<crate::runtime::ShardedState>>,
    gateway_mailbox: Option<&crate::runtime::spawn_mailbox::SpawnMailbox>,
) {
    // Diagnostics and retained contexts can keep state alive after the
    // runtime dies. Explicitly detach stopped task ownership, then let
    // TaskTable retire futures/records and release join barriers outside
    // every runtime and shard lock. Keep the tables owned through mailbox
    // denial dispatch, including if that dispatch unwinds.
    let retired_tasks = {
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let unified = std::mem::take(&mut state.tasks);
        let sharded = sharded_state.map(|sharded| {
            let mut tasks = sharded
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *tasks)
        });
        (unified, sharded)
    };
    // Finalizers admitted into regions that never closed can no longer
    // run. A retained value that holds this state (a registration, a
    // Cx) forms a cycle nothing else breaks, so take them out under
    // the lock and drop them outside it (asupersync-bi2462.147.11).
    let retired_finalizers = {
        let state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut finalizers: Vec<_> = state
            .regions
            .iter()
            .flat_map(|(_, region)| region.take_finalizers_for_teardown())
            .collect();
        if let Some(sharded) = sharded_state {
            let regions = sharded
                .regions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            finalizers.extend(
                regions
                    .iter()
                    .flat_map(|(_, region)| region.take_finalizers_for_teardown()),
            );
        }
        finalizers
    };
    if let Some(mailbox) = gateway_mailbox {
        mailbox.retire_region_commands();
        let mut cancelled = Vec::new();
        while mailbox.dequeue_handle_cancels_into(64, &mut cancelled) > 0 {
            for request in cancelled.drain(..) {
                if let Some(slot) = request.admitted_slot {
                    slot.abandon_unpublished_spawn_effects();
                }
            }
        }
        while let Some(request) = mailbox.dequeue() {
            request
                .into_parts()
                .resolve_failed(SpawnError::RuntimeUnavailable);
        }
    }
    drop(retired_tasks);
    let retired_prepared = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take_stopped_prepared_cleanup();
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(retired_prepared)) {
        std::mem::forget(payload);
    }
    retire_prepared_cleanup_batch(state);
    for finalizer in retired_finalizers {
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(finalizer)))
        {
            // Retained values can have arbitrary destructors; one
            // failure cannot strand the rest (as for queued commands).
            std::mem::forget(payload);
        }
    }
    // Diagnostics may retain RuntimeState after teardown. No queued or
    // scheduled finalizer remains owned by the stopped runtime; reflect that
    // retirement without claiming that abandoned cleanup ran successfully.
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retire_stopped_finalizer_debt();
}

struct JoinState<T> {
    result: Option<std::thread::Result<T>>,
    cancel_reason: Option<crate::types::CancelReason>,
    waker: Option<Waker>,
    producers: usize,
}

impl<T> JoinState<T> {
    fn new() -> Self {
        Self::with_producers(0)
    }

    fn with_producers(producers: usize) -> Self {
        Self {
            result: None,
            cancel_reason: None,
            waker: None,
            producers,
        }
    }

    fn is_terminal(&self) -> bool {
        self.result.is_some() || self.cancel_reason.is_some()
    }
}

impl<T: Send + 'static> crate::runtime::spawn_mailbox::JoinCancelTarget for Mutex<JoinState<T>> {
    fn cancel_unadmitted(&self, reason: crate::types::CancelReason) {
        let waker = {
            let mut guard = lock_state(self);
            let published = guard.result.is_none() && guard.cancel_reason.is_none();
            if published {
                let legacy_payload = format!("spawn cancelled before admission: {reason}");
                guard.cancel_reason = Some(reason);
                guard.result = Some(Err(Box::new(legacy_payload)));
            }
            debug_assert!(guard.producers > 0, "join producer count underflow");
            guard.producers = guard
                .producers
                .checked_sub(1)
                .expect("runtime join producer count underflow");
            if published { guard.waker.take() } else { None }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn release_producer_lease(&self) {
        let waker = {
            let mut guard = lock_state(self);
            debug_assert!(guard.producers > 0, "join producer count underflow");
            guard.producers = guard
                .producers
                .checked_sub(1)
                .expect("runtime join producer count underflow");
            if guard.producers == 0 && guard.result.is_none() && guard.cancel_reason.is_none() {
                guard.cancel_reason = Some(crate::types::CancelReason::shutdown());
                guard.waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

fn lock_state<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock()
}

/// Makes `waiter` the task that `state` wakes, and releases the lock.
///
/// Cloning and dropping a waker run user code, which may need this very state:
/// a waker can own the last handle of the runtime, and dropping that cancels
/// the joined task (asupersync-bi2462.281). So `false` means that the lock was
/// given up for the clone, and the caller has to look at the state again.
fn park_joiner<T>(
    mut state: MutexGuard<'_, JoinState<T>>,
    incoming: &mut Option<Waker>,
    waiter: &Waker,
) -> bool {
    if state
        .waker
        .as_ref()
        .is_some_and(|stored| stored.will_wake(waiter))
    {
        return true;
    }
    let Some(waker) = incoming.take() else {
        drop(state);
        *incoming = Some(waiter.clone());
        return false;
    };
    let displaced = state.waker.replace(waker);
    drop(state);
    drop(displaced);
    true
}

#[cfg(test)]
fn complete_task<T>(state: &Arc<Mutex<JoinState<T>>>, output: std::thread::Result<T>) {
    let waker = {
        let mut guard = lock_state(state);
        guard.result = Some(output);
        guard.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Failure-aware join handle returned by [`RuntimeHandle::spawn_checked`].
///
/// Unlike the legacy [`JoinHandle`], task cancellation and task panic are
/// ordinary typed results. This surface is additive so v0.4.3 callers that
/// await `RuntimeHandle::spawn` continue to compile and retain their established
/// panic-propagating behavior.
#[must_use = "checked join handles must be awaited to observe task failure"]
pub struct CheckedJoinHandle<T> {
    inner: JoinHandle<T>,
}

impl<T> CheckedJoinHandle<T> {
    fn new(inner: JoinHandle<T>) -> Self {
        Self { inner }
    }

    /// Returns true if the task has reached a terminal result.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }
}

impl<T> Future for CheckedJoinHandle<T> {
    type Output = Result<T, crate::runtime::JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut self.get_mut().inner;
        if this.completed {
            return Poll::Ready(Err(crate::runtime::JoinError::PolledAfterCompletion));
        }
        let mut incoming = None;
        loop {
            let mut guard = lock_state(&this.state);
            if let Some(reason) = guard.cancel_reason.take() {
                this.completed = true;
                return Poll::Ready(Err(crate::runtime::JoinError::Cancelled(reason)));
            }
            match guard.result.take() {
                None => {
                    if Arc::strong_count(&this.state) == 1 {
                        this.completed = true;
                        return Poll::Ready(Err(crate::runtime::JoinError::Cancelled(
                            crate::types::CancelReason::shutdown(),
                        )));
                    }
                    if park_joiner(guard, &mut incoming, cx.waker()) {
                        return Poll::Pending;
                    }
                }
                Some(Ok(output)) => {
                    this.completed = true;
                    return Poll::Ready(Ok(output));
                }
                Some(Err(payload)) => {
                    this.completed = true;
                    let message = crate::cx::scope::payload_to_string(&payload);
                    // A caught panic payload may itself have a panicking destructor.
                    // Match the existing task-panic transport and retain only its
                    // stable string representation at this boundary.
                    std::mem::forget(payload);
                    return Poll::Ready(Err(crate::runtime::JoinError::Panicked(
                        crate::types::PanicPayload::new(message),
                    )));
                }
            }
        }
    }
}

impl RuntimeHandle {
    /// Spawn a task whose join future reports cancellation and panic as typed
    /// [`JoinError`](crate::runtime::JoinError) values.
    ///
    /// This is the failure-aware counterpart to [`spawn`](Self::spawn). The
    /// legacy method remains unchanged for v0.4.x compatibility: awaiting its
    /// [`JoinHandle`] still returns `T` and resumes task panics. New code that
    /// needs to supervise runtime shutdown should prefer this method.
    ///
    /// # Panics
    ///
    /// Panics if the runtime is no longer available or if the root region
    /// rejects admission. Use [`RuntimeHandle::try_spawn_checked`] to handle
    /// those admission failures explicitly.
    pub fn spawn_checked<F>(&self, future: F) -> CheckedJoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        CheckedJoinHandle::new(self.spawn(future))
    }

    /// Spawn a task with typed join errors, returning runtime-availability or
    /// admission errors instead of panicking.
    pub fn try_spawn_checked<F>(
        &self,
        future: F,
    ) -> Result<CheckedJoinHandle<F::Output>, SpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.try_spawn(future).map(CheckedJoinHandle::new)
    }

    /// Create a request-scoped [`Cx`](crate::cx::Cx) backed by this runtime.
    ///
    /// This is the handle-scoped counterpart to
    /// [`Runtime::request_cx_with_budget`]. It carries the same runtime-owned
    /// drivers, tracing, logical clock, entropy source, and spawn gateway, so
    /// holders of a cloned `RuntimeHandle` can begin an operation with explicit
    /// authority without spawning a helper task merely to mint a context.
    ///
    /// # Panics
    ///
    /// Panics if this is a weak handle and the runtime has already been
    /// dropped. Use [`RuntimeHandle::try_request_cx_with_budget`] when runtime
    /// teardown can race with context creation.
    #[must_use]
    pub fn request_cx_with_budget(&self, budget: Budget) -> crate::cx::Cx {
        self.try_request_cx_with_budget(budget)
            .expect("runtime unavailable while creating request context")
    }

    /// Try to create a request-scoped [`Cx`](crate::cx::Cx) backed by this
    /// runtime.
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] when a weak handle outlives
    /// its runtime. Otherwise this is semantically identical to
    /// [`Runtime::request_cx_with_budget`].
    pub fn try_request_cx_with_budget(&self, budget: Budget) -> Result<crate::cx::Cx, SpawnError> {
        let inner = self.try_inner()?;
        Ok(build_request_cx_from_inner(&inner, budget))
    }
}

/// Executor-side completion lease for a runtime-handle task.
///
/// Mailbox admission owns a second lease through its cancellation callback.
/// Dropping the stored future before invoking that callback therefore cannot
/// transiently publish a generic shutdown result ahead of the specific
/// admission-cancellation reason. Once the final live producer disappears
/// without a terminal value, the join is completed as shutdown and its waker
/// is dispatched.
struct JoinProducer<T> {
    state: Arc<Mutex<JoinState<T>>>,
    active: bool,
}

impl<T> JoinProducer<T> {
    fn from_reserved(state: Arc<Mutex<JoinState<T>>>) -> Self {
        Self {
            state,
            active: true,
        }
    }

    #[allow(dead_code)]
    fn new(state: Arc<Mutex<JoinState<T>>>) -> Self {
        {
            let mut guard = lock_state(&state);
            guard.producers = guard
                .producers
                .checked_add(1)
                .expect("runtime join producer count overflow");
        }
        Self {
            state,
            active: true,
        }
    }

    fn complete(mut self, output: std::thread::Result<T>) {
        let waker = {
            let state = Arc::clone(&self.state);
            let mut guard = lock_state(&state);
            let published = guard.result.is_none() && guard.cancel_reason.is_none();
            if published {
                guard.result = Some(output);
            }
            self.release_locked(&mut guard);
            if published { guard.waker.take() } else { None }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn cancel(mut self, reason: crate::types::CancelReason) {
        let waker = {
            let state = Arc::clone(&self.state);
            let mut guard = lock_state(&state);
            let published = guard.result.is_none() && guard.cancel_reason.is_none();
            if published {
                let legacy_payload = format!("spawn cancelled before admission: {reason}");
                guard.cancel_reason = Some(reason);
                guard.result = Some(Err(Box::new(legacy_payload)));
            }
            self.release_locked(&mut guard);
            if published { guard.waker.take() } else { None }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn release_locked(&mut self, guard: &mut JoinState<T>) {
        debug_assert!(self.active, "join producer released twice");
        debug_assert!(guard.producers > 0, "join producer count underflow");
        self.active = false;
        guard.producers = guard
            .producers
            .checked_sub(1)
            .expect("runtime join producer count underflow");
    }
}

impl<T> Drop for JoinProducer<T> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let waker = {
            let state = Arc::clone(&self.state);
            let mut guard = lock_state(&state);
            self.release_locked(&mut guard);
            if guard.producers == 0 && guard.result.is_none() && guard.cancel_reason.is_none() {
                guard.cancel_reason = Some(crate::types::CancelReason::shutdown());
                guard.waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct ThreadWaker {
    thread: std::thread::Thread,
    woken: std::sync::atomic::AtomicBool,
}

use std::task::Wake;
impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, std::sync::atomic::Ordering::Release);
        self.thread.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, std::sync::atomic::Ordering::Release);
        self.thread.unpark();
    }
}

fn current_timer_driver_for_block_on() -> Option<TimerDriverHandle> {
    crate::cx::Cx::current().and_then(|cx| cx.timer_driver())
}

/// Fires the timers that are due on the ambient timer driver.
///
/// Returns whether any timer fired. Each fired timer runs its own `Waker`,
/// and that waker makes its owner runnable: a task waker enqueues the task
/// and wakes a worker (the owning worker plus the reactor for a local task),
/// and a `block_on` root's waker unparks the caller. The caller therefore
/// broadcasts nothing itself. A `wake_all()` here used to unpark every worker
/// and the I/O driver each time this thread fired a batch of timers
/// (frankenterm#135).
fn process_current_block_on_timers() -> bool {
    current_timer_driver_for_block_on().is_some_and(|timer| timer.process_timers() > 0)
}

fn next_block_on_timer_park_duration(timer: &TimerDriverHandle) -> Option<Duration> {
    let deadline = timer.next_deadline()?;
    let now = timer.now();
    if deadline <= now {
        Some(Duration::ZERO)
    } else {
        Some(Duration::from_nanos(deadline.duration_since(now)))
    }
}

const BLOCK_ON_RUNTIME_RECHECK_INTERVAL: Duration = Duration::from_millis(1);

/// `block_on` moves a larger root future to the heap (br-asupersync-am6j93).
const LARGE_ROOT_FUTURE: usize = 2 * 1024;

/// Closed regions and completed races a native runtime keeps in its
/// oracle-hydration histories (see `RuntimeState::bound_oracle_histories`).
const NATIVE_ORACLE_HISTORY_LIMIT: usize = 1024;

fn current_runtime_has_live_tasks() -> bool {
    let caller = crate::cx::Cx::current();
    let has_other_live_tasks = |tasks: &crate::runtime::TaskTable| {
        let caller_is_live = caller.as_ref().is_some_and(|cx| {
            tasks.task(cx.task_id()).is_some_and(|record| {
                !record.state.is_terminal()
                    && record
                        .cx_inner
                        .as_ref()
                        .is_some_and(|inner| Arc::ptr_eq(inner, &cx.inner))
            })
        });
        // A registered caller cannot create a new timer while it is parked.
        // Counting its own record would turn every otherwise-idle block_on
        // into a 1 ms poll loop and hide missing cancellation wakeups.
        tasks.live_task_count() > usize::from(caller_is_live)
    };
    Runtime::current_handle()
        .and_then(|handle| handle.try_inner().ok())
        .is_some_and(|inner| {
            let embedded_live = {
                let state = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                has_other_live_tasks(&state.tasks)
            };
            if embedded_live {
                return true;
            }
            // E1.2 subsystem 3d (E1.1 row B12): a dispatch-table runtime's
            // live tasks reside in the external shard-A table (sequential
            // B then A; the state lock is released above).
            inner.scheduler.dispatch_task_table().is_some_and(|table| {
                has_other_live_tasks(
                    &table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            })
        })
}

/// Cancellation wakeup for a registered `block_on` caller.
///
/// A worker installs a cancellation waker for every task it polls; this thread
/// is the caller's only executor, so it registers its own. Otherwise root
/// cancellation cannot unpark a caller that waits on a primitive with no
/// cancellation waker of its own (an mpsc receive, a semaphore acquire), and a
/// root drain waits out its full timeout (asupersync-h64i97).
pub(super) struct CallerCancelWake {
    cx: crate::cx::Cx,
    token: crate::cx::CancelWakerToken,
}

impl CallerCancelWake {
    pub(super) fn new(cx: &crate::cx::Cx, waker: &Waker) -> Self {
        let registration = Self {
            cx: cx.clone(),
            token: cx.refresh_cancel_waker(None, waker),
        };
        // Registered tasks arm their deadline at admission. Request adapters
        // and admission-refused roots have no such boundary: arm their actual
        // execution context after installing the wake that can unpark it.
        // The helper preserves the cleanup-task exemption and is idempotent.
        cx.arm_budget_deadline();
        registration
    }
}

impl Drop for CallerCancelWake {
    fn drop(&mut self) {
        self.cx.clear_cancel_waker(self.token);
    }
}

fn run_future_with_budget<F: Future>(
    future: F,
    poll_budget: u32,
    root_cx: Option<&crate::cx::Cx>,
) -> F::Output {
    let thread = std::thread::current();
    let thread_waker = Arc::new(ThreadWaker {
        thread,
        woken: std::sync::atomic::AtomicBool::new(false),
    });
    let waker = Waker::from(Arc::clone(&thread_waker));
    let _cancel_wake = root_cx.map(|cx| CallerCancelWake::new(cx, &waker));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    let mut polls = 0u32;
    let budget = poll_budget.max(1);
    let mut consecutive_budget_exhaustions: u32 = 0;

    loop {
        let _ = process_current_block_on_timers();
        // Clear the woken flag BEFORE polling. This tracks if the future
        // wakes itself during the poll or immediately after.
        thread_waker
            .woken
            .store(false, std::sync::atomic::Ordering::Relaxed);

        if let Some(root_cx) = root_cx {
            root_cx.consume_root_poll();
        }

        let polled = future.as_mut().poll(&mut cx);
        if let Some(root_cx) = root_cx {
            root_cx.flush_root_cancel_wakes();
        }
        match polled {
            Poll::Ready(output) => return output,
            Poll::Pending => {
                if thread_waker
                    .woken
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    // The future was woken without parking. This indicates a spin.
                    polls = polls.saturating_add(1);
                    if polls >= budget {
                        // Budget exhausted: the future keeps returning Pending despite
                        // immediate wakeups. Use exponential backoff sleep to prevent a
                        // tight spin loop.
                        consecutive_budget_exhaustions =
                            consecutive_budget_exhaustions.saturating_add(1);
                        let backoff_ms = match consecutive_budget_exhaustions {
                            1 => 1,
                            2 => 5,
                            _ => 25,
                        };
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        polls = 0;
                    }
                } else {
                    // Not woken. We can safely park. The task is yielding to the OS,
                    // so it is NOT in a tight spin loop. We must reset the spin counters
                    // to prevent penalizing long-lived futures that genuinely wait.
                    polls = 0;
                    consecutive_budget_exhaustions = 0;

                    if process_current_block_on_timers()
                        || thread_waker
                            .woken
                            .load(std::sync::atomic::Ordering::Acquire)
                    {
                        continue;
                    }

                    if let Some(timer) = current_timer_driver_for_block_on() {
                        match next_block_on_timer_park_duration(&timer) {
                            Some(duration) => {
                                if !duration.is_zero() {
                                    std::thread::park_timeout(duration);
                                }
                            }
                            None if current_runtime_has_live_tasks() => {
                                std::thread::park_timeout(BLOCK_ON_RUNTIME_RECHECK_INTERVAL);
                            }
                            None => std::thread::park(),
                        }
                    } else {
                        std::thread::park();
                    }
                }
            }
        }
    }
}

fn build_request_cx_from_inner(inner: &Arc<dyn ErasedRuntime>, budget: Budget) -> crate::cx::Cx {
    // br-asupersync-3lk5n2: was `TaskId::new_ephemeral()`, which
    // drew from a process-global counter and randomised the
    // request-scoped TaskId across replays + across sibling
    // runtimes in the same process. The per-runtime counter
    // restores intra-runtime determinism. The task is still not
    // registered in `state.tasks` — that's a deeper refactor — but
    // the determinism breach is closed.
    let task = inner.next_request_task_id();
    let (
        observability,
        io_driver,
        timer_driver,
        blocking_pool,
        logical_clock,
        entropy,
        trace,
        loser_drain_history,
        spawn_gateway,
        pending_spawns,
        task_pressure,
    ) = {
        let guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let timer_driver = guard.timer_driver_handle();
        let logical_clock = guard
            .logical_clock_mode()
            .build_handle(timer_driver.clone());
        (
            guard.observability_for_task(inner.root_region, task),
            guard.io_driver_handle(),
            timer_driver,
            guard.blocking_pool_handle(),
            logical_clock,
            guard.entropy_source().fork(task),
            guard.trace_handle(),
            guard.loser_drain_history_handle(),
            guard.spawn_gateway(),
            guard
                .region(inner.root_region)
                .map(crate::record::RegionRecord::pending_spawn_handle),
            guard.task_pressure(),
        )
    };

    // br-asupersync-zc5865: the gateway + root-region pending-spawn counter
    // must ride this Cx, or `Cx::spawn`/`Cx::spawn_in` inside `block_on`
    // (the `#[asupersync::main]` body) fail with `RuntimeUnavailable` while
    // the runtime's workers sit idle. Spawned children are admitted through
    // the mailbox into `root_region` as ordinary registered tasks; only this
    // request-scoped parent stays unregistered.
    let request_cx = crate::cx::Cx::new_with_drivers(
        inner.root_region,
        task,
        budget,
        observability,
        io_driver,
        None,
        timer_driver,
        Some(entropy),
    )
    .with_blocking_pool_handle(blocking_pool)
    .with_logical_clock(logical_clock)
    .with_spawn_gateway(spawn_gateway)
    .with_pending_spawn_counter(pending_spawns);
    #[cfg(any(not(feature = "slim-runtime-profile"), feature = "service-protocols"))]
    let request_cx = request_cx.with_request_runtime(RequestRuntime::new(inner));
    // While resource sampling runs, the block_on body sees its pressure too.
    let request_cx = match task_pressure {
        Some(pressure) => request_cx.with_pressure(pressure),
        None => request_cx,
    };
    request_cx.set_trace_buffer(trace);
    request_cx.set_loser_drain_history_handle(loser_drain_history);
    request_cx
}

#[cfg(test)]
#[allow(unsafe_code)]
#[path = "builder_inline_tests.rs"]
mod tests;

#[cfg(all(test, any(unix, windows), not(target_arch = "wasm32")))]
#[path = "builder/background_io_tests.rs"]
mod background_io_tests;

// Opt-in obligation leak monitoring (br-asupersync-bi2462.150.2). This block
// follows the test module so that the unsafe-boundary ledger's line locators
// in this file stay where they are.
impl Runtime {
    /// Enables an obligation leak monitor for this runtime: a
    /// [`crate::obligation::eprocess::LeakMonitor::change_detector`] over
    /// `horizon` resolved obligations. The probability of a false alarm
    /// within them is at most `alpha`. Choose `horizon` to cover the whole
    /// monitored period, for example `10^9`: the detection delay grows only
    /// with its logarithm, while a short horizon makes a latched false alarm
    /// on a busy runtime likely.
    ///
    /// Every obligation the runtime commits or aborts after this call feeds
    /// the monitor its age at resolution, exactly once, and a leaked
    /// obligation raises the alarm at once. The alarm latches. Calibrate
    /// `expected_lifetime_ns` from profiled obligation durations or the
    /// containing budget's deadline; see [`crate::obligation::eprocess`]. An
    /// obligation held indefinitely is not observed until it resolves.
    /// Monitoring is off by default, and a runtime without a monitor pays one
    /// branch per resolved obligation. A second call replaces the monitor and
    /// its evidence.
    ///
    /// # Panics
    /// If `config` or `horizon` is invalid (see
    /// [`crate::obligation::eprocess::LeakMonitor::change_detector`]). They are
    /// checked before the runtime state is locked.
    pub fn enable_obligation_leak_monitor(
        &self,
        config: crate::obligation::eprocess::MonitorConfig,
        horizon: u64,
    ) {
        let _validated = crate::obligation::eprocess::LeakMonitor::change_detector(config, horizon);
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .enable_obligation_leak_monitor(config, horizon);
    }

    /// The obligation leak monitor's current snapshot, or `None` when
    /// [`Self::enable_obligation_leak_monitor`] has not been called.
    #[must_use]
    pub fn obligation_leak_monitor_snapshot(
        &self,
    ) -> Option<crate::obligation::eprocess::MonitorSnapshot> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .obligation_leak_monitor_snapshot()
    }

    /// Enables online consistency checks between obligation admission credits,
    /// arena records, ticket bindings, and region accounting.
    ///
    /// Checks run after mailbox drains and before region reclamation. A fault
    /// latches in [`Self::obligation_conservation_report`]; a pending arena
    /// record prevents close even if the region's cached counters claim zero.
    /// Queued checked Reserve/Handoff projections explicitly defer equality.
    /// An arena lifetime ledger also counts reservations, terminal outcomes and
    /// cross-region transfers after enablement, retaining totals when resolved
    /// records are reaped. Existing pending records form an explicit baseline.
    /// Queued posts remain outside its coverage. The default calls return a
    /// permit before the runtime decides about its reservation; one refused
    /// then, at a region's obligation limit or while the region closes, is
    /// counted in the report's `untracked`. Inspection scans live regions and
    /// retained records. It is disabled by default and adds no producer-side
    /// credit registry.
    /// Calling this again preserves the first detected fault.
    pub fn enable_obligation_conservation_checks(&self) {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .enable_obligation_conservation_checks();
    }

    /// The latest inspection's coverage and first latched fault, or `None`
    /// when online obligation projection checks have not been enabled.
    #[must_use]
    pub fn obligation_conservation_report(
        &self,
    ) -> Option<crate::runtime::obligation_conservation::ObligationConservationReport> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .obligation_conservation_report()
    }

    /// Returns native deadline-monitor delivery counters, or `None` when the
    /// monitor is disabled or its host thread could not start.
    ///
    /// The bounded queue never backpressures tasks. Check `dropped_completions`
    /// before interpreting adaptive history or deadline metrics as complete.
    /// Callback panics are counted and contained independently so one observer
    /// cannot terminate monitoring or discard the rest of an accepted batch.
    #[must_use]
    pub fn deadline_monitor_stats(
        &self,
    ) -> Option<crate::runtime::deadline_monitor::DeadlineMonitorStats> {
        let queue = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline_completions();
        queue.map(|queue| queue.stats())
    }
}

#[cfg(test)]
#[path = "builder_mailbox_observer_tests.rs"]
mod mailbox_observer_tests;

#[cfg(test)]
#[path = "builder_close_wake_tests.rs"]
mod close_wake_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "builder_root_budget_tests.rs"]
mod root_budget_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "builder_request_deadline_tests.rs"]
mod request_deadline_tests;

#[cfg(all(test, not(target_arch = "wasm32"), feature = "full-runtime"))]
#[path = "builder_spawn_authorization_tests.rs"]
mod spawn_authorization_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "builder_app_authority_tests.rs"]
mod app_authority_tests;
