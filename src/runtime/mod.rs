//! Runtime state and scheduling.
//!
//! This module contains the core runtime machinery:
//!
//! - [`config`]: Runtime configuration types
//! - [`builder`]: Runtime builder and handles
//! - [`state`]: Global runtime state (Σ = {regions, tasks, obligations, now})
//! - [`scheduler`]: Three-lane priority scheduler
//! - [`stored_task`]: Type-erased future storage
//! - [`task_handle`]: TaskHandle for awaiting spawned task results
//! - [`waker`]: Waker implementation with deduplication
//! - [`timer`]: Timer heap for deadline management
//! - [`deadline_monitor`]: Deadline monitoring for approaching timeouts
//! - [`reactor`]: I/O reactor abstraction
//! - [`io_driver`]: Reactor driver that dispatches readiness to wakers
//! - [`region_heap`]: Region-owned heap allocator with quiescent reclamation
//! - [`cache`]: Content-addressed artifact cache and zero-copy handoff policy
//! - [`rch_health`]: Deterministic RCH worker health and cache-warm admission
//! - [`pool_sizing`]: Pure queueing-theoretic pool sizing recommendations
//!
//! # Runtime Builder
//!
//! Asupersync configures the runtime with a fluent, move-based builder API.
//! Each builder method consumes `self` and returns an updated builder, enabling
//! ergonomic chaining without borrowing hazards.
//!
//! ## Quick Start
//!
//! A [`RuntimeBuilder`] constructs the [`Runtime`]. Code polled by
//! [`Runtime::block_on`] can recover its runtime-wired context and use the
//! returned [`TaskHandle`] to observe a region-owned child.
//!
//! <!-- core-api-doctest: runtime-builder-task-handle -->
//! ```
//! use asupersync::Cx;
//! use asupersync::runtime::RuntimeBuilder;
//!
//! let runtime = RuntimeBuilder::current_thread()
//!     .build()
//!     .expect("build current-thread runtime");
//! let value = runtime.block_on(async {
//!     let cx = Cx::current().expect("block_on installs a runtime Cx");
//!     let mut task = cx
//!         .spawn(|child_cx| async move {
//!             child_cx.checkpoint().expect("child remains active");
//!             42_u8
//!         })
//!         .expect("runtime Cx has spawn authority");
//!     task.join(&cx).await.expect("task completes")
//! });
//! assert_eq!(value, 42);
//! ```
//!
//! ## Single-Threaded (Deterministic)
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//!
//! let runtime = RuntimeBuilder::current_thread().build()?;
//! runtime.block_on(async { /* deterministic tests */ });
//! ```
//!
//! ## High-Throughput Server
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//!
//! let runtime = RuntimeBuilder::high_throughput()
//!     .global_queue_limit(65_536)
//!     .blocking_threads(4, 64)
//!     .build()?;
//! ```
//!
//! ## Low-Latency Workloads
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//! use std::time::Duration;
//!
//! let runtime = RuntimeBuilder::low_latency()
//!     .poll_budget(16)
//!     .deadline_monitoring(|m| {
//!         m.enabled(true)
//!             .check_interval(Duration::from_millis(5))
//!             .warning_threshold_fraction(0.2)
//!     })
//!     .build()?;
//! ```
//!
//! ## Config File + Environment Overrides
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//!
//! // Requires the `config-file` feature.
//! let runtime = RuntimeBuilder::from_toml("config/runtime.toml")?
//!     .with_env_overrides()?
//!     .build()?;
//! ```
//!
//! # Error Handling
//!
//! ```ignore
//! use asupersync::runtime::RuntimeBuilder;
//!
//! // Requires the `config-file` feature.
//! let result = RuntimeBuilder::from_toml_str("not valid {{{");
//! assert!(result.is_err());
//! ```
//!
//! # Migration Guide (RuntimeConfig → RuntimeBuilder)
//!
//! ```ignore
//! use asupersync::runtime::{Runtime, RuntimeBuilder, RuntimeConfig};
//!
//! // Old style: build a config directly.
//! let mut config = RuntimeConfig::default();
//! config.worker_threads = 4;
//! let runtime = Runtime::with_config(config)?;
//!
//! // New style: builder chain.
//! let runtime = RuntimeBuilder::new()
//!     .worker_threads(4)
//!     .build()?;
//! ```
//!
//! # Configuration Reference (Defaults + Notes)
//!
//! - `worker_threads`: default = available parallelism (min 1). Higher throughput, more CPU use.
//! - `thread_stack_size`: default = 2 MiB. Larger stack increases memory per worker.
//! - `thread_name_prefix`: default = `asupersync-worker`. Improves diagnostics.
//! - `global_queue_limit`: default = 0 (unbounded). Lower values add backpressure.
//! - `steal_batch_size`: default = 16. Larger favors throughput; smaller favors latency.
//! - `blocking_threads(min, max)`: default = 0..512 on demand (0..0 on wasm32). Max is clamped to be >= min.
//! - `enable_parking`: default = true. Disabling reduces wake latency at CPU cost.
//! - `poll_budget`: default = 128. Lower for fairness, higher for throughput.
//! - `root_region_limits`: default = None. Admission limits applied to root region.
//! - `on_thread_start/stop`: lifecycle hooks; keep work minimal to avoid jitter.
//! - `metrics(...)`: default = NoOp. Custom providers add instrumentation overhead.
//! - `deadline_monitoring(...)`: disabled by default; enables warning callbacks.

pub mod blocking_pool;
pub mod builder;
pub mod cache;
pub mod changepoint;
pub mod config;
/// Current-thread `block_on` driver: the calling thread runs the single
/// worker and the root future is a real task (GH#58).
pub(crate) mod current_thread;
pub mod deadline_monitor;
#[cfg(test)]
mod deadline_monitor_metamorphic_tests;
pub mod effects;
pub mod env_config;
pub mod epoch_gc;
pub mod epoch_gc_integration;
pub mod epoch_tracker;
pub mod epoch_tracking;
pub mod io_driver;
pub mod io_op;
/// Proof-carrying decision-plane kernel for runtime controllers.
#[cfg(feature = "full-runtime")]
pub mod kernel;
/// Bounded worker, blocking, stack and queue caps for memory-poor targets (opt-in).
#[cfg(not(target_arch = "wasm32"))]
pub mod legacy_profile;
/// Pure opt-in memory-residency recommendation engine.
pub mod memory_residency;
/// Feature-gated runtime instrumentation counters (timer/sched_yield/park).
pub mod metrics;
pub mod obligation_conservation;
/// Lock-free obligation-post intake (see the module docs).
///
pub mod obligation_mailbox;
pub mod obligation_table;
pub mod panic_isolation;
pub mod pool_sizing;
pub mod rch_health;
pub mod reactor;
#[cfg(feature = "full-runtime")]
pub mod reactor_model;
pub mod region_heap;
#[cfg(test)]
mod region_heap_metamorphic_tests;
pub mod region_table;
#[cfg(test)]
mod region_table_idempotence_demo;
#[cfg(test)]
mod region_table_metamorphic_tests;
pub mod resource_cleanup_verifier;
pub mod resource_monitor;
pub mod scheduler;
pub mod sharded_state;
#[cfg(test)]
pub mod sharded_state_conformance;
#[cfg(feature = "full-runtime")]
pub mod slo_policy;
/// Async wrapper for blocking pool operations.
pub mod spawn_blocking;
/// Lock-free spawn-request intake decoupled from `RuntimeState`.
pub mod spawn_mailbox;
pub mod state;
pub mod state_verifier;
pub mod stored_task;
pub mod task_handle;
pub mod task_local;
pub mod task_table;
pub mod timer;
pub mod waker;
/// Yield points for cooperative multitasking.
pub mod yield_now;

/// Thread-local storage for non-Send local tasks.
///
/// Local tasks are pinned to the worker thread that created them. They are
/// stored in TLS so only that worker can poll them.
pub mod local;

/// Opt-in thread-per-core executor with explicit core placement, thread-local
/// runnable queues, and bounded remote-wake handoffs (FrankenOS UCR-03).
#[cfg(all(not(target_arch = "wasm32"), feature = "native-runtime"))]
pub mod per_core;

pub use crate::record::RegionLimits;
pub use crate::sync::{ContendedMutex, LockMetricsSnapshot};
pub use blocking_pool::{
    BlockingAdmissionPolicy, BlockingFactoryError, BlockingPool, BlockingPoolHandle,
    BlockingPoolOptions, BlockingQueuePolicy, BlockingSpawnError, BlockingSpawnErrorKind,
    BlockingSubmission, BlockingTaskHandle,
};
#[cfg(feature = "full-runtime")]
pub use builder::{
    BrowserHostServices, BrowserRuntime, BrowserRuntimeBuildError, BrowserRuntimeBuilder,
    BrowserRuntimeSelectionResult, BrowserServiceWorkerBrokerSupportDiagnostics,
    BrowserServiceWorkerBrokerSupportReason, BrowserSharedWorkerCoordinatorSupportDiagnostics,
    BrowserSharedWorkerCoordinatorSupportReason, BrowserWorkerFallbackTarget, BrowserWorkerPump,
    CheckedJoinHandle, DeadlineMonitoringBuilder, JoinHandle, LocalJoinHandle,
    NativeThreadHostServices, PumpDrainOutcome, RootDrainOutcome, RootDrainProgress,
    RootDrainReport, Runtime, RuntimeBuilder, RuntimeHandle, RuntimeHostServices,
    RuntimeHostServicesKind, RuntimeWorkerOwnership,
};
#[cfg(not(feature = "full-runtime"))]
pub use builder::{
    BrowserHostServices, BrowserServiceWorkerBrokerSupportDiagnostics,
    BrowserServiceWorkerBrokerSupportReason, BrowserSharedWorkerCoordinatorSupportDiagnostics,
    BrowserSharedWorkerCoordinatorSupportReason, BrowserWorkerFallbackTarget, BrowserWorkerPump,
    CheckedJoinHandle, DeadlineMonitoringBuilder, JoinHandle, LocalJoinHandle,
    NativeThreadHostServices, PumpDrainOutcome, RootDrainOutcome, RootDrainProgress,
    RootDrainReport, Runtime, RuntimeBuilder, RuntimeHandle, RuntimeHostServices,
    RuntimeHostServicesKind, RuntimeWorkerOwnership,
};
#[cfg(not(target_arch = "wasm32"))]
pub use builder::{
    CallerDrivenHostServices, HostSuppliedServiceError, HostSuppliedServiceKind, NativeLocalHost,
    RuntimePumpError, RuntimePumpOutcome, RuntimePumpReport,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "native-runtime"))]
pub use per_core::{
    AffinityOutcome, AffinityPolicy, CoreId, CorePlacement, PerCoreBuildError, PerCoreBuilder,
    PerCoreConfig, PerCoreCx, PerCoreExecutor, PerCoreHandle, PerCoreJoinFuture,
    PerCoreLockTraces, PerCoreObligation, PerCoreShutdownOutcome, PerCoreShutdownReport,
    PerCoreSpawnError, PerCoreTaskHandle, PerCoreWakeOutcome, SpawnLockTrace, WakeLockTrace,
    WorkerPlacementReport, WorkerShutdownReport, available_affinity_cores,
};
pub use cache::{
    ArtifactCache, ArtifactCacheConfig, ArtifactMemoryPressureSnapshot, ArtifactMetadata,
    CacheStatistics, EvictionPolicy,
};
pub use changepoint::{
    ChangeDirection, ChangePointDetection, ChangePointDetectorKind, ChangePointMonitor,
    ChangePointMonitorConfig, ChangePointSeriesConfig, ChangePointSnapshot, CusumConfig,
    CusumDetector, MetricSample, PageHinkleyConfig, PageHinkleyDetector, RuntimeMetricSeries,
    SeriesDetector,
};
pub use config::{BlockingPoolConfig, RuntimeConfig, TraceStorageBudget, TraceStorageProfile};
pub use deadline_monitor::{
    AdaptiveDeadlineConfig, DeadlineMonitor, DeadlineWarning, MonitorConfig, WarningReason,
};
pub use epoch_tracker::{
    EpochConsistencyConfig, EpochConsistencyTracker, EpochConsistencyViolation, ModuleId,
};
pub use io_driver::{IoDriver, IoDriverHandle, IoRegistration};
pub use io_op::IoOp;
pub use memory_residency::{
    MEMORY_RESIDENCY_ACCOUNTING_DEBUG_ENDPOINT,
    MEMORY_RESIDENCY_ACCOUNTING_SNAPSHOT_SCHEMA_VERSION, MEMORY_RESIDENCY_DECISION_SCHEMA_VERSION,
    MEMORY_RESIDENCY_POLICY_SCHEMA_VERSION, MemoryResidencyAccountingSnapshot,
    MemoryResidencyAccountingSource, MemoryResidencyAccountingStatus,
    MemoryResidencyAggregationKind, MemoryResidencyAggregationRow, MemoryResidencyCapacitySnapshot,
    MemoryResidencyDecision, MemoryResidencyLiveTaskAction, MemoryResidencyNoClaimBoundary,
    MemoryResidencyPolicy, MemoryResidencyPolicyInput, MemoryResidencyProfile,
    MemoryResidencyReasonCode, MemoryResidencyRecordPoolCounters, MemoryResidencyTier,
    MemoryResidencyTierAccountingRow, ProofPackWarmthTelemetry,
};
pub use obligation_table::{
    ObligationAbortInfo, ObligationCommitInfo, ObligationLeakInfo, ObligationTable,
};
pub use panic_isolation::{
    CleanupPhase, FinalizerType, MetricsProviderPanicExt, PanicContext, PanicIsolationConfig,
    PanicIsolationResult, PanicIsolator, PanicLocation,
};
pub use pool_sizing::{
    POOL_SIZING_SCALE, PoolSizingAction, PoolSizingBounds, PoolSizingCandidateMetrics,
    PoolSizingControllerState, PoolSizingDecision, PoolSizingEstimator, PoolSizingMode,
    PoolSizingObservation, PoolSizingPolicy, PoolSizingReason, PoolSizingRecommendation,
    PoolSizingTarget, PoolWorkloadEstimate, decide_pool_sizing, pool_sizing_candidate_metrics,
    recommend_pool_size, square_root_staffing_size,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use reactor::IoUringCompletionReactor;
#[cfg(feature = "full-runtime")]
pub use reactor::{
    BrowserReactor, BrowserReactorConfig, CompletionAccountingSnapshot, CompletionBuffer,
    CompletionCancelOutcome, CompletionEvent, CompletionOp, CompletionOpId, CompletionOutcome,
    CompletionPumpWaker, CompletionReactor, CompletionShutdownReport, CompletionSubmitError,
    CompletionSubmitErrorKind, Event, Events, HostCompletionReactor, HostPendingOpKind,
    HostPendingSubmission, Interest, LabReactor, Reactor, Registration, Source, Token,
};
#[cfg(not(feature = "full-runtime"))]
pub use reactor::{
    BrowserReactor, BrowserReactorConfig, CompletionAccountingSnapshot, CompletionBuffer,
    CompletionCancelOutcome, CompletionEvent, CompletionOp, CompletionOpId, CompletionOutcome,
    CompletionPumpWaker, CompletionReactor, CompletionShutdownReport, CompletionSubmitError,
    CompletionSubmitErrorKind, Event, Events, HostCompletionReactor, HostPendingOpKind,
    HostPendingSubmission, Interest, Reactor, Registration, Source, Token,
};
pub use region_heap::{HeapIndex, HeapRef, HeapStats, RegionHeap, global_alloc_count};
pub use region_table::{RegionCreateError, RegionTable};
pub use resource_cleanup_verifier::{
    ResourceCleanupConfig, ResourceCleanupError, ResourceCleanupStats, ResourceCleanupVerifier,
    ResourceId, ResourceRecord, ResourceState, ResourceType,
};
pub use scheduler::Scheduler;
pub use sharded_state::{ShardGuard, ShardedConfig, ShardedObservability, ShardedState};
#[cfg(feature = "full-runtime")]
pub use slo_policy::{
    FourthWaveRuntimeBridgeDecision, SloRuntimePolicyBridge, SloRuntimePolicyBridgeDecision,
    SloRuntimePolicyBridgeRequest, SloRuntimeWorkKind,
};
pub use spawn_blocking::{
    DrainedBlockingSubmitError, spawn_blocking, spawn_blocking_io, try_spawn_blocking,
};
pub use state::{
    ManualFinalizerReceipt, ManualFinalizerReceiptError, RuntimeSnapshot, RuntimeState, SpawnError,
};
pub use state_verifier::{
    ObligationStateTransitions, RegionStateTransitions, StateEntityType, StateTransitionVerifier,
    StateVerifierConfig, StateVerifierStatsSnapshot, StateViolation,
};
pub use stored_task::StoredTask;
pub use task_handle::{JoinError, TaskHandle};
pub use task_table::TaskTable;
pub use yield_now::yield_now;
