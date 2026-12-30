//! Asupersync: Spec-first, cancel-correct, capability-secure async runtime for Rust.
//!
//! # Overview
//!
//! Asupersync is an async runtime built on the principle that correctness should be
//! structural, not conventional. Every task is owned by a region that closes to
//! quiescence. Cancellation is a first-class protocol, not a silent drop. Effects
//! require explicit capabilities.
//!
//! # Core Guarantees
//!
//! - **No orphan tasks**: Every spawned task is owned by a region; region close waits for all children
//! - **Cancel-correctness**: Cancellation is request → drain → finalize, never silent data loss
//! - **Bounded cleanup**: Cleanup budgets are sufficient conditions, not hopes
//! - **No silent drops**: Two-phase effects (reserve/commit) prevent data loss
//! - **Deterministic testing**: Lab runtime with virtual time and deterministic scheduling
//! - **Capability security**: All effects flow through explicit `Cx`; no ambient authority
//!
//! # Module Structure
//!
//! - [`types`]: Core types (identifiers, outcomes, budgets, policies)
//! - [`record`]: Internal records for tasks, regions, obligations
//! - [`trace`](mod@trace): Tracing infrastructure for deterministic replay
//! - [`agent_swarm`]: Agent coordination and handoff mechanisms
//! - [`atp`]: ATP data movement layer primitives
//! - [`runtime`]: Scheduler and runtime state
//! - [`cx`]: Capability context and scope API
//! - [`combinator`]: Join, race, timeout combinators
//! - [`lab`]: Deterministic lab runtime for testing
//! - [`util`]: Internal utilities (deterministic RNG, arenas)
//! - [`error`](mod@error): Error types
//! - [`channel`]: Two-phase channel primitives (MPSC, etc.)
//! - [`encoding`]: RaptorQ encoding pipeline
//! - [`observability`]: Structured logging, metrics, and diagnostic context
//! - [`security`]: Symbol authentication and security primitives
//! - [`time`]: Sleep and timeout primitives for time-based operations
//! - [`io`]: Async I/O traits and adapters
//! - [`net`]: Async networking primitives (Phase 0: synchronous wrappers)
//! - [`bytes`]: Zero-copy buffer types (Bytes, BytesMut, Buf, BufMut)
//! - [`tracing_compat`]: Optional tracing integration (requires `tracing-integration` feature)
//! - [`plan`]: Plan DAG IR for join/race/timeout rewrites
//!
//! # API Stability
//!
//! Asupersync is currently in the 0.x series. Unless explicitly noted in
//! `docs/api_audit.md`, public items should be treated as **unstable** and
//! subject to change. Core types like [`Cx`], [`Outcome`], and [`Budget`] are
//! intended to stabilize first.

// Default to deny for unsafe code - specific modules (like epoll reactor) can use #[allow(unsafe_code)]
// when they need to interface with FFI or low-level system APIs
#![cfg_attr(
    all(feature = "nightly-outcome-try", asupersync_try_trait),
    feature(try_trait_v2)
)]
#![cfg_attr(
    all(feature = "nightly-outcome-try", asupersync_try_trait),
    feature(try_trait_v2_residual)
)]
#![deny(unsafe_code)]
// missing_docs, clippy::pedantic, clippy::nursery, and the large set of
// targeted `allow` overrides live in `[lints.rust]` / `[lints.clippy]` in
// Cargo.toml so they propagate to integration tests and benches (crate-level
// inner attributes don't reach `tests/*.rs`).
// Phase 0 complete: dead code denied to prevent regressions.
// Downgraded on Windows and reduced feature profiles (`not(feature = "full-runtime")`),
// where platform- or optional-subsystem-gated callers of internal helpers are absent.
#![cfg_attr(
    all(not(target_family = "windows"), feature = "full-runtime"),
    deny(dead_code)
)]
#![cfg_attr(target_family = "windows", warn(dead_code))]
#![cfg_attr(not(feature = "full-runtime"), allow(dead_code))]
// Proving `Send` for a spawned deep chain of `async fn`s walks one solver
// frame per link; past the default depth of 128 rustc raises the
// future-incompatible `recursion_depth_exceeding_limit` lint (an error under
// `-D warnings`). Deep futures go through `util::erase_send`, so a crate that
// spawns an HTTP server, a gRPC call or a PostgreSQL connection needs no such
// attribute (br-asupersync-bi2462.317). Measure that with a build: the lint
// also fires where a generic function is instantiated, and `cargo check` never
// gets there. A task around
// `ServerRequestRegion::run_with_protocol_drain` does: its handler need not be
// `Send`, so its type cannot be erased. This crate needs the attribute too.
// Without it, on 2026-12-28, rustc named the connect in `src/grpc/client.rs`
// (br-asupersync-37eut3). It names one place per crate, so there may be more
// behind that one. Erase them the same way before removing this.
#![recursion_limit = "256"]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::module_inception)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::duration_suboptimal_units)]
#![allow(unknown_lints)]
#![allow(clippy::unused_async_trait_impl)]
// Pedantic/nursery/WIP lints that should be silenced are configured via
// [lints.clippy] in Cargo.toml, which propagates to integration tests and
// benches too. Crate-level attributes don't reach `tests/*.rs` since each
// integration test is its own crate root.
#![cfg_attr(test, allow(clippy::large_stack_arrays))]
// Test harness builds a large test table in one frame.
#![cfg_attr(test, allow(clippy::large_unopt_stack_frames))]
// Unit tests box what they poll by hand, which keeps the frame of the test small.
#![cfg_attr(test, allow(clippy::unnecessary_box_pin))]
#![cfg_attr(feature = "simd-intrinsics", feature(portable_simd))]

#[cfg_attr(test, allow(unused_extern_crates))]
#[cfg(test)]
extern crate self as asupersync;

#[cfg(all(
    target_arch = "wasm32",
    not(any(
        feature = "wasm-browser-dev",
        feature = "wasm-browser-prod",
        feature = "wasm-browser-deterministic",
        feature = "wasm-browser-minimal",
    ))
))]
compile_error!(
    "wasm32 builds require exactly one canonical profile feature: `wasm-browser-dev`, \
     `wasm-browser-prod`, `wasm-browser-deterministic`, or `wasm-browser-minimal`."
);

#[cfg(all(
    target_arch = "wasm32",
    any(
        all(feature = "wasm-browser-dev", feature = "wasm-browser-prod"),
        all(feature = "wasm-browser-dev", feature = "wasm-browser-deterministic"),
        all(feature = "wasm-browser-dev", feature = "wasm-browser-minimal"),
        all(feature = "wasm-browser-prod", feature = "wasm-browser-deterministic"),
        all(feature = "wasm-browser-prod", feature = "wasm-browser-minimal"),
        all(
            feature = "wasm-browser-deterministic",
            feature = "wasm-browser-minimal"
        ),
    )
))]
compile_error!("wasm32 builds must select exactly one canonical browser profile feature.");

#[cfg(all(target_arch = "wasm32", feature = "native-runtime"))]
compile_error!("feature `native-runtime` is forbidden on wasm32 browser builds.");

#[cfg(all(
    target_arch = "wasm32",
    feature = "wasm-browser-minimal",
    feature = "browser-io"
))]
compile_error!("feature `browser-io` is forbidden with `wasm-browser-minimal`.");

#[cfg(all(
    target_arch = "wasm32",
    feature = "wasm-browser-minimal",
    feature = "browser-trace"
))]
compile_error!("feature `browser-trace` is forbidden with `wasm-browser-minimal`.");

#[cfg(all(target_arch = "wasm32", feature = "cli"))]
compile_error!(
    "feature `cli` is unsupported on wasm32 (requires native filesystem/process surfaces)."
);

#[cfg(all(target_arch = "wasm32", feature = "io-uring"))]
compile_error!("feature `io-uring` is unsupported on wasm32.");

#[cfg(all(target_arch = "wasm32", feature = "tls"))]
compile_error!("feature `tls` is unsupported on wasm32 browser preview builds.");

#[cfg(all(target_arch = "wasm32", feature = "tls-native-roots"))]
compile_error!("feature `tls-native-roots` is unsupported on wasm32.");

#[cfg(all(target_arch = "wasm32", feature = "tls-webpki-roots"))]
compile_error!("feature `tls-webpki-roots` is unsupported on wasm32.");

#[cfg(all(target_arch = "wasm32", feature = "sqlite"))]
compile_error!("feature `sqlite` is unsupported on wasm32 browser preview builds.");

#[cfg(all(target_arch = "wasm32", feature = "postgres"))]
compile_error!("feature `postgres` is unsupported on wasm32 browser preview builds.");

#[cfg(all(target_arch = "wasm32", feature = "mysql"))]
compile_error!("feature `mysql` is unsupported on wasm32 browser preview builds.");

#[cfg(all(target_arch = "wasm32", feature = "kafka"))]
compile_error!("feature `kafka` is unsupported on wasm32 browser preview builds.");

// ── Portable modules (no platform assumptions) ──────────────────────────
#[cfg(feature = "full-runtime")]
pub mod actor;
#[cfg(feature = "full-runtime")]
pub mod adapter_certification;
#[cfg(feature = "full-runtime")]
pub mod agent_swarm;
#[cfg(feature = "full-runtime")]
pub mod app;
#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub mod atp;
#[cfg(feature = "full-runtime")]
pub mod audit;
pub mod bytes;
pub mod cancel;
pub mod channel;
#[cfg(feature = "full-runtime")]
pub mod codec;
pub mod combinator;
#[cfg(feature = "full-runtime")]
pub mod config;
#[cfg(feature = "full-runtime")]
pub mod conformance;
#[cfg(feature = "full-runtime")]
pub use conformance::traceability;
pub mod console;
pub mod cx;
#[cfg(feature = "full-runtime")]
pub mod decoding;
#[cfg(feature = "desktop-runtime-profile")]
#[path = "runtime/desktop_profile.rs"]
pub mod desktop_profile;
#[cfg(feature = "desktop-runtime-profile")]
#[path = "runtime/desktop_samples.rs"]
pub mod desktop_samples;
#[cfg(feature = "full-runtime")]
pub mod distributed;
#[cfg(feature = "full-runtime")]
pub mod encoding;
pub mod epoch;
pub mod error;
#[cfg(feature = "full-runtime")]
pub mod evidence;
#[cfg(feature = "full-runtime")]
pub mod evidence_sink;
#[cfg(feature = "full-runtime")]
pub mod gen_server;
#[cfg(all(
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
pub mod http;
pub mod io;
#[cfg(feature = "full-runtime")]
pub mod lab;
#[cfg(feature = "full-runtime")]
pub mod link;
#[cfg(feature = "full-runtime")]
pub mod migration;
pub mod monitor;
#[cfg(any(target_arch = "wasm32", feature = "native-runtime"))]
pub mod net;
pub mod obligation;
pub mod observability;
#[cfg(feature = "full-runtime")]
pub mod plan;
pub mod prelude;
pub mod raptorq;
pub mod record;
#[cfg(feature = "full-runtime")]
pub mod remote;
/// Async future utilities.
///
/// Re-exports the runtime's cooperative [`yield_now`](fn@crate::runtime::yield_now)
/// so `crate::future::yield_now()` resolves the way callers reach for it by
/// analogy with `std::future`. Additive convenience; the canonical
/// `crate::runtime::yield_now` remains valid.
/// br-asupersync-server-stack-hardening-eeexl1.10.
pub mod future {
    pub use crate::runtime::yield_now;
}
pub mod runtime;
#[cfg(feature = "full-runtime")]
pub mod security;
#[cfg(feature = "full-runtime")]
pub mod service;
#[cfg(feature = "full-runtime")]
pub mod session;
#[cfg(feature = "full-runtime")]
pub mod spork;
pub mod stream;
#[cfg(feature = "full-runtime")]
pub mod supervision;
pub mod sync;
pub mod time;
pub mod trace;
pub mod tracing_compat;
#[cfg(feature = "full-runtime")]
pub mod transport;
pub mod types;
pub mod util;
#[cfg(all(
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
pub mod web;

#[cfg(all(test, feature = "full-runtime"))]
#[path = "../tests/conformance/task_inspector_wire.rs"]
mod task_inspector_wire_conformance;

// ── Feature-gated modules ───────────────────────────────────────────────
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "zstd")]
pub mod compression;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
pub mod database;
#[cfg(feature = "full-runtime")]
pub mod tls;

// ── Platform-specific modules (excluded from wasm32 browser builds) ─────
// These modules depend on native OS surfaces (libc, nix, epoll, signal-hook,
// socket2) that are unavailable on wasm32-unknown-unknown. Browser adapters
// for the portable modules above are provided via platform trait seams
// (see docs/wasm_platform_trait_seams.md).
#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub mod fs;
#[cfg(not(target_arch = "wasm32"))]
#[cfg(all(
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
pub mod grpc;
#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub mod messaging;
// Retain the established API for existing native feature selections, including
// bare no-default-features consumers. Only the explicit slim profile opts out;
// selecting `process` restores the complete module in that profile too.
#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "native-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "process")
))]
pub mod process;
#[cfg(not(target_arch = "wasm32"))]
#[cfg(all(
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
pub mod server;
#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub mod signal;

// ── Test-only modules ───────────────────────────────────────────────────
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod actor_genserver_monitor_evidence_link_process_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod atp_timing_security_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod bytes_io_time_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod cancel_cx_runtime_channel_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod channel_ordering_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod cli_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod combinator_family_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod cx_obligation_trace_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod cx_scheduler_remote_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod database_grpc_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod database_pool_transaction_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod database_primitives_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod deterministic_state_golden_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod distributed_obligation_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod distributed_primitives_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod distributed_security_codec_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod distributed_service_messaging_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod error_message_golden_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod fs_config_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod fs_protocol_conformance_tests;
#[cfg(all(
    test,
    any(
        feature = "legacy-internal-test-harnesses",
        feature = "serialization-golden-harnesses"
    )
))]
pub mod golden_artifacts_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod grpc_protocol_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod http_grpc_protocol_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod io_bytes_time_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod lab_determinism_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod lab_trace_observability_security_metamorphic_tests;
#[cfg(all(
    test,
    any(
        feature = "legacy-internal-test-harnesses",
        feature = "serialization-golden-harnesses"
    )
))]
pub mod messaging_primitives_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod messaging_scheduler_deep_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod net_cli_audit_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod net_http_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod obligation_choreography_record_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod obligation_combinator_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod obligation_leak_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod plan_trace_metamorphic_tests;
#[cfg(all(
    test,
    any(
        feature = "legacy-internal-test-harnesses",
        feature = "serialization-golden-harnesses"
    )
))]
pub mod protocol_serialization_golden_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod public_api_golden_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod raptorq_deep_dive_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod raptorq_rfc6330_conformance_tests;
#[cfg(feature = "channel-mpsc-select-e2e")]
pub mod real_channel_mpsc_combinator_select_integration_e2e_tests;
#[cfg(all(test, feature = "cross-subsystem-recovery-e2e"))]
pub mod real_cross_subsystem_recovery_e2e_tests;
#[cfg(all(test, feature = "real-service-e2e"))]
pub mod real_e2e_hardening_consolidation;
#[cfg(all(test, feature = "h3-websocket-e2e"))]
pub mod real_http_h3_server_websocket_upgrade_e2e_tests;
#[cfg(feature = "obligation-cleanup-e2e")]
pub mod real_obligation_leak_check_e2e_tests;
#[cfg(all(test, feature = "raptorq-roundtrip-e2e"))]
pub mod real_raptorq_roundtrip_deterministic_seed_integration_e2e_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod runtime_state_machine_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod scheduler_priority_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod server_session_evidence_epoch_spork_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod service_layer_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod supervision_genserver_actor_io_fs_metamorphic_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod sync_primitives_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod sync_scheduler_metamorphic_tests;
#[cfg(any(test, feature = "test-internals"))]
pub mod test_logging;
#[cfg(any(test, feature = "test-internals"))]
pub mod test_ndjson;
#[cfg(any(test, feature = "test-internals"))]
pub mod test_utils;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod timer_wheel_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod tls_test_helpers_comprehensive_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod trace_causality_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod web_protocol_conformance_tests;
#[cfg(all(test, feature = "legacy-internal-test-harnesses"))]
pub mod web_tls_codec_raptorq_metamorphic_tests;

// Re-exports for convenient access to core types
#[cfg(feature = "full-runtime")]
pub use config::{
    AdaptiveConfig, BackoffConfig, ConfigError, ConfigLoader, EncodingConfig,
    PathSelectionStrategy, RaptorQConfig, ResourceConfig, RuntimeProfile, SecurityConfig,
    TimeoutConfig, TransportConfig,
};
pub use cx::{Cx, Scope};
#[cfg(feature = "full-governance")]
pub use cx::kernel_bridge::{
    ChildGrantSpec, UnifiedCapView, UnifiedCx, asupersync_budget_to_kernel_conservative,
    asupersync_budget_to_kernel_exact, kernel_budget_to_asupersync, region_id_to_kernel,
    task_id_to_kernel, tighten_asupersync_budget_from_kernel,
};
#[cfg(feature = "full-runtime")]
pub use decoding::{
    DecodingConfig, DecodingError, DecodingPipeline, DecodingProgress, RejectReason,
    SymbolAcceptResult,
};
#[cfg(feature = "full-runtime")]
pub use encoding::{EncodedSymbol, EncodingError, EncodingPipeline, EncodingStats};
pub use epoch::{
    BarrierResult, BarrierTrigger, Epoch, EpochBarrier, EpochBulkheadError,
    EpochCircuitBreakerError, EpochClock, EpochConfig, EpochContext, EpochError, EpochId,
    EpochJoin2, EpochPolicy, EpochRace2, EpochScoped, EpochSelect, EpochSource, EpochState,
    EpochTransitionBehavior, SymbolValidityWindow, bulkhead_call_in_epoch,
    bulkhead_call_weighted_in_epoch, circuit_breaker_call_in_epoch, epoch_join2, epoch_race2,
    epoch_select,
};
pub use error::{
    AcquireError, BackoffHint, Error, ErrorCategory, ErrorKind, Recoverability, RecoveryAction,
    RecvError, Result, ResultExt, SendError,
};
#[cfg(feature = "full-runtime")]
pub use lab::{LabConfig, LabRuntime};
#[cfg(feature = "full-runtime")]
pub use remote::{
    CancelRequest, CompensationResult, ComputationName,
    DEFAULT_REMOTE_SERVICE_IDEMPOTENCY_RETENTION, DEFAULT_REMOTE_SERVICE_MAX_FRAME_BYTES,
    DEFAULT_REMOTE_SERVICE_MAX_IDEMPOTENCY_RECORDS_PER_PEER, DedupDecision, IdempotencyKey,
    IdempotencyRecord, IdempotencyRequestFingerprint, IdempotencyStore, Lease, LeaseError,
    LeaseRenewal, LeaseState, NodeId, Phase0RemoteFailure, Phase0RetryPolicy,
    Phase0SimulationConfig, RemoteCap, RemoteComputationDispatchError, RemoteComputationFuture,
    RemoteComputationInvocation, RemoteComputationRegistry, RemoteComputationServiceError,
    RemoteError, RemoteHandle, RemoteMessage, RemoteOutcome, RemotePeerAdmissionError,
    RemotePeerAdmissionPolicy, RemotePeerHello, RemotePeerSession, RemoteProtocolVersion,
    RemoteRuntime, RemoteServiceRejectionCode, RemoteServiceWireLimits, RemoteServiceWireOutcome,
    RemoteServiceWireRequest, RemoteServiceWireResponse, RemoteTaskId, ResultDelivery, Saga,
    SagaState, SagaStepError, SpawnAck, SpawnAckStatus, SpawnRejectReason, SpawnRequest,
    spawn_remote,
};
#[cfg(all(feature = "full-runtime", feature = "tls", not(target_arch = "wasm32")))]
pub use remote::{
    DEFAULT_NATIVE_REMOTE_DISCOVERY_MAX_CONSECUTIVE_FAILURES,
    DEFAULT_NATIVE_REMOTE_DISCOVERY_POLL_INTERVAL, DEFAULT_NATIVE_REMOTE_DISCOVERY_RETRY_BACKOFF,
    DEFAULT_NATIVE_REMOTE_MAX_IN_FLIGHT, NativeRemoteDiscoveryBuildError,
    NativeRemoteDiscoveryConfig, NativeRemoteDiscoveryDriver, NativeRemoteDiscoveryError,
    NativeRemoteDiscoveryReport, NativeRemoteRoute, NativeRemoteRuntime,
    NativeRemoteRuntimeBuildError, NativeRemoteRuntimeConfig, RemoteComputationClient,
    RemoteComputationClientConfig, RemoteComputationClientError, RemoteComputationListenerError,
    RemoteComputationService, RemoteComputationServiceConfig, RemoteComputationServiceHandle,
    RemoteComputationServiceReport,
};
#[cfg(all(feature = "full-runtime", feature = "remote-service", unix))]
pub use remote::{
    REMOTE_SERVICE_CONFIG_SCHEMA_VERSION, REMOTE_SERVICE_PROTOCOL_LABEL,
    RemoteComputationServiceBootstrap, RemoteComputationServiceBootstrapError,
    RemoteComputationServiceIdentity, RemoteComputationServiceListenScope,
};
#[cfg(all(feature = "full-runtime", feature = "tls"))]
pub use remote::{
    RemoteComputationSession, RemoteComputationSessionStart, RemoteServiceSessionCommand,
    RemoteServiceSessionError, RemoteServiceSessionEvent, call_tls_computation_once,
    serve_tls_computation_once,
};
pub use types::{
    Budget, CancelKind, CancelReason, CapabilityBudget, CapabilityBudgetDimension,
    CapabilityBudgetRefusal, CapabilityBudgetRequirements, ObligationId, Outcome, OutcomeError,
    PanicPayload, Policy, RegionId, RemainingBudget, Severity, SystemPressure, TaskId, Time,
    join_outcomes,
};
#[cfg(feature = "full-runtime")]
pub use types::{
    DeserializationError, Deserializer, NextjsBootstrapPhase, NextjsIntegrationSnapshot,
    NextjsNavigationType, NextjsRenderEnvironment, ProgressiveLoadSlot, ProgressiveLoadSnapshot,
    ReactProviderConfig, ReactProviderPhase, ReactProviderState, SerdeCodec, SerializationError,
    SerializationFormat, Serializer, SuspenseBoundaryState, SuspenseDiagnosticEvent,
    SuspenseTaskConfig, SuspenseTaskSnapshot, TYPED_SYMBOL_HEADER_LEN, TYPED_SYMBOL_MAGIC,
    TYPED_SYMBOL_VERSION, TransitionTaskState, TypeDescriptor, TypeMismatchError, TypeRegistry,
    TypedDecoder, TypedEncoder, TypedSymbol, WASM_ABI_MAJOR_VERSION, WASM_ABI_MINOR_VERSION,
    WASM_ABI_SIGNATURE_FINGERPRINT_V1, WASM_ABI_SIGNATURES_V1, WasmAbiBoundaryEvent,
    WasmAbiCancellation, WasmAbiChangeClass, WasmAbiCompatibilityDecision, WasmAbiErrorCode,
    WasmAbiFailure, WasmAbiOutcomeEnvelope, WasmAbiPayloadShape, WasmAbiRecoverability,
    WasmAbiSignature, WasmAbiSymbol, WasmAbiValue, WasmAbiVersion, WasmAbiVersionBump,
    WasmAbortInteropSnapshot, WasmAbortInteropUpdate, WasmAbortPropagationMode, WasmBoundaryState,
    WasmBoundaryTransitionError, WasmExportDispatcher, WasmHandleKind, WasmHandleRef,
    WasmOutcomeExt, WasmTaskCancelRequest, WasmTaskSpawnBuilder, apply_abort_signal_event,
    apply_runtime_cancel_phase_event, classify_wasm_abi_compatibility,
    is_valid_bootstrap_transition, is_valid_wasm_boundary_transition,
    outcome_to_error_boundary_action, outcome_to_suspense_state, outcome_to_transition_state,
    required_wasm_abi_bump, validate_wasm_boundary_transition, wasm_abi_signature_fingerprint,
    wasm_boundary_state_for_cancel_phase,
};

// Re-export the supported structured-concurrency proc-macro DSL from the
// crate root when the `proc-macros` feature is enabled. Default builds include
// this feature.
//
// Minimal builds that disable `proc-macros` do not get a functional macro DSL
// fallback: `join!` and `race!` intentionally resolve to compile-error arms,
// while `scope!`, `spawn!`, and `join_all!` are unavailable until `proc-macros`
// is re-enabled.
#[cfg(feature = "proc-macros")]
pub use asupersync_macros::{
    ProtoMessage, ProtoOneof, join, join_all, lab_test, main, race, scope, select, spawn, test,
};

// Proc macro versions available with explicit path when needed
#[cfg(feature = "proc-macros")]
pub mod proc_macros {
    //! Proc-macro structured-concurrency DSL available when `proc-macros` is enabled.
    //!
    //! This module mirrors the supported root re-exports (`scope!`, `spawn!`,
    //! `join!`, `join_all!`, `race!`, `select!`, entry attributes) and also
    //! exposes advanced macros that intentionally remain explicit-path-only,
    //! such as `session_protocol!`. The owned protobuf authoring derives are
    //! also available here and at the crate root.
    pub use asupersync_macros::{
        ProtoMessage, ProtoOneof, join, join_all, lab_test, main, race, scope, select,
        session_protocol, spawn, test,
    };
}

/// The README's Rust samples, compiled by `cargo test --doc` so they cannot drift
/// from the API they show (asupersync-bi2462.142). Blocks that are illustrative
/// only are fenced `ignore` with a stated reason.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

/// The Rust samples of the cancellation testing guide, compiled and run by
/// `cargo test --doc` (asupersync-bi2462.238). Its declarations and fragments
/// that are not programs are fenced `text`.
#[cfg(doctest)]
#[doc = include_str!("../docs/cancellation-testing.md")]
pub struct CancellationTestingGuideDoctests;

/// The testing guides of this repository, whose Rust samples use `test-internals` and
/// dependencies of this package, compiled and run by `cargo test --doc`
/// (asupersync-bi2462.256). The guides for users of the library are compiled outside this
/// package, with the features that they name, by
/// `tests/fixtures/ucr01-host-worker-pump-consumer`.
#[cfg(all(doctest, feature = "test-internals"))]
mod test_internals_guide_doctests {
    #[doc = include_str!("../TESTING.md")]
    pub struct Testing;

    #[doc = include_str!("../TESTING_FOR_AGENTS.md")]
    pub struct TestingForAgents;
}
