//! The Rust samples of the guides, compiled and run the way a reader would use them: by a downstream crate that takes
//! `asupersync` with its default features and nothing else (asupersync-bi2462.256).
//!
//! `cargo test --doc -p asupersync` cannot show that. The repository's dev-dependencies turn `test-internals` on for
//! it, and a sample that needs that feature is green there and does not compile for a reader.
//!
//! A guide that needs a feature stands in the module of its group. Cargo.toml says which features the group has, and
//! this compiles the guides of one group: `cargo test --doc --features tls -- tls::`.
//!
//! Fence a sample that has a `#[test]` or `#[lab_test]` function as `rust,test_harness`. In a plain `rust` fence
//! rustdoc never compiles such a function and still reports the sample as passed.

#![forbid(unsafe_code)]

#[cfg(all(doctest, feature = "databases"))]
pub mod databases;
#[cfg(all(doctest, feature = "metrics"))]
pub mod metrics;
#[cfg(all(doctest, feature = "supervision"))]
pub mod supervision;
#[cfg(all(doctest, feature = "tls", unix))]
pub mod tls;

/// What a reader meets who leaves out the feature that a guide names: the compiler does not know the name. These
/// show that no other feature turns it on here, so a group that lacks a feature is red.
///
/// ```compile_fail,E0432
/// use asupersync::database::mysql;
/// ```
/// ```compile_fail,E0432
/// use asupersync::database::postgres;
/// ```
/// ```compile_fail,E0432
/// use asupersync::database::sqlite;
/// ```
/// ```compile_fail,E0432
/// use asupersync::observability::otel;
/// ```
/// ```compile_fail,E0432
/// use asupersync::cx::worker_readiness;
/// ```
/// ```compile_fail,E0432
/// use asupersync::net::atp::sdk::native_auth;
/// ```
#[cfg(all(
    doctest,
    not(any(
        feature = "databases",
        feature = "metrics",
        feature = "supervision",
        feature = "tls"
    ))
))]
pub struct WithoutTheFeature;

#[cfg(doctest)]
#[doc = include_str!("../../../../README.md")]
pub struct Readme;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/cancellation-testing.md")]
pub struct CancellationTestingGuide;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/macro-dsl.md")]
pub struct MacroGuide;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/replay-debugging.md")]
pub struct ReplayDebuggingGuide;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/tokio_fs_process_signal_migration_playbook.md")]
pub struct ProcessAndSignalPlaybook;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/tokio_fs_process_signal_parity_matrix.md")]
pub struct ProcessAndSignalParityMatrix;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/tokio_io_parity_audit.md")]
pub struct IoAndCodecMigration;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/NETWORK_TWO_PHASE_MIGRATION.md")]
pub struct NetworkTwoPhaseMigration;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/acknowledged_work_queue.md")]
pub struct AcknowledgedWorkQueue;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/atp_scoped_receive.md")]
pub struct AtpScopedReceive;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/bounded_delimited_io.md")]
pub struct BoundedDelimitedIo;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/child_context_races.md")]
pub struct ChildContextRaces;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/crates_io_readme.md")]
pub struct CratesIoReadme;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/deadline-monitoring.md")]
pub struct DeadlineMonitoring;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/dynamic_supervisor_service.md")]
pub struct DynamicSupervisorService;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/encrypted_replay_archives.md")]
pub struct EncryptedReplayArchives;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/error_codes/ASUP-E009.md")]
pub struct AsupE009;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/hedged_requests.md")]
pub struct HedgedRequests;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/multi_stream_io_replay.md")]
pub struct MultiStreamIoReplay;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/native_swim_driver.md")]
pub struct NativeSwimDriver;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/named_supervision.md")]
pub struct NamedSupervision;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/onramp.md")]
pub struct Onramp;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/owned_membership_leases.md")]
pub struct OwnedMembershipLeases;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/owned_remote_execution.md")]
pub struct OwnedRemoteExecution;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/resource_brackets.md")]
pub struct ResourceBrackets;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/resumable_copy_sessions.md")]
pub struct ResumableCopySessions;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/tracked_names.md")]
pub struct TrackedNames;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/CROSS_MODULE_LOCK_ORDERING.md")]
pub struct CrossModuleLockOrdering;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/cancel_protocol_state_machines.md")]
pub struct CancelProtocolStateMachines;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/tokio_quic_h3_api_stabilization.md")]
pub struct QuicAndHttp3Migration;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/ucr19_runtime_raptorq_source_selection.md")]
pub struct RaptorQMigration;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/wasm_quickstart_migration.md")]
pub struct BrowserQuickstart;

#[cfg(doctest)]
#[doc = include_str!("../../../../docs/wasm_rust_browser_lane.md")]
pub struct RustBrowserLane;
