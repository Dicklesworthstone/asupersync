//! Capability context and scope API.
//!
//! The [`Cx`] type is the capability token that provides access to runtime effects.
//! The [`Scope`] type provides the API for spawning tasks and creating child regions.
//!
//! All effects in Asupersync flow through explicit capabilities, ensuring
//! no ambient authority exists.
//!
//! # Canonical context and scope usage
//!
//! A runtime entry point supplies the [`Cx`]. Derive a [`Scope`] from that
//! context when an API needs an explicit ownership target, and spawn through
//! the context so every child remains region-owned.
//!
//! <!-- core-api-doctest: cx-scope -->
//! ```
//! use asupersync::{Cx, main};
//!
//! #[main]
//! async fn main(cx: &Cx) {
//!     assert!(!cx.is_cancel_requested());
//!
//!     let scope = cx.scope();
//!     assert_eq!(scope.region_id(), cx.region_id());
//!
//!     let mut child = cx
//!         .spawn(|child_cx| async move {
//!             child_cx.checkpoint().expect("child remains active");
//!             42_u8
//!         })
//!         .expect("the runtime-wired Cx has spawn authority");
//!     assert_eq!(child.join(cx).await.expect("child completes"), 42);
//! }
//! ```
//!
//! A detached context deliberately has no runtime effects. This fail-closed
//! behavior is useful in adapters that must never invent ambient authority:
//!
//! ```
//! use asupersync::{CancelKind, Cx};
//!
//! let cx = Cx::detached_cancel_context();
//! let capabilities = cx.capabilities();
//! assert!(!capabilities.spawn);
//! assert!(!capabilities.time);
//! assert!(!capabilities.io);
//!
//! cx.cancel_with(CancelKind::User, Some("adapter shutdown"));
//! assert!(cx.is_cancel_requested());
//! assert!(cx.checkpoint().is_err());
//! ```
//!
//! # Module Contents
//!
//! - [`Cx`]: The capability context token
//! - [`Scope`]: API for spawning tasks and creating child regions
//! - [`Cancelled`]: An owned wake registration for observing cancellation

pub(crate) mod cancel_observation;
pub mod cancelled;
pub mod cap;
pub mod capacity_ticket;
pub mod child_region;
pub mod cx;
#[cfg(feature = "full-runtime")]
mod dynamic_replacement;
#[cfg(feature = "full-runtime")]
pub mod dynamic_service;
#[cfg(feature = "full-runtime")]
pub mod dynamic_supervisor;
pub mod fiber;
pub(crate) mod io_gate;
#[cfg(feature = "full-governance")]
pub mod kernel_bridge;
#[cfg(feature = "full-runtime")]
pub mod macaroon;
mod owned_join;
pub mod policy_region;
mod registered_region_context;
pub mod registry;
#[cfg(feature = "full-runtime")]
pub mod resource_bracket;
pub mod scope;
pub mod scoped_cpu;
pub mod scoped_first_ok;
#[cfg(feature = "full-runtime")]
pub mod scoped_fs;
pub mod scoped_hedge;
pub mod scoped_join;
pub mod scoped_quorum;
pub mod scoped_race;
pub mod scoped_race_all;
pub mod scoped_retry;
pub mod scoped_timeout;
#[cfg(feature = "full-runtime")]
pub mod supervisor_service;
pub mod tracked_registry;
// Source-only readiness increment: opt in for validation before production use.
#[cfg(all(feature = "full-runtime", feature = "test-internals"))]
pub mod worker_readiness;
pub mod wrappers;

pub use cancelled::Cancelled;
pub use cap::{
    All as AllCaps, CapMask, CapSet, CapSetRuntimeMask, HasIo, HasRandom, HasRemote, HasSpawn,
    HasTime, None as NoCaps, SubsetOf,
};
pub use capacity_ticket::{
    CapacityTicket, CapacityTicketId, CapacityTicketReceipt, CapacityTicketReceiptStatus,
    CapacityTicketRefusal, CapacityTicketRequest, CapacityTicketWorkKind, request_capacity_ticket,
    request_capacity_ticket_from_budget,
};
pub use child_region::{
    ChildRegion, ChildRegionCloseOutcome, ChildRegionCloseReport, ChildRegionCompletion,
    ChildRegionError, ChildRegionOpening, ChildRegionSpec,
};
pub use crate::record::region::{RegionHeapAccess, RegionHeapAllocError, RegionHeapAllocFailure};
pub(crate) use cx::CancelWakerToken;
pub use cx::{
    BudgetStats, CapabilityLayerSnapshot, CapabilitySnapshot, CostBudgetStats, Cx,
    DeadlineBudgetStats, MAX_SPAWN_BATCH_SIZE, PollBudgetStats, SpanGuard, SpawnBatchError,
};
#[cfg(feature = "full-runtime")]
pub use dynamic_replacement::DynamicChildReplacement;
#[cfg(feature = "full-runtime")]
pub use dynamic_service::{
    DynamicControlError, DynamicServiceChildInfo, DynamicServiceChildState, DynamicServiceConfig,
    DynamicServiceExit, DynamicServiceHandle, DynamicSupervisorClient,
};
#[cfg(feature = "full-runtime")]
pub use dynamic_supervisor::{
    DynamicChildCompletion, DynamicChildId, DynamicChildInfo, DynamicChildResult,
    DynamicChildState, DynamicRegionOutcome, DynamicSupervisor, DynamicSupervisorConfig,
    DynamicSupervisorError, DynamicSupervisorReport, DynamicWorkerConfig, SharedRestartConfig,
    SharedRestartStatus,
};
pub use fiber::{FiberHandle, FiberScope, LocalFiberScope};
pub use io_gate::{IoCapabilityDenied, WithAmbient};
#[cfg(feature = "full-runtime")]
pub use macaroon::{
    BindError, CaveatPredicate, MacaroonKeyRing, MacaroonToken, RevocableVerificationError,
    RevocationClocks, RevocationError, RevocationLimits, RevocationSet, VerificationContext,
    VerificationError,
};
pub use policy_region::{
    PolicyRegion, PolicyRegionClose, PolicyRegionReport, PolicyRegionSpawnError,
};
pub use registered_region_context::{RegisterRegionContextError, RegisteredRegionContext};
pub use registry::{
    NameLease, NameLeaseError, NameRegistry, RegistryCap, RegistryEvent, RegistryHandle,
};
pub use scope::Scope;
pub use scoped_cpu::{CpuCx, ScopedCpu, ScopedCpuError};
pub use scoped_first_ok::{
    ScopedFirstOkAttempt, ScopedFirstOkClose, ScopedFirstOkError, ScopedFirstOkReport,
    ScopedFirstOkStop, ScopedFirstOkTask,
};
#[cfg(feature = "full-runtime")]
pub use scoped_fs::{ChargedScopedFsError, ScopedFs, ScopedFsError};
pub use scoped_hedge::{
    ScopedHedgeBranch, ScopedHedgeBranchReport, ScopedHedgeClose, ScopedHedgeError,
    ScopedHedgeReport, ScopedHedgeStop, ScopedHedgeTask,
};
pub use scoped_join::{
    MAX_SCOPED_JOIN_BRANCHES, ScopedJoinAttempt, ScopedJoinBoundedReport, ScopedJoinBoundedStop,
    ScopedJoinBoundedSummary, ScopedJoinClose, ScopedJoinError, ScopedJoinPairReport,
    ScopedJoinReport, ScopedJoinStop, ScopedJoinTask, ScopedJoinVisitReport,
};
pub use scoped_quorum::{
    MAX_SCOPED_QUORUM_BRANCHES, ScopedQuorumAttempt, ScopedQuorumClose, ScopedQuorumError,
    ScopedQuorumReport, ScopedQuorumStop, ScopedQuorumTask,
};
pub use scoped_race::{
    ScopedRaceBranch, ScopedRaceBranchReport, ScopedRaceClose, ScopedRaceError, ScopedRaceReport,
    ScopedRaceStop, ScopedRaceTask,
};
pub use scoped_race_all::{
    MAX_SCOPED_RACE_BRANCHES, ScopedRaceAllError, ScopedRaceAllReport, ScopedRaceAllStop,
};
pub use scoped_retry::{
    ScopedRetryAttempt, ScopedRetryClose, ScopedRetryError, ScopedRetryReport, ScopedRetryStop,
    ScopedRetryTask,
};
pub use scoped_timeout::{
    ScopedTimeoutClose, ScopedTimeoutError, ScopedTimeoutReport, ScopedTimeoutStop,
    ScopedTimeoutTask,
};
pub use tracked_registry::{
    TrackedNameError, TrackedNameLease, TrackedNamePermit, TrackedNameRegistry,
};
pub use wrappers::{
    BackgroundCaps, BackgroundContext, EntropyCaps, GrpcCaps, GrpcContext, PureCaps, WebCaps,
    WebContext, narrow,
};

mod race_factory;
pub use race_factory::RaceFactory;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod scoped_selection_tests;
