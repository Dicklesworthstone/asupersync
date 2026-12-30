//! Remote task execution via named computations.
//!
//! This module provides the API for spawning tasks on remote nodes within
//! Asupersync's distributed structured concurrency model. Key design principles:
//!
//! - **No closure shipping**: Remote execution uses *named computations*, not closures.
//!   The caller specifies a computation name (string) and serialized inputs.
//! - **Explicit capability**: All remote operations require [`RemoteCap`], a capability
//!   token held in [`Cx`]. Without it, remote spawning is impossible.
//! - **Region ownership**: Remote handles are owned by the local region and participate
//!   in region close/quiescence. Cancellation propagates to remote nodes.
//! - **Lease-based liveness**: Remote tasks maintain liveness via leases. If a lease
//!   expires, the local region can escalate (cancel, restart, or fail).
//!
//! # Supported Contract
//!
//! This module is the authoritative remote execution contract for Track F. It
//! defines:
//!
//! - the transport-agnostic protocol payloads and envelopes
//! - the origin/remote state machines for spawn/ack/cancel/result/lease flows
//! - the capability, region-ownership, and idempotency rules for remote work
//! - the deterministic no-runtime fallback used when no [`RemoteRuntime`] is attached
//!
//! Outbound lifecycle integration remains injected through [`RemoteRuntime`] /
//! [`RemoteTransport`], so deterministic lab harnesses and real transports share
//! the same protocol rules. With the `tls` feature, this module also exposes a
//! bounded one-shot service adapter for executing one authenticated named
//! computation over an already-established TLS stream. Native TLS builds also
//! expose a structured TCP listener that owns accepted connections through a
//! child region and drains them explicitly. Protocol V2 listeners additionally
//! reserve idempotency keys per authenticated peer and replay retained terminal
//! outcomes before a retry can execute again. Protocol V3 retains that scoped
//! idempotency and owns cancellation plus renewable leases on the same mTLS
//! connection. The native client bounds connect, handshake, exchange, and
//! backoff, retries only failures proven to precede request delivery, and fails
//! closed on every ambiguous delivery because the listener's retained state is
//! process-local. V1/V2 computations remain one-request/one-response; V3 owns a
//! child region until handler completion, expiry, explicit cancellation, or
//! transport loss has drained to quiescence. Native TLS builds also expose
//! `NativeRemoteRuntime` (feature `tls`), which maps the synchronous [`RemoteRuntime`] trait
//! onto runtime-owned V3/V4 session tasks without blocking the caller or detaching
//! network work from runtime shutdown.
//! V4 preserves the V3 lifecycle while transporting remaining deadline duration
//! instead of an origin-process monotonic timestamp. Native publication deducts
//! queue, connection, and retry time and keeps the origin deadline active.

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use crate::channel::mpsc;
use crate::channel::oneshot;
#[cfg(feature = "tls")]
use crate::codec::{Framed, LengthDelimitedCodec};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use crate::combinator::JoinSet;
use crate::cx::Cx;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use crate::cx::{ChildRegionError, ChildRegionSpec};
use crate::distributed::membership::{LeaseAction, MembershipLeaseReactor, MembershipView};
use crate::distributed::{
    ComputationRegistryFingerprint, ComputationSchemaRegistry, ComputationSchemaRegistryError,
    HasSchema,
};
#[cfg(feature = "tls")]
use crate::sync::atomic::AtomicUsize;
use crate::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(feature = "remote-service", unix))]
use crate::tls::{
    Certificate, CertificateChain, CertificatePinSet, ClientAuth, PrivateKey, RootCertStore,
    TlsAcceptorBuilder,
};
use crate::trace::distributed::{LogicalClockHandle, LogicalTime};
use crate::types::outcome::Outcome;
use crate::types::{Budget, CancelKind, CancelReason, ObligationId, RegionId, TaskId, Time};
use crate::util::ArenaIndex;
use crate::util::det_hash::DetHashMap;
#[cfg(feature = "tls")]
use crate::{
    bytes::BytesMut,
    io::AsyncRead,
    io::AsyncWrite,
    stream::{Stream, StreamExt},
};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use crate::{
    net::{TcpListener, TcpStream, TcpStreamBuilder},
    runtime::{RuntimeHandle, SpawnError},
    server::{ConnectionManager, ShutdownPhase, ShutdownSignal, ShutdownStats},
    tls::{TlsAcceptor, TlsConnector, TlsError},
};
#[cfg(feature = "tls")]
use parking_lot::Mutex;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use parking_lot::RwLock;
#[cfg(feature = "tls")]
use serde::de::DeserializeOwned;
use serde::de::{self, DeserializeSeed, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(all(feature = "remote-service", unix))]
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
mod admission;
#[cfg(not(target_arch = "wasm32"))]
pub mod durable;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
mod service_recovery;
pub mod typed;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
mod write_progress;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub use admission::{
    AdmittedNativeRemoteRuntime, NativeRemoteAdmissionError, NativeRemoteAdmissionLimits,
    NativeRemoteAdmissionUsage, NativeRemoteAdmittedHandle, NativeRemoteMembershipError,
    NativeRemoteOwnedError, NativeRemotePeerAdmissionLimits, NativeRemoteReservation,
};
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub use service_recovery::RemoteServiceRejectionRecovery;
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub use typed::ReservedTypedRemoteCall;
#[cfg(not(target_arch = "wasm32"))]
pub use typed::{TypedDurableRemoteError, TypedRemoteRecoveryRequest};
pub use typed::{
    PreparedTypedRemoteCall, TypedRemoteComputation, TypedRemoteError, TypedRemoteHandle,
    TypedRemoteLimits, TypedRemoteOutcome, TypedRemoteRunError, TypedRemoteRunHandle,
    TypedRemoteRunReply, TypedRemoteRunReport, TypedRemoteStage, spawn_remote_typed,
    spawn_remote_typed_owned,
};

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

static REMOTE_TASK_COUNTER: AtomicU64 = AtomicU64::new(1);

pub use crate::trace::distributed::vclock::NodeId;

/// A unique identifier for a remote task.
///
/// Remote task IDs are separate from local [`TaskId`]s because the remote
/// task may not have an arena slot in the local runtime. The local proxy
/// task that owns the [`RemoteHandle`] has a regular `TaskId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteTaskId(u64);

impl RemoteTaskId {
    /// Allocates a new unique remote task ID.
    #[must_use]
    pub fn next() -> Self {
        Self(REMOTE_TASK_COUNTER.fetch_add(1, Ordering::Relaxed))
    }

    /// Creates a remote task ID from a raw value.
    #[must_use]
    pub const fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// Returns the raw numeric identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RemoteTaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RT{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Named computation
// ---------------------------------------------------------------------------

/// Name of a computation that can be executed on a remote node.
///
/// Named computations are the only way to run code remotely. Unlike closure
/// shipping, this approach:
/// - Keeps the set of remotely-executable operations explicit and auditable
/// - Avoids serialization of arbitrary Rust closures (which is unsound)
/// - Allows remote nodes to validate computation names against a registry
///
/// # Example
///
/// ```
/// use asupersync::remote::ComputationName;
///
/// let name = ComputationName::new("encode_block");
/// assert_eq!(name.as_str(), "encode_block");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ComputationName(String);

impl ComputationName {
    /// Creates a new computation name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Returns the computation name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ComputationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Serialized input
// ---------------------------------------------------------------------------

/// Serialized input for a remote computation.
///
/// The caller is responsible for serialization. The runtime treats this as
/// opaque bytes. The remote node deserializes using the computation's
/// expected schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteInput {
    data: Vec<u8>,
}

impl RemoteInput {
    /// Creates a new remote input from raw bytes.
    #[must_use]
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Creates an empty remote input (for computations that take no arguments).
    #[must_use]
    pub fn empty() -> Self {
        Self { data: Vec::new() }
    }

    /// Returns the serialized data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Consumes self and returns the underlying bytes.
    #[must_use]
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    /// Returns the size of the serialized input in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns true if the input is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

// ---------------------------------------------------------------------------
// RemoteRuntime - High-level transport integration
// ---------------------------------------------------------------------------

/// Abstract interface for the remote runtime (transport + state).
///
/// This trait allows the [`RemoteCap`] to bridge the high-level `spawn_remote`
/// API with the underlying transport (network or virtual harness).
pub trait RemoteRuntime: Send + Sync + fmt::Debug {
    /// Sends a message to the network.
    fn send_message(
        &self,
        destination: &NodeId,
        envelope: MessageEnvelope<RemoteMessage>,
    ) -> Result<(), RemoteError>;

    /// Sends a message while retaining its origin's clock and cancellation
    /// context. Transports that serialize relative deadlines use this hook to
    /// account for time spent waiting for publication or connection setup.
    /// Existing transports retain their original behavior by default.
    fn send_message_with_cx(
        &self,
        _cx: &Cx,
        destination: &NodeId,
        envelope: MessageEnvelope<RemoteMessage>,
    ) -> Result<(), RemoteError> {
        self.send_message(destination, envelope)
    }

    /// Registers a pending local task expecting a result.
    fn register_task(
        &self,
        task_id: RemoteTaskId,
        tx: oneshot::Sender<Result<RemoteOutcome, RemoteError>>,
    );

    /// Returns the last observed lifecycle state for the given remote task, if
    /// the runtime tracks it.
    fn observe_task_state(&self, _task_id: RemoteTaskId) -> Option<RemoteTaskState> {
        None
    }

    /// Clears any runtime-tracked lifecycle state after a terminal result has
    /// been consumed locally.
    ///
    /// Implementations must remove the task from any state tracking maps to
    /// prevent resource leaks.
    fn clear_task_state(&self, task_id: RemoteTaskId);

    /// Unregisters a pending local task after spawn failure.
    ///
    /// Implementations that keep a pending-results map must remove the
    /// entry for `task_id` to prevent resource leaks.
    fn unregister_task(&self, task_id: RemoteTaskId);

    /// Called when a handle is dropped without consuming its result, after it
    /// released its result receiver. A runtime that keeps a task's entry once
    /// it delivered the result can remove the entry here when the task is
    /// terminal and its result sender has settled, since nothing can consume
    /// that result any more. The default does nothing (br-asupersync-96btkn).
    fn handle_dropped(&self, _task_id: RemoteTaskId) {}
}

// ---------------------------------------------------------------------------
// Phase-0 fallback policy
// ---------------------------------------------------------------------------

/// Failure mode used when `spawn_remote()` is called without an attached
/// [`RemoteRuntime`].
///
/// The no-runtime fallback must stay explicit and deterministic. It resolves
/// the handle to the configured terminal error immediately instead of spawning
/// detached work or sleeping on wall-clock time inside core runtime code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase0RemoteFailure {
    /// Simulate an unreachable destination node.
    NodeUnreachable,
    /// Simulate a node that exists but is currently down.
    NodeDown,
    /// Simulate a transport-layer failure after retry attempts.
    TransportError(String),
    /// Simulate a request that only times out.
    Timeout,
}

impl Phase0RemoteFailure {
    fn to_remote_error(&self, node: &NodeId) -> RemoteError {
        match self {
            Self::NodeUnreachable => RemoteError::NodeUnreachable(node.as_str().to_owned()),
            Self::NodeDown => RemoteError::NodeDown(node.as_str().to_owned()),
            Self::TransportError(message) => RemoteError::TransportError(message.clone()),
            Self::Timeout => RemoteError::Cancelled(CancelReason::timeout()),
        }
    }
}

/// Retry policy for the no-runtime remote fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phase0RetryPolicy {
    /// Total number of attempts, including the initial attempt.
    pub max_attempts: u32,
    /// Initial backoff before the second attempt.
    pub initial_backoff: Duration,
    /// Maximum backoff cap.
    pub max_backoff: Duration,
}

impl Default for Phase0RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(100),
        }
    }
}

/// Configuration for the no-runtime remote fallback path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phase0SimulationConfig {
    /// Failure mode produced by the no-runtime fallback.
    pub failure: Phase0RemoteFailure,
    /// Descriptive retry schedule for higher-level transport simulations.
    pub retry: Phase0RetryPolicy,
    /// Descriptive timeout budget for higher-level transport simulations.
    pub timeout: Duration,
}

impl Default for Phase0SimulationConfig {
    fn default() -> Self {
        Self {
            failure: Phase0RemoteFailure::NodeUnreachable,
            retry: Phase0RetryPolicy::default(),
            timeout: Duration::from_millis(250),
        }
    }
}

// ---------------------------------------------------------------------------
// RemoteCap — capability token
// ---------------------------------------------------------------------------

/// Capability token authorizing remote task operations.
///
/// `RemoteCap` is the gate for all remote operations. A [`Cx`] without a
/// `RemoteCap` cannot spawn remote tasks — the call fails at compile time
/// (via the `spawn_remote` signature requiring `&RemoteCap`) or at runtime
/// (via `cx.remote()` returning `None`).
///
/// # Capability Model
///
/// The capability is granted during Cx construction and flows through the
/// capability context. This ensures:
///
/// - Code that doesn't need remote execution never has access to it
/// - Remote authority can be tested by constructing Cx with/without the cap
/// - Auditing which code paths can spawn remote work is straightforward
///
/// # Configuration
///
/// The cap holds optional configuration that governs remote execution policy:
/// - Default lease duration for remote tasks
/// - Budget constraints for remote operations
/// - The transport runtime (if connected)
///
/// # Example
///
/// ```
/// use asupersync::remote::RemoteCap;
///
/// let cap = RemoteCap::new();
/// assert_eq!(cap.default_lease().as_secs(), 30);
/// ```
#[derive(Clone, Debug)]
pub struct RemoteCap {
    /// Default lease duration for remote tasks.
    default_lease: Duration,
    /// Budget ceiling for remote tasks (if set, tighter than region budget).
    remote_budget: Option<Budget>,
    /// Identity used as the origin node for outbound remote protocol messages.
    local_node: NodeId,
    /// The connected remote runtime (transport).
    runtime: Option<Arc<dyn RemoteRuntime>>,
    /// Explicit fallback policy used when no runtime is attached.
    phase0_simulation: Phase0SimulationConfig,
}

impl RemoteCap {
    /// Creates a new `RemoteCap` with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self {
            default_lease: Duration::from_secs(30),
            remote_budget: None,
            local_node: NodeId::new("local"),
            runtime: None,
            phase0_simulation: Phase0SimulationConfig::default(),
        }
    }

    /// Sets the default lease duration for remote tasks.
    #[must_use]
    pub fn with_default_lease(mut self, lease: Duration) -> Self {
        self.default_lease = lease;
        self
    }

    /// Sets a budget ceiling for remote tasks.
    #[must_use]
    pub fn with_remote_budget(mut self, budget: Budget) -> Self {
        self.remote_budget = Some(budget);
        self
    }

    /// Sets the local node identity used as protocol origin.
    #[must_use]
    pub fn with_local_node(mut self, node: NodeId) -> Self {
        self.local_node = node;
        self
    }

    /// Attaches a remote runtime (transport).
    #[must_use]
    pub fn with_runtime(mut self, runtime: Arc<dyn RemoteRuntime>) -> Self {
        self.runtime = Some(runtime);
        self
    }

    /// Configures the explicit no-runtime fallback policy.
    #[must_use]
    pub fn with_phase0_simulation(mut self, config: Phase0SimulationConfig) -> Self {
        self.phase0_simulation = config;
        self
    }

    /// Sets the failure mode used by the no-runtime fallback.
    #[must_use]
    pub fn with_phase0_failure(mut self, failure: Phase0RemoteFailure) -> Self {
        self.phase0_simulation.failure = failure;
        self
    }

    /// Sets the descriptive retry policy used by the no-runtime fallback.
    #[must_use]
    pub fn with_phase0_retry(mut self, retry: Phase0RetryPolicy) -> Self {
        self.phase0_simulation.retry = retry;
        self
    }

    /// Sets the descriptive timeout used by the no-runtime fallback.
    #[must_use]
    pub fn with_phase0_timeout(mut self, timeout: Duration) -> Self {
        self.phase0_simulation.timeout = timeout;
        self
    }

    /// Returns the default lease duration.
    #[must_use]
    pub fn default_lease(&self) -> Duration {
        self.default_lease
    }

    /// Returns the remote budget ceiling, if configured.
    #[must_use]
    pub fn remote_budget(&self) -> Option<&Budget> {
        self.remote_budget.as_ref()
    }

    /// Returns the local node identity used for protocol origin metadata.
    #[must_use]
    pub fn local_node(&self) -> &NodeId {
        &self.local_node
    }

    /// Returns the attached remote runtime, if any.
    #[must_use]
    pub fn runtime(&self) -> Option<&Arc<dyn RemoteRuntime>> {
        self.runtime.as_ref()
    }

    /// Returns the configuration used by the no-runtime fallback policy.
    #[must_use]
    pub fn phase0_simulation(&self) -> &Phase0SimulationConfig {
        &self.phase0_simulation
    }
}

impl Default for RemoteCap {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Remote task state
// ---------------------------------------------------------------------------

/// Lifecycle state of a remote task as observed from the local node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteTaskState {
    /// Spawn request sent, waiting for acknowledgement from remote node.
    Pending,
    /// Remote node acknowledged the spawn; task is running remotely.
    Running,
    /// Remote task completed successfully.
    Completed,
    /// Remote task failed with an error.
    Failed,
    /// Remote task was cancelled.
    Cancelled,
    /// Lease expired without renewal — remote status unknown.
    LeaseExpired,
}

impl fmt::Display for RemoteTaskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "Pending"),
            Self::Running => write!(f, "Running"),
            Self::Completed => write!(f, "Completed"),
            Self::Failed => write!(f, "Failed"),
            Self::Cancelled => write!(f, "Cancelled"),
            Self::LeaseExpired => write!(f, "LeaseExpired"),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors that can occur during remote task operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteError {
    /// No remote capability available in the context.
    NoCapability,
    /// The remote node is unreachable or unknown.
    NodeUnreachable(String),
    /// The remote node is known but unavailable.
    NodeDown(String),
    /// The computation name is not registered on the remote node.
    UnknownComputation(String),
    /// The remote node explicitly rejected the spawn request.
    SpawnRejected(SpawnRejectReason),
    /// The lease expired before the task completed.
    LeaseExpired,
    /// The terminal remote result was already consumed.
    PolledAfterCompletion,
    /// The remote task was cancelled.
    Cancelled(CancelReason),
    /// The remote task panicked.
    RemotePanic(String),
    /// Serialization/deserialization error for inputs or outputs.
    SerializationError(String),
    /// Transport-level error.
    TransportError(String),
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCapability => write!(f, "remote capability not available"),
            Self::NodeUnreachable(node) => write!(f, "node unreachable: {node}"),
            Self::NodeDown(node) => write!(f, "node down: {node}"),
            Self::UnknownComputation(name) => {
                write!(f, "unknown computation: {name}")
            }
            Self::SpawnRejected(reason) => write!(f, "remote spawn rejected: {reason}"),
            Self::LeaseExpired => write!(f, "remote task lease expired"),
            Self::PolledAfterCompletion => {
                write!(f, "remote handle polled after completion")
            }
            Self::Cancelled(reason) => write!(f, "remote task cancelled: {reason}"),
            Self::RemotePanic(msg) => write!(f, "remote task panicked: {msg}"),
            Self::SerializationError(msg) => write!(f, "serialization error: {msg}"),
            Self::TransportError(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl std::error::Error for RemoteError {}

// ---------------------------------------------------------------------------
// RemoteHandle
// ---------------------------------------------------------------------------

/// Handle to a remote task, analogous to [`TaskHandle`](crate::runtime::task_handle::TaskHandle).
///
/// `RemoteHandle` is returned by [`spawn_remote`] and provides:
/// - The remote task ID for identification and tracing
/// - The target node and computation name for debugging
/// - `join()` to await the remote result
/// - `abort(&Cx)` to request cancellation of the remote task
///
/// # Region Ownership
///
/// The `RemoteHandle` is owned by the local region. When the region closes,
/// all remote handles participate in quiescence: the region waits for remote
/// tasks to complete (or escalates via cancellation/lease expiry).
///
/// # Current Contract
///
/// The handle is the local, region-owned proxy for the remote lifecycle defined
/// in this module. Attached runtimes drive it via the explicit
/// spawn/ack/cancel/result/lease protocol. When no runtime is attached, the
/// handle resolves through the configured deterministic fallback instead of
/// silently spawning detached work.
pub struct RemoteHandle {
    /// Unique identifier for this remote task.
    remote_task_id: RemoteTaskId,
    /// Local proxy task ID (if registered in the runtime).
    local_task_id: Option<TaskId>,
    /// Origin node used for follow-up protocol messages.
    origin_node: NodeId,
    /// Target node.
    node: NodeId,
    /// Computation name.
    computation: ComputationName,
    /// Region that owns this remote task.
    owner_region: RegionId,
    /// Runtime tracking lifecycle updates for this remote task.
    runtime: Option<Arc<dyn RemoteRuntime>>,
    /// Receiver for the remote result.
    receiver: oneshot::Receiver<Result<RemoteOutcome, RemoteError>>,
    /// Logical clock retained so drop-triggered protocol messages can stamp a
    /// fresh send event even when no `Cx` is available anymore.
    sender_clock: LogicalClockHandle,
    /// Lease duration for this task.
    lease: Duration,
    /// Current observed state.
    state: RemoteTaskState,
    /// Whether the terminal result has already been consumed.
    completed: bool,
}

impl Drop for RemoteHandle {
    fn drop(&mut self) {
        if self.completed {
            return;
        }

        let observed_state = self.observed_state();
        self.state = observed_state;
        let should_cancel = self.should_request_cancel();
        if should_cancel {
            // A dropped live handle should request remote cancellation, but it
            // must remain runtime-tracked until the distributed lifecycle
            // reaches a terminal state. Clearing it here would orphan the
            // remote task from origin-side quiescence accounting.
            self.request_cancel(CancelReason::user("remote handle dropped"));
        } else if self.receiver.is_ready() || self.receiver.is_closed() || self.runtime.is_none() {
            self.clear_runtime_state();
        }
        // The driver can complete while this drop runs. A runtime may keep the
        // task's entry when it delivered the result, and this receiver lives
        // until the drop returns. So release the receiver now, then let the
        // runtime retire an entry whose result can no longer be consumed;
        // otherwise it would outlive the handle (br-asupersync-96btkn).
        drop(std::mem::replace(&mut self.receiver, oneshot::channel().1));
        if let Some(runtime) = &self.runtime {
            runtime.handle_dropped(self.remote_task_id);
        }
    }
}

impl fmt::Debug for RemoteHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteHandle")
            .field("remote_task_id", &self.remote_task_id)
            .field("local_task_id", &self.local_task_id)
            .field("origin_node", &self.origin_node)
            .field("node", &self.node)
            .field("computation", &self.computation)
            .field("owner_region", &self.owner_region)
            .field("runtime", &self.runtime.as_ref().map(|_| "attached"))
            .field("sender_clock", &self.sender_clock)
            .field("lease", &self.lease)
            .field("state", &self.state)
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl RemoteHandle {
    #[inline]
    fn terminal_state_for_result(result: &Result<RemoteOutcome, RemoteError>) -> RemoteTaskState {
        match result {
            Ok(RemoteOutcome::Success(_)) => RemoteTaskState::Completed,
            Ok(RemoteOutcome::Cancelled(_)) | Err(RemoteError::Cancelled(_)) => {
                RemoteTaskState::Cancelled
            }
            Err(RemoteError::LeaseExpired) => RemoteTaskState::LeaseExpired,
            Ok(RemoteOutcome::Failed(_) | RemoteOutcome::Panicked(_)) | Err(_) => {
                RemoteTaskState::Failed
            }
        }
    }

    #[inline]
    fn closed_reason() -> CancelReason {
        CancelReason::user("remote handle channel closed")
    }

    #[inline]
    fn closed_transport_error(state: RemoteTaskState) -> RemoteError {
        RemoteError::TransportError(format!(
            "remote result channel closed after task reached terminal state {state}"
        ))
    }

    #[inline]
    fn clear_runtime_state(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.clear_task_state(self.remote_task_id);
        }
    }

    #[inline]
    fn abort_with(&self, origin_node: NodeId, sender_time: LogicalTime, reason: CancelReason) {
        let Some(runtime) = &self.runtime else {
            return;
        };

        let envelope = MessageEnvelope::new(
            origin_node.clone(),
            sender_time,
            RemoteMessage::CancelRequest(CancelRequest {
                remote_task_id: self.remote_task_id,
                reason,
                origin_node,
            }),
        );

        let _ = runtime.send_message(&self.node, envelope);
    }

    #[inline]
    fn request_cancel(&self, reason: CancelReason) {
        self.abort_with(self.origin_node.clone(), self.sender_clock.tick(), reason);
    }

    #[inline]
    fn observed_state(&self) -> RemoteTaskState {
        self.runtime
            .as_ref()
            .and_then(|runtime| runtime.observe_task_state(self.remote_task_id))
            .unwrap_or(self.state)
    }

    #[inline]
    fn has_buffered_terminal_result(&self) -> bool {
        self.completed || self.receiver.is_ready()
    }

    #[inline]
    fn should_request_cancel(&self) -> bool {
        // A closed result channel only means the sender disappeared; it does
        // not prove the remote lifecycle reached a terminal state. We only
        // suppress cancellation once the terminal result is buffered locally
        // or already consumed.
        if self.has_buffered_terminal_result() {
            return false;
        }

        matches!(
            self.observed_state(),
            RemoteTaskState::Pending | RemoteTaskState::Running
        )
    }

    #[inline]
    fn finish_result(
        &mut self,
        result: Result<RemoteOutcome, RemoteError>,
    ) -> Result<RemoteOutcome, RemoteError> {
        self.completed = true;
        self.state = Self::terminal_state_for_result(&result);
        self.clear_runtime_state();
        result
    }

    #[inline]
    fn finish_closed(&mut self) -> RemoteError {
        self.completed = true;
        let observed_state = self.observed_state();
        self.state = match observed_state {
            RemoteTaskState::Pending | RemoteTaskState::Running => RemoteTaskState::Cancelled,
            terminal => terminal,
        };
        self.clear_runtime_state();
        match observed_state {
            RemoteTaskState::LeaseExpired => RemoteError::LeaseExpired,
            RemoteTaskState::Completed | RemoteTaskState::Failed => {
                Self::closed_transport_error(observed_state)
            }
            _ => RemoteError::Cancelled(Self::closed_reason()),
        }
    }

    /// Returns the remote task ID.
    #[must_use]
    pub fn remote_task_id(&self) -> RemoteTaskId {
        self.remote_task_id
    }

    /// Returns the local proxy task ID, if one was assigned.
    #[must_use]
    pub fn local_task_id(&self) -> Option<TaskId> {
        self.local_task_id
    }

    /// Returns the target node.
    #[must_use]
    pub fn node(&self) -> &NodeId {
        &self.node
    }

    /// Returns the computation name.
    #[must_use]
    pub fn computation(&self) -> &ComputationName {
        &self.computation
    }

    /// Returns the owning region.
    #[must_use]
    pub fn owner_region(&self) -> RegionId {
        self.owner_region
    }

    /// Returns the lease duration.
    #[must_use]
    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// Returns the current observed state of the remote task.
    #[must_use]
    pub fn state(&self) -> RemoteTaskState {
        if self.completed {
            self.state
        } else if let Some(runtime) = &self.runtime {
            runtime
                .observe_task_state(self.remote_task_id)
                .unwrap_or(self.state)
        } else {
            self.state
        }
    }

    /// Returns true if a terminal remote result has been buffered locally.
    ///
    /// A merely closed result channel does not count as finished here. The
    /// sender may have disappeared before the remote lifecycle reached a
    /// terminal state, and callers still need `close()` / `abort()` to fence
    /// and drain the remote task in that case.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.completed || self.receiver.is_ready()
    }

    /// Requests cancellation and drains the remote lifecycle to a terminal state.
    ///
    /// This is the explicit close operation for a remote handle: it forwards a
    /// best-effort cancellation request when a runtime is attached, then awaits
    /// the terminal remote result so origin-side runtime state can be cleared.
    ///
    /// # Errors
    ///
    /// Unlike [`join`](Self::join), once `close()` starts draining it ignores
    /// caller cancellation so runtime bookkeeping is always finalized before
    /// returning. If the terminal result was already consumed, it returns
    /// `PolledAfterCompletion`.
    pub async fn close(&mut self, cx: &Cx) -> Outcome<RemoteOutcome, RemoteError> {
        if self.completed {
            return Outcome::err(RemoteError::PolledAfterCompletion);
        }

        if self.should_request_cancel() {
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(|| CancelReason::user("remote handle close"));
            cx.trace(trace_events::CANCEL_SENT);
            self.request_cancel(reason);
        }

        match self.receiver.recv_uninterruptible().await {
            Ok(result) => {
                cx.trace(trace_events::RESULT_DELIVERED);
                match self.finish_result(result) {
                    Ok(outcome) => Outcome::ok(outcome),
                    Err(e) => Outcome::err(e),
                }
            }
            Err(oneshot::RecvError::Closed) => {
                let err = self.finish_closed();
                if err == RemoteError::LeaseExpired {
                    cx.trace(trace_events::LEASE_EXPIRED);
                }
                Outcome::err(err)
            }
            Err(oneshot::RecvError::Cancelled) => {
                unreachable!("RecvUninterruptibleFuture cannot return Cancelled")
            }
            Err(oneshot::RecvError::PolledAfterCompletion) => {
                unreachable!("RemoteHandle::close awaits a fresh uninterruptible recv future")
            }
        }
    }

    /// Waits for the remote task to complete and returns its result.
    ///
    /// This method yields until the remote task completes (or fails/cancels),
    /// unless the caller context is cancelled first.
    ///
    /// # Errors
    ///
    /// Returns `RemoteError` if the remote task failed, was cancelled,
    /// the lease expired, or a terminal result was already consumed.
    pub async fn join(&mut self, cx: &Cx) -> Outcome<RemoteOutcome, RemoteError> {
        if self.completed {
            return Outcome::err(RemoteError::PolledAfterCompletion);
        }

        match self.receiver.recv(cx).await {
            Ok(result) => {
                cx.trace(trace_events::RESULT_DELIVERED);
                match self.finish_result(result) {
                    Ok(outcome) => Outcome::ok(outcome),
                    Err(e) => Outcome::err(e),
                }
            }
            Err(oneshot::RecvError::Closed) => {
                let err = self.finish_closed();
                if err == RemoteError::LeaseExpired {
                    cx.trace(trace_events::LEASE_EXPIRED);
                }
                Outcome::err(err)
            }
            Err(oneshot::RecvError::Cancelled) => {
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(CancelReason::parent_cancelled);
                Outcome::err(RemoteError::Cancelled(reason))
            }
            Err(oneshot::RecvError::PolledAfterCompletion) => {
                unreachable!("RemoteHandle::join awaits a fresh oneshot recv future")
            }
        }
    }

    /// Attempts to get the remote task's result without waiting.
    ///
    /// # Returns
    ///
    /// - `Ok(Some(result))` if the remote task has completed
    /// - `Ok(None)` if the remote task is still running
    /// - `Err(RemoteError)` if the remote task failed
    pub fn try_join(&mut self) -> Result<Option<RemoteOutcome>, RemoteError> {
        if self.completed {
            return Err(RemoteError::PolledAfterCompletion);
        }

        match self.receiver.try_recv() {
            Ok(result) => Ok(Some(self.finish_result(result)?)),
            Err(oneshot::TryRecvError::Empty) => Ok(None),
            Err(oneshot::TryRecvError::Closed) => Err(self.finish_closed()),
        }
    }

    /// Requests cancellation of the remote task using the caller's remote capability.
    ///
    /// This is a request — the remote node may not stop immediately.
    /// The cancellation propagates via the remote protocol when the provided
    /// context carries an attached [`RemoteRuntime`].
    ///
    /// If the context does not have a remote capability, or if it is configured
    /// for deterministic Phase 0 fallback without an attached runtime, this is
    /// a no-op.
    pub fn abort(&self, cx: &Cx) {
        let Some(cap) = cx.remote() else {
            return;
        };
        if cap.runtime().is_none() {
            return;
        }
        if !self.should_request_cancel() {
            return;
        }

        let reason = cx
            .cancel_reason()
            .unwrap_or_else(|| CancelReason::user("remote handle abort"));
        cx.trace(trace_events::CANCEL_SENT);
        self.request_cancel(reason);
    }
}

// ---------------------------------------------------------------------------
// spawn_remote
// ---------------------------------------------------------------------------

/// Spawns a named computation on a remote node.
///
/// This is the primary entry point for distributed structured concurrency.
/// The caller specifies:
/// - A target [`NodeId`] identifying where to run the computation
/// - A [`ComputationName`] identifying *what* to run (no closure shipping)
/// - A [`RemoteInput`] containing serialized arguments
///
/// The function requires a [`RemoteCap`] from the [`Cx`], ensuring that
/// remote operations are impossible without explicit capability.
///
/// # Region Ownership
///
/// The returned [`RemoteHandle`] is conceptually owned by the region of
/// the calling task. When the region closes, it waits for all remote
/// handles to resolve (or escalates per policy).
///
/// # Current Contract
///
/// Attached runtimes can use deterministic harnesses such as
/// [`DistributedHarness`](crate::lab::network::DistributedHarness) or later
/// real transports that implement the protocol defined in this module. When no
/// runtime is attached, `spawn_remote()` resolves the handle to the configured
/// explicit fallback error immediately. This keeps behavior deterministic and
/// avoids detached wall-clock work outside structured concurrency.
///
/// # Errors
///
/// Returns [`RemoteError::NoCapability`] if the context does not have
/// a [`RemoteCap`].
///
/// # Example
///
/// ```ignore
/// use asupersync::remote::{spawn_remote, NodeId, ComputationName, RemoteInput};
///
/// let mut handle = spawn_remote(
///     &cx,
///     NodeId::new("worker-1"),
///     ComputationName::new("encode_block"),
///     RemoteInput::new(serialized_data),
/// )?;
///
/// let result = handle.join(&cx).await?;
/// if let RemoteOutcome::Success(data) = result {
///     // process data
/// }
/// ```
pub fn spawn_remote(
    cx: &Cx,
    node: NodeId,
    computation: ComputationName,
    input: RemoteInput,
) -> Result<RemoteHandle, RemoteError> {
    // Check capability
    let cap = cx.remote().ok_or(RemoteError::NoCapability)?;

    let remote_task_id = RemoteTaskId::next();
    let region = cx.region_id();
    let lease = cap.default_lease();
    let origin_node = cap.local_node().clone();
    let sender_clock = cx.logical_clock_handle();

    cx.trace("spawn_remote");

    // Create the oneshot channel for result delivery.
    let (tx, rx) = oneshot::channel::<Result<RemoteOutcome, RemoteError>>();

    // If a remote runtime is attached, register the task and send the request.
    let initial_state = if let Some(runtime) = cap.runtime() {
        runtime.register_task(remote_task_id, tx);

        let req = SpawnRequest {
            remote_task_id,
            computation: computation.clone(),
            input,
            lease,
            idempotency_key: IdempotencyKey::generate(cx),
            budget: cap.remote_budget,
            origin_node: origin_node.clone(),
            origin_region: region,
            origin_task: cx.task_id(),
        };
        cx.trace(trace_events::SPAWN_REQUEST_CREATED);

        let sender_time = cx.logical_tick();
        let envelope = MessageEnvelope::new(
            req.origin_node.clone(),
            sender_time,
            RemoteMessage::SpawnRequest(req),
        );
        if let Err(err) = runtime.send_message_with_cx(cx, &node, envelope) {
            runtime.unregister_task(remote_task_id);
            return Err(err);
        }
        cx.trace(trace_events::SPAWN_REQUEST_SENT);
        RemoteTaskState::Pending
    } else {
        let fallback_error = cap.phase0_simulation().failure.to_remote_error(&node);
        // This is an already-classified terminal result, not cancellable
        // remote work. Publishing it through the caller's Cx would turn an
        // already-cancelled caller into a send failure (and previously a
        // panic), even though the fresh handle must deterministically expose
        // the configured fallback error.
        tx.send_blocking(Err(fallback_error.clone()))
            .expect("fresh remote receiver must accept fallback result");
        RemoteHandle::terminal_state_for_result(&Err(fallback_error))
    };

    Ok(RemoteHandle {
        remote_task_id,
        local_task_id: None,
        origin_node,
        node,
        computation,
        owner_region: region,
        runtime: cap.runtime().cloned(),
        receiver: rx,
        sender_clock,
        lease,
        state: initial_state,
        completed: false,
    })
}

// ===========================================================================
// Lease (tmh.2.1)
// ===========================================================================
//
// A Lease is a time-bounded obligation that keeps remote work alive.
// The holder must renew periodically; expiry triggers cleanup/fencing.
// Leases are obligations (`ObligationKind::Lease`) and block region close.

/// Error type for lease operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    /// The lease has already expired.
    Expired,
    /// The lease has already been released.
    Released,
    /// The lease obligation could not be created (region closed, limit hit).
    CreationFailed(String),
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => write!(f, "lease expired"),
            Self::Released => write!(f, "lease already released"),
            Self::CreationFailed(msg) => write!(f, "lease creation failed: {msg}"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// A time-bounded obligation that keeps remote work alive.
///
/// Leases are the distributed equivalent of structured ownership. A lease
/// holder must periodically renew the lease; if the lease expires without
/// renewal, the remote side assumes the holder is gone and cleans up.
///
/// # Obligation Integration
///
/// A `Lease` wraps an [`ObligationId`] with `ObligationKind::Lease`. This
/// means the owning region cannot close until the lease is resolved (released
/// or expired). This is how remote tasks participate in region quiescence.
///
/// # Lifecycle
///
/// ```text
/// create() → Active ──renew()──► Active (extended)
///                    │
///                    ├─ release() ──► Released (obligation committed)
///                    │
///                    └─ expires ────► Expired (obligation aborted)
/// ```
///
/// # Example
///
/// ```
/// use asupersync::remote::{Lease, LeaseError};
/// use asupersync::types::{ObligationId, RegionId, TaskId, Time};
/// use std::time::Duration;
///
/// fn hold_lease(
///     obligation_id: ObligationId,
///     region: RegionId,
///     task: TaskId,
///     now: Time,
/// ) -> Result<(), LeaseError> {
///     let mut lease = Lease::new(obligation_id, region, task, Duration::from_secs(30), now);
///     assert!(lease.is_active(now));
///
///     // Renew before expiry.
///     let later = now + Duration::from_secs(20);
///     lease.renew(Duration::from_secs(30), later)?;
///
///     // Release when done. The caller then commits the lease obligation.
///     let even_later = later + Duration::from_secs(10);
///     lease.release(even_later)
/// }
/// ```
#[derive(Debug)]
pub struct Lease {
    /// The underlying obligation ID.
    obligation_id: ObligationId,
    /// Region owning this lease.
    region: RegionId,
    /// Task holding this lease.
    holder: TaskId,
    /// Absolute expiry time (virtual time in lab, wall time in prod).
    expires_at: Time,
    /// Original lease duration (for diagnostics).
    initial_duration: Duration,
    /// Current state.
    state: LeaseState,
    /// Number of times this lease has been renewed.
    renewal_count: u32,
}

/// State of a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// Lease is active and has not expired.
    Active,
    /// Lease has been explicitly released by the holder.
    Released,
    /// Lease expired without renewal.
    Expired,
}

impl fmt::Display for LeaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "Active"),
            Self::Released => write!(f, "Released"),
            Self::Expired => write!(f, "Expired"),
        }
    }
}

impl Lease {
    /// Creates a new active lease.
    ///
    /// The `obligation_id` should be created via
    /// `RuntimeState::create_obligation(ObligationKind::Lease, ...)`.
    #[must_use]
    pub fn new(
        obligation_id: ObligationId,
        region: RegionId,
        holder: TaskId,
        duration: Duration,
        now: Time,
    ) -> Self {
        let expires_at = now + duration;
        Self {
            obligation_id,
            region,
            holder,
            expires_at,
            initial_duration: duration,
            state: LeaseState::Active,
            renewal_count: 0,
        }
    }

    /// Returns the underlying obligation ID.
    #[must_use]
    pub fn obligation_id(&self) -> ObligationId {
        self.obligation_id
    }

    /// Returns the owning region.
    #[must_use]
    pub fn region(&self) -> RegionId {
        self.region
    }

    /// Returns the holding task.
    #[must_use]
    pub fn holder(&self) -> TaskId {
        self.holder
    }

    /// Returns the absolute expiry time.
    #[must_use]
    pub fn expires_at(&self) -> Time {
        self.expires_at
    }

    /// Returns the initial lease duration.
    #[must_use]
    pub fn initial_duration(&self) -> Duration {
        self.initial_duration
    }

    /// Returns the current lease state.
    #[must_use]
    pub fn state(&self) -> LeaseState {
        self.state
    }

    /// Returns the number of times this lease has been renewed.
    #[must_use]
    pub fn renewal_count(&self) -> u32 {
        self.renewal_count
    }

    /// Returns true if the lease is active (not expired, not released).
    #[must_use]
    pub fn is_active(&self, now: Time) -> bool {
        self.state == LeaseState::Active && now < self.expires_at
    }

    /// Returns true if the lease has expired (time exceeded without renewal).
    #[must_use]
    pub fn is_expired(&self, now: Time) -> bool {
        self.state == LeaseState::Expired
            || (self.state == LeaseState::Active && now >= self.expires_at)
    }

    /// Returns true if the lease has been explicitly released.
    #[must_use]
    pub fn is_released(&self) -> bool {
        self.state == LeaseState::Released
    }

    /// Returns the remaining time before expiry, or zero if expired.
    #[must_use]
    pub fn remaining(&self, now: Time) -> Duration {
        if self.state != LeaseState::Active || now >= self.expires_at {
            Duration::ZERO
        } else {
            let nanos = self.expires_at.duration_since(now);
            Duration::from_nanos(nanos)
        }
    }

    /// Renews the lease by extending the expiry from `now`.
    ///
    /// # Errors
    ///
    /// Returns `LeaseError::Expired` if the lease has already expired.
    /// Returns `LeaseError::Released` if the lease was already released.
    pub fn renew(&mut self, duration: Duration, now: Time) -> Result<(), LeaseError> {
        match self.state {
            LeaseState::Released => return Err(LeaseError::Released),
            LeaseState::Expired => return Err(LeaseError::Expired),
            LeaseState::Active => {}
        }
        if now >= self.expires_at {
            self.state = LeaseState::Expired;
            return Err(LeaseError::Expired);
        }
        self.expires_at = now + duration;
        self.renewal_count += 1;
        Ok(())
    }

    /// Explicitly releases the lease.
    ///
    /// This resolves the underlying obligation as committed (clean release).
    ///
    /// # Errors
    ///
    /// Returns `LeaseError::Released` if already released.
    /// Returns `LeaseError::Expired` if already expired.
    pub fn release(&mut self, now: Time) -> Result<(), LeaseError> {
        match self.state {
            LeaseState::Released => return Err(LeaseError::Released),
            LeaseState::Expired => return Err(LeaseError::Expired),
            LeaseState::Active => {}
        }
        if now >= self.expires_at {
            self.state = LeaseState::Expired;
            return Err(LeaseError::Expired);
        }
        self.state = LeaseState::Released;
        // The caller is responsible for committing the obligation in RuntimeState.
        // This method just updates the lease state.
        Ok(())
    }

    /// Marks the lease as expired.
    ///
    /// Called by the runtime when it detects that the lease has passed its
    /// expiry time without renewal. The underlying obligation should be
    /// aborted with `ObligationAbortReason::Cancel`.
    ///
    /// # Errors
    ///
    /// Returns `LeaseError::Released` if already released.
    pub fn mark_expired(&mut self) -> Result<(), LeaseError> {
        match self.state {
            LeaseState::Released => return Err(LeaseError::Released),
            LeaseState::Expired => return Ok(()), // idempotent
            LeaseState::Active => {}
        }
        self.state = LeaseState::Expired;
        Ok(())
    }
}

// ===========================================================================
// Membership-driven lease manager (bead 8y37kz.4.3 — suspicion → obligation
// revocation)
// ===========================================================================

/// A lease the [`MembershipLeaseManager`] revoked because its node was confirmed
/// dead or left.
///
/// The caller aborts the underlying obligation
/// (`ObligationAbortReason::Cancel`) through `RuntimeState`. Aborting runs no
/// compensation by itself: nothing attaches compensation to an obligation, so
/// cleanup the revocation needs, such as a saga step's compensation, is the
/// caller's to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedLease {
    /// The node whose membership transition caused the revocation.
    pub node: NodeId,
    /// The lease's underlying obligation, to be aborted by the caller.
    pub obligation_id: ObligationId,
}

/// Drives the remote lease lifecycle from SWIM membership (bead
/// `asupersync-dist-otp-completeness-8y37kz.4.3`).
///
/// It holds a per-node registry of outstanding [`Lease`]s and a
/// [`MembershipLeaseReactor`]. Feed it the watchable membership stream via
/// [`sync`](Self::sync): while a node is suspected, new grants to it are paused
/// ([`try_grant`](Self::try_grant) rejects them so a refutation can still rescue
/// existing leases); when a node is confirmed dead/left, each of its leases is
/// marked expired and surfaced as a [`RevokedLease`] so the caller aborts the
/// obligation through the normal protocol — death is just another reason an
/// obligation is aborted, with no novel failure path (the parent's novel
/// contribution). The abort runs no compensation by itself; the caller runs
/// any cleanup the revocation needs.
#[derive(Debug, Default)]
pub struct MembershipLeaseManager {
    reactor: MembershipLeaseReactor,
    leases: std::collections::BTreeMap<NodeId, Vec<Lease>>,
}

impl MembershipLeaseManager {
    /// A manager with no observed membership and no registered leases.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `lease` as held for `node`. Rejected — returning the lease so
    /// the caller can abort it — if the node is currently suspected (grants
    /// paused) or already revoked (dead/left).
    pub fn try_grant(&mut self, node: &NodeId, lease: Lease) -> Result<(), Lease> {
        if self.reactor.is_paused(node) || self.reactor.is_revoked(node) {
            return Err(lease);
        }
        self.leases.entry(node.clone()).or_default().push(lease);
        Ok(())
    }

    /// Takes back a lease that was granted for `node`, for example to release it.
    ///
    /// The manager keeps every granted lease until its node is confirmed
    /// dead/left. Take a lease back when its work is done: a lease that stays
    /// is still counted, and a later death of the node reports it as a
    /// [`RevokedLease`] although its obligation is already resolved.
    ///
    /// Returns `None` if the manager does not hold the lease, for example
    /// because [`sync`](Self::sync) has revoked it.
    pub fn take_lease(&mut self, node: &NodeId, obligation_id: ObligationId) -> Option<Lease> {
        let leases = self.leases.get_mut(node)?;
        let index = leases
            .iter()
            .position(|lease| lease.obligation_id() == obligation_id)?;
        let lease = leases.remove(index);
        if leases.is_empty() {
            self.leases.remove(node);
        }
        Some(lease)
    }

    /// Number of leases currently held for `node`.
    #[must_use]
    pub fn active_leases(&self, node: &NodeId) -> usize {
        self.leases.get(node).map_or(0, Vec::len)
    }

    /// Whether new grants to `node` are paused (the node is suspected).
    #[must_use]
    pub fn is_paused(&self, node: &NodeId) -> bool {
        self.reactor.is_paused(node)
    }

    /// Whether `node`'s leases have been revoked (the node is confirmed dead).
    #[must_use]
    pub fn is_revoked(&self, node: &NodeId) -> bool {
        self.reactor.is_revoked(node)
    }

    /// Applies pending membership transitions. For each node newly confirmed
    /// dead/left, marks its leases expired and returns them as [`RevokedLease`]s
    /// for the caller to abort through the obligation protocol; the caller also
    /// runs any compensation, since aborting runs none. Suspicion/refutation
    /// transitions update the grant-pause state consulted by
    /// [`try_grant`](Self::try_grant).
    pub fn sync(&mut self, view: &MembershipView) -> Vec<RevokedLease> {
        let mut revoked = Vec::new();
        for (node, action) in self.reactor.poll(view) {
            if action != LeaseAction::Revoke {
                continue;
            }
            if let Some(mut leases) = self.leases.remove(&node) {
                for lease in &mut leases {
                    let obligation_id = lease.obligation_id();
                    // Revoke via the obligation protocol: mark the lease expired
                    // so the caller aborts the obligation (Cancel) and runs its
                    // own cleanup.
                    let _ = lease.mark_expired();
                    revoked.push(RevokedLease {
                        node: node.clone(),
                        obligation_id,
                    });
                }
            }
        }
        revoked
    }
}

// ===========================================================================
// Idempotency Store (tmh.2.2)
// ===========================================================================
//
// The remote side uses an IdempotencyStore to deduplicate spawn requests.
// Each entry maps an IdempotencyKey to its recorded outcome. In-flight entries
// remain resident for the operation lifetime; terminal entries expire after a
// configurable retention TTL to bound memory usage.

/// Recorded state of an admitted idempotent request.
#[derive(Clone, Debug)]
pub struct IdempotencyRecord {
    /// The key for this record.
    pub key: IdempotencyKey,
    /// The remote task ID assigned to this request.
    pub remote_task_id: RemoteTaskId,
    /// Stable fingerprint of the semantic request guarded by this key.
    pub request: IdempotencyRequestFingerprint,
    /// When this record was created.
    pub created_at: Time,
    /// Terminal-result retention deadline.
    ///
    /// This is `None` while the operation is in flight. Completion establishes
    /// the deadline, so a long-running operation cannot outlive its own
    /// deduplication record.
    pub expires_at: Option<Time>,
    /// The outcome, if the request has completed.
    pub outcome: Option<RemoteOutcome>,
}

/// Decision from the idempotency store when a request arrives.
#[derive(Clone, Debug)]
pub enum DedupDecision {
    /// New request admitted and key reserved. Proceed with canonical execution.
    New,
    /// Matching request already admitted. Attach to the canonical task or
    /// return its cached terminal outcome.
    Duplicate(IdempotencyRecord),
    /// Conflict — same key but different parameters. Reject.
    Conflict,
}

/// Stable fingerprint of the semantic spawn request guarded by an
/// [`IdempotencyKey`].
///
/// Remote task IDs are intentionally excluded because they are assigned per
/// delivery attempt. The deduplication contract is scoped to the logical
/// operation being requested, not to origin-side execution metadata. Retry-only
/// changes such as lease tuning, budget clamping, or origin task migration must
/// not turn a duplicate into a conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyRequestFingerprint {
    /// The computation that was requested.
    pub computation: ComputationName,
    /// Serialized input payload.
    pub input: RemoteInput,
}

impl IdempotencyRequestFingerprint {
    /// Creates a new request fingerprint.
    #[must_use]
    pub fn new(computation: ComputationName, input: RemoteInput) -> Self {
        Self { computation, input }
    }

    /// Builds a request fingerprint from a spawn request.
    #[must_use]
    pub fn from_spawn_request(request: &SpawnRequest) -> Self {
        Self {
            computation: request.computation.clone(),
            input: request.input.clone(),
        }
    }
}

/// Store for tracking idempotent request deduplication.
///
/// The remote node uses this to prevent duplicate execution while an operation
/// is in flight and during the configured post-terminal retention window. The
/// guarantee does not survive store reset or terminal-record eviction.
/// When a `SpawnRequest` arrives:
/// 1. Atomically check and record the idempotency key
/// 2. If new: execute the already-recorded operation
/// 3. If duplicate: attach to the canonical task or return its cached outcome
/// 4. If conflict (same key, different params): reject
///
/// In-flight entries are retained for the operation lifetime. Once an entry is
/// completed, it is retained for the configured TTL so retries can observe the
/// canonical outcome. Callers must complete every admitted entry when the
/// operation reaches a terminal state.
///
/// # Thread Safety
///
/// The store is designed for single-threaded use within the deterministic
/// lab runtime. For production multi-threaded use, wrap in a lock.
pub struct IdempotencyStore {
    entries: DetHashMap<IdempotencyKey, IdempotencyRecord>,
    /// Default retention TTL applied when an entry completes.
    default_ttl: Duration,
}

impl IdempotencyStore {
    /// Creates a new idempotency store with the given default TTL.
    #[must_use]
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            entries: DetHashMap::default(),
            default_ttl,
        }
    }

    /// Checks whether a request with the given key has been seen before.
    ///
    /// Only terminal records can expire. In-flight records, and terminal
    /// records without a retention deadline, are retained fail-closed instead
    /// of allowing a second execution.
    ///
    /// This does not insert the key. Admission paths should normally use
    /// [`check_and_record`](Self::check_and_record), which makes the decision
    /// and insertion one indivisible store operation.
    #[must_use]
    #[cfg(test)]
    fn check(
        &mut self,
        key: &IdempotencyKey,
        request: &IdempotencyRequestFingerprint,
        now: Time,
    ) -> DedupDecision {
        let Some(record) = self.entries.get(key).cloned() else {
            return DedupDecision::New;
        };

        if record.outcome.is_some() && record.expires_at.is_some_and(|expiry| now >= expiry) {
            let _ = self.entries.remove(key);
            return DedupDecision::New;
        }

        if record.request == *request {
            DedupDecision::Duplicate(record)
        } else {
            DedupDecision::Conflict
        }
    }

    /// Atomically checks a request and records it when it is new.
    ///
    /// A [`DedupDecision::New`] result guarantees that the supplied key and
    /// canonical task ID were inserted before this method returned. Holding the
    /// store's exclusive borrow across both steps prevents a caller-visible
    /// check/record gap.
    #[must_use]
    pub fn check_and_record(
        &mut self,
        key: IdempotencyKey,
        remote_task_id: RemoteTaskId,
        request: IdempotencyRequestFingerprint,
        now: Time,
    ) -> DedupDecision {
        use std::collections::hash_map::Entry;
        match self.entries.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(Self::in_flight_record(key, remote_task_id, request, now));
                DedupDecision::New
            }
            Entry::Occupied(mut entry) => {
                let expired = entry.get().outcome.is_some()
                    && entry.get().expires_at.is_some_and(|expiry| now >= expiry);
                if expired {
                    entry.insert(Self::in_flight_record(key, remote_task_id, request, now));
                    DedupDecision::New
                } else if entry.get().request == request {
                    DedupDecision::Duplicate(entry.get().clone())
                } else {
                    DedupDecision::Conflict
                }
            }
        }
    }

    /// Records a new idempotent request.
    ///
    /// Returns `true` if the entry was inserted (new key).
    /// Returns `false` if the key already existed (no update).
    #[cfg(test)]
    fn record(
        &mut self,
        key: IdempotencyKey,
        remote_task_id: RemoteTaskId,
        request: IdempotencyRequestFingerprint,
        now: Time,
    ) -> bool {
        use std::collections::hash_map::Entry;
        match self.entries.entry(key) {
            Entry::Vacant(e) => {
                e.insert(Self::in_flight_record(key, remote_task_id, request, now));
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    /// Updates the outcome of the canonical task and starts its terminal-result
    /// retention window at `now`.
    ///
    /// The task ID fences record generations after an expired key is admitted
    /// again. A delayed completion from the previous generation is rejected.
    ///
    /// Returns `true` if the matching canonical record was found and updated.
    pub fn complete(
        &mut self,
        key: &IdempotencyKey,
        remote_task_id: RemoteTaskId,
        outcome: RemoteOutcome,
        now: Time,
    ) -> bool {
        match self.entries.get_mut(key) {
            Some(record) if record.remote_task_id == remote_task_id => {
                record.outcome = Some(outcome);
                record.expires_at = Some(now + self.default_ttl);
                true
            }
            _ => false,
        }
    }

    /// Evicts terminal entries whose retention deadline has elapsed.
    ///
    /// In-flight entries are never evicted by this method.
    ///
    /// Returns the number of entries evicted.
    pub fn evict_expired(&mut self, now: Time) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, record| {
            record.outcome.is_none() || record.expires_at.is_none_or(|expires_at| now < expires_at)
        });
        before - self.entries.len()
    }

    /// Returns the number of entries in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn in_flight_record(
        key: IdempotencyKey,
        remote_task_id: RemoteTaskId,
        request: IdempotencyRequestFingerprint,
        now: Time,
    ) -> IdempotencyRecord {
        IdempotencyRecord {
            key,
            remote_task_id,
            request,
            created_at: now,
            expires_at: None,
            outcome: None,
        }
    }
}

impl fmt::Debug for IdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyStore")
            .field("entries", &self.entries.len())
            .field("default_ttl", &self.default_ttl)
            .finish()
    }
}

// ===========================================================================
// Saga Framework (tmh.2.3)
// ===========================================================================
//
// A Saga is a sequence of steps where each step has a forward action and a
// compensation. On failure, compensations run in reverse order. This is the
// distributed equivalent of structured finalizers.

/// Identifier for a saga step.
pub type StepIndex = usize;

/// A recorded compensation for a saga step.
///
/// Compensations are stored as boxed closures that take the step output
/// and undo the effect. This compatibility API keeps synchronous functions
/// that return a description of what was undone.
///
/// Runtime-owned asynchronous compensation is available through
/// [`Cx::spawn_saga`](crate::cx::Cx::spawn_saga).
struct CompensationEntry {
    /// Index of the step this compensation belongs to.
    step: StepIndex,
    /// Description of the step (for tracing).
    description: String,
    /// The compensation function.
    compensate: Box<dyn FnOnce() -> String + Send>,
}

impl fmt::Debug for CompensationEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompensationEntry")
            .field("step", &self.step)
            .field("description", &self.description)
            .finish_non_exhaustive()
    }
}

/// State of a saga.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SagaState {
    /// Saga is executing forward steps.
    Running,
    /// Saga completed all steps successfully.
    Completed,
    /// Saga is executing compensations (rolling back).
    Compensating,
    /// Saga finished compensating (all compensations ran).
    Aborted,
}

impl fmt::Display for SagaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => write!(f, "Running"),
            Self::Completed => write!(f, "Completed"),
            Self::Compensating => write!(f, "Compensating"),
            Self::Aborted => write!(f, "Aborted"),
        }
    }
}

/// Error from a saga step.
#[derive(Debug, Clone)]
pub struct SagaStepError {
    /// Which step failed.
    pub step: StepIndex,
    /// Description of the step.
    pub description: String,
    /// The error message.
    pub message: String,
}

impl fmt::Display for SagaStepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "saga step {} ({}) failed: {}",
            self.step, self.description, self.message
        )
    }
}

impl std::error::Error for SagaStepError {}

/// A record of a compensation that was executed during saga abort.
#[derive(Debug, Clone)]
pub struct CompensationResult {
    /// The step index that was compensated.
    pub step: StepIndex,
    /// Description of the step.
    pub description: String,
    /// Description of what the compensation did.
    pub result: String,
}

/// Saga: a sequence of steps with structured compensations.
///
/// Each step has a forward action and a compensation. If any step fails,
/// all previously-completed compensations run in reverse order. This is
/// the distributed equivalent of structured finalizers.
///
/// This API remains synchronous. For asynchronous actions/compensations, child
/// quiescence before commit, and an explicit cancellation-mask allowance, use
/// [`Cx::spawn_saga`](crate::cx::Cx::spawn_saga).
///
/// # Design Principles
///
/// - **Compensations are deterministic**: Given the same inputs, compensations
///   produce the same effects. This enables lab testing of failure scenarios.
/// - **Reverse order**: Compensations run last-to-first, ensuring that
///   later steps' effects are undone before earlier steps'.
/// - **Synchronous cleanup**: Compensation runs inline, including on Drop.
///   The separate async saga API retains runtime ownership while cleanup waits.
/// - **Trace-aware**: Each step and compensation emits trace events.
///
/// # API Pattern
///
/// The compensation closure captures its own context. The forward action
/// returns a value for the caller to use in subsequent steps.
///
/// ```ignore
/// use asupersync::remote::Saga;
///
/// let mut saga = Saga::new();
///
/// // Step 1: Create resource — compensation captures what it needs
/// let id = "resource-1".to_string();
/// let id_for_comp = id.clone();
/// saga.step(
///     "create resource",
///     || Ok(id),
///     move || format!("deleted {id_for_comp}"),
/// )?;
///
/// // Step 2: Configure — no value needed for compensation
/// saga.step("configure", || Ok(()), || "reset config".into())?;
///
/// // Complete on success
/// saga.complete();
/// ```
pub struct Saga {
    /// Current state.
    state: SagaState,
    /// Registered compensations (in forward order; executed in reverse).
    compensations: Vec<CompensationEntry>,
    /// Number of completed steps.
    completed_steps: StepIndex,
    /// Results from compensation execution (if aborted).
    compensation_results: Vec<CompensationResult>,
}

impl fmt::Debug for Saga {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saga")
            .field("state", &self.state)
            .field("completed_steps", &self.completed_steps)
            .field("compensations", &self.compensations.len())
            .field("compensation_results", &self.compensation_results)
            .finish()
    }
}

impl Saga {
    /// Creates a new empty saga.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SagaState::Running,
            compensations: Vec::new(),
            completed_steps: 0,
            compensation_results: Vec::new(),
        }
    }

    /// Returns the current saga state.
    #[must_use]
    pub fn state(&self) -> SagaState {
        self.state
    }

    /// Returns the number of completed steps.
    #[must_use]
    pub fn completed_steps(&self) -> StepIndex {
        self.completed_steps
    }

    /// Returns the compensation results (populated after abort).
    #[must_use]
    pub fn compensation_results(&self) -> &[CompensationResult] {
        &self.compensation_results
    }

    /// Executes a forward step and registers its compensation.
    ///
    /// The forward action runs immediately. If it succeeds, the compensation
    /// closure is registered for potential rollback. If it fails, the saga
    /// enters the compensating state and runs all registered compensations
    /// in reverse order.
    ///
    /// The compensation closure should capture whatever context it needs
    /// to undo the forward action's effect (e.g., clone the resource ID
    /// before passing it to the step).
    ///
    /// # Errors
    ///
    /// Returns `SagaStepError` if the forward action fails. In that case,
    /// compensations have already been executed before this returns.
    pub fn step<T>(
        &mut self,
        description: &str,
        action: impl FnOnce() -> Result<T, String>,
        compensate: impl FnOnce() -> String + Send + 'static,
    ) -> Result<T, SagaStepError> {
        assert_eq!(
            self.state,
            SagaState::Running,
            "cannot add steps to a saga that is not Running"
        );

        let step_idx = self.completed_steps;

        match action() {
            Ok(value) => {
                self.compensations.push(CompensationEntry {
                    step: step_idx,
                    description: description.to_string(),
                    compensate: Box::new(compensate),
                });
                self.completed_steps += 1;
                Ok(value)
            }
            Err(msg) => {
                let err = SagaStepError {
                    step: step_idx,
                    description: description.to_string(),
                    message: msg,
                };
                self.run_compensations();
                Err(err)
            }
        }
    }

    /// Marks the saga as successfully completed.
    ///
    /// After completion, the registered compensations are dropped (they
    /// are no longer needed since all steps succeeded).
    ///
    /// # Panics
    ///
    /// Panics if the saga is not in `Running` state.
    pub fn complete(&mut self) {
        assert_eq!(
            self.state,
            SagaState::Running,
            "can only complete a Running saga"
        );
        self.state = SagaState::Completed;
        self.compensations.clear();
    }

    /// Explicitly aborts the saga, running compensations in reverse order.
    ///
    /// This is called when the caller wants to roll back, even if no step
    /// has failed. For example, when cancellation is requested.
    ///
    /// # Panics
    ///
    /// Panics if the saga is not in `Running` state.
    pub fn abort(&mut self) {
        assert_eq!(
            self.state,
            SagaState::Running,
            "can only abort a Running saga"
        );
        self.run_compensations();
    }

    /// Runs compensations in reverse order.
    fn run_compensations(&mut self) {
        self.state = SagaState::Compensating;
        let compensations: Vec<_> = self.compensations.drain(..).collect();
        for entry in compensations.into_iter().rev() {
            let result_desc = (entry.compensate)();
            self.compensation_results.push(CompensationResult {
                step: entry.step,
                description: entry.description,
                result: result_desc,
            });
        }
        self.state = SagaState::Aborted;
    }
}

impl Default for Saga {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Saga {
    fn drop(&mut self) {
        if self.state == SagaState::Running {
            if std::thread::panicking() {
                // Already unwinding — running user closures that might panic
                // would abort the process.  Mark as aborted without running
                // compensations; the caller is already handling an error.
                self.state = SagaState::Aborted;
                return;
            }
            self.run_compensations();
        }
    }
}

//
//   1. SpawnRequest  — originator → remote node
//   2. SpawnAck      — remote node → originator
//   3. CancelRequest — originator → remote node (or reverse for lease expiry)
//   4. ResultDelivery — remote node → originator
//   5. LeaseRenewal  — bidirectional heartbeat/renewal
//
// All messages carry the RemoteTaskId for correlation. While the remote
// idempotency record is retained, duplicate SpawnRequests with the same key are
// deduplicated by the remote node.

// ---------------------------------------------------------------------------
// Idempotency key
// ---------------------------------------------------------------------------

/// Idempotency key for bounded remote-spawn deduplication.
///
/// The originator generates a unique key per spawn request. The remote node
/// uses this to deduplicate retried requests (e.g., after network partition
/// recovery). Keys are 128-bit random values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdempotencyKey(u128);

impl IdempotencyKey {
    /// Generates a new random idempotency key from the context's entropy.
    #[must_use]
    pub fn generate(cx: &Cx) -> Self {
        let high = cx.random_u64();
        let low = cx.random_u64();
        Self((u128::from(high) << 64) | u128::from(low))
    }

    /// Creates an idempotency key from a raw value (for testing/deserialization).
    #[must_use]
    pub const fn from_raw(value: u128) -> Self {
        Self(value)
    }

    /// Returns the raw 128-bit value.
    #[must_use]
    pub const fn raw(self) -> u128 {
        self.0
    }
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IK-{:032x}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Protocol messages
// ---------------------------------------------------------------------------

/// Stable version identifier for the remote-service wire protocol.
///
/// Admission currently requires an exact version match. A future compatible
/// range can be introduced deliberately without silently accepting a peer that
/// may interpret lifecycle messages differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteProtocolVersion {
    major: u16,
    minor: u16,
}

impl RemoteProtocolVersion {
    /// Initial version of the named-computation remote-service protocol.
    pub const V1: Self = Self::new(1, 0);
    /// Listener protocol with authenticated-peer-scoped idempotency.
    ///
    /// A V2 listener reserves a key before handler dispatch, retains terminal
    /// outcomes for bounded replay, and refuses ambiguous in-flight retries.
    /// The guarantee is process-local and does not survive service restart.
    pub const V2: Self = Self::new(2, 0);
    /// Listener protocol with same-connection lifecycle controls.
    ///
    /// V3 retains V2's authenticated-peer-scoped idempotency contract and adds
    /// connection-owned cancellation and lease renewal. A V3 request must be
    /// handled by the session driver; it must never fall back to V1 execution.
    pub const V3: Self = Self::new(3, 0);
    /// Session protocol with deadlines relative to request publication.
    ///
    /// V4 retains V3's lifecycle and idempotency contract. The wire budget's
    /// `deadline_nanos` is a remaining duration, rebased onto the authenticated
    /// receiver's clock. V1–V3 retain their original absolute-clock encoding.
    /// Transit time cannot be measured between independent monotonic clocks;
    /// the origin must retain its own deadline and cancel or close the session
    /// when it expires. The caller then sees a cancellation of kind `Deadline`,
    /// not an expired lease. V4 is negotiated by exact version match.
    pub const V4: Self = Self::new(4, 0);

    #[cfg(feature = "tls")]
    const fn uses_session(self) -> bool {
        matches!((self.major, self.minor), (3 | 4, 0))
    }

    const fn uses_relative_deadline(self) -> bool {
        matches!((self.major, self.minor), (4, 0))
    }

    /// Creates a protocol version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns the major version.
    #[must_use]
    pub const fn major(self) -> u16 {
        self.major
    }

    /// Returns the minor version.
    #[must_use]
    pub const fn minor(self) -> u16 {
        self.minor
    }
}

impl fmt::Display for RemoteProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Peer metadata presented before remote protocol messages are dispatched.
///
/// The `peer_node` value is an asserted logical identity. A production network
/// adapter must bind it to an authenticated transport identity (for example, a
/// verified TLS certificate); this structure alone is not authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePeerHello {
    peer_node: NodeId,
    protocol_version: RemoteProtocolVersion,
    registry_fingerprint: ComputationRegistryFingerprint,
}

impl RemotePeerHello {
    /// Creates peer negotiation metadata.
    #[must_use]
    pub const fn new(
        peer_node: NodeId,
        protocol_version: RemoteProtocolVersion,
        registry_fingerprint: ComputationRegistryFingerprint,
    ) -> Self {
        Self {
            peer_node,
            protocol_version,
            registry_fingerprint,
        }
    }

    /// Asserted logical identity of the connecting peer.
    #[must_use]
    pub const fn peer_node(&self) -> &NodeId {
        &self.peer_node
    }

    /// Protocol version offered by the peer.
    #[must_use]
    pub const fn protocol_version(&self) -> RemoteProtocolVersion {
        self.protocol_version
    }

    /// Complete named-computation registry identity offered by the peer.
    #[must_use]
    pub const fn registry_fingerprint(&self) -> ComputationRegistryFingerprint {
        self.registry_fingerprint
    }
}

/// Fail-closed peer negotiation and dispatch diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemotePeerAdmissionError {
    /// The transport-authenticated peer has no capability grant.
    UnauthorizedPeer {
        /// Presented peer identity.
        peer: NodeId,
    },
    /// A certificate-bound peer was presented without a verified TLS stream.
    TlsAuthenticationRequired {
        /// Presented peer identity.
        peer: NodeId,
    },
    /// TLS admission was requested for a peer whose grant has no certificate pins.
    TlsIdentityNotConfigured {
        /// Presented peer identity.
        peer: NodeId,
    },
    /// The verified TLS session did not present a peer certificate.
    TlsPeerCertificateMissing {
        /// Presented peer identity.
        peer: NodeId,
    },
    /// The verified TLS peer certificate did not match the configured pin set.
    TlsPeerCertificateRejected {
        /// Presented peer identity.
        peer: NodeId,
        /// Pin-validation diagnostic.
        detail: String,
    },
    /// A TLS peer grant used an empty or report-only pin set.
    InvalidTlsPeerPinSet {
        /// Peer whose grant was rejected.
        peer: NodeId,
    },
    /// A configured grant names a computation absent from the registry.
    UnknownGrantedComputation {
        /// Name rejected while constructing the policy.
        computation: String,
    },
    /// The peer speaks a different remote-service protocol version.
    ProtocolVersionMismatch {
        /// Version accepted by this endpoint.
        accepted: RemoteProtocolVersion,
        /// Version presented by the peer.
        presented: RemoteProtocolVersion,
    },
    /// The peer advertises a different complete computation registry.
    RegistryFingerprintMismatch {
        /// Registry identity required by this endpoint.
        expected: ComputationRegistryFingerprint,
        /// Registry identity presented by the peer.
        presented: ComputationRegistryFingerprint,
    },
    /// The admitted peer lacks a capability grant for this computation.
    ComputationNotAuthorized {
        /// Admitted peer identity.
        peer: NodeId,
        /// Requested computation name.
        computation: String,
    },
}

impl fmt::Display for RemotePeerAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnauthorizedPeer { peer } => {
                write!(f, "remote peer is not capability-authorized: {peer}")
            }
            Self::TlsAuthenticationRequired { peer } => write!(
                f,
                "remote peer requires certificate-bound TLS admission: {peer}"
            ),
            Self::TlsIdentityNotConfigured { peer } => {
                write!(f, "remote peer has no certificate-bound TLS grant: {peer}")
            }
            Self::TlsPeerCertificateMissing { peer } => {
                write!(f, "remote TLS peer presented no certificate: {peer}")
            }
            Self::TlsPeerCertificateRejected { peer, detail } => write!(
                f,
                "remote TLS peer certificate was rejected for {peer}: {detail}"
            ),
            Self::InvalidTlsPeerPinSet { peer } => write!(
                f,
                "remote TLS peer grant requires a non-empty enforcing pin set: {peer}"
            ),
            Self::UnknownGrantedComputation { computation } => write!(
                f,
                "remote peer grant names an unregistered computation: {computation}"
            ),
            Self::ProtocolVersionMismatch {
                accepted,
                presented,
            } => write!(
                f,
                "remote protocol version mismatch: accepted {accepted}, presented {presented}"
            ),
            Self::RegistryFingerprintMismatch {
                expected,
                presented,
            } => write!(
                f,
                "remote computation registry mismatch: expected {expected}, presented {presented}"
            ),
            Self::ComputationNotAuthorized { peer, computation } => write!(
                f,
                "remote computation is not capability-authorized for {peer}: {computation}"
            ),
        }
    }
}

impl std::error::Error for RemotePeerAdmissionError {}

/// Capability policy applied after a network adapter authenticates a peer.
///
/// A policy starts with no grants. Each authorized peer receives an explicit
/// set of registered computation names. Admission additionally requires an
/// exact protocol version and complete registry fingerprint match.
#[derive(Clone, Debug)]
pub struct RemotePeerAdmissionPolicy {
    protocol_version: RemoteProtocolVersion,
    registry: ComputationSchemaRegistry,
    grants: BTreeMap<NodeId, RemotePeerGrant>,
}

#[derive(Clone, Debug)]
struct RemotePeerGrant {
    computations: BTreeSet<String>,
    #[cfg(feature = "tls")]
    tls_certificate_pins: Option<crate::tls::CertificatePinSet>,
}

impl RemotePeerAdmissionPolicy {
    /// Creates a fail-closed policy with no authorized peers.
    #[must_use]
    pub fn new(
        protocol_version: RemoteProtocolVersion,
        registry: ComputationSchemaRegistry,
    ) -> Self {
        Self {
            protocol_version,
            registry,
            grants: BTreeMap::new(),
        }
    }

    /// Grants one peer access to an explicit set of registered computations.
    ///
    /// Re-granting a peer replaces its prior set atomically. Unknown names are
    /// rejected before the policy is mutated.
    pub fn grant_peer<I, S>(
        &mut self,
        peer: NodeId,
        computations: I,
    ) -> Result<(), RemotePeerAdmissionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let computations = self.validate_computations(computations)?;
        self.grants.insert(
            peer,
            RemotePeerGrant {
                computations,
                #[cfg(feature = "tls")]
                tls_certificate_pins: None,
            },
        );
        Ok(())
    }

    /// Grants one peer certificate-bound access to registered computations.
    ///
    /// The pin set must be non-empty and enforcing. Admission is then possible
    /// only through [`Self::admit_tls_peer`], which obtains the presented leaf
    /// certificate from a successfully handshaken [`crate::tls::TlsStream`].
    /// Calling [`Self::admit`] for this peer fails closed, so an asserted
    /// [`RemotePeerHello::peer_node`] cannot bypass the transport binding.
    #[cfg(feature = "tls")]
    pub fn grant_tls_peer<I, S>(
        &mut self,
        peer: NodeId,
        certificate_pins: crate::tls::CertificatePinSet,
        computations: I,
    ) -> Result<(), RemotePeerAdmissionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if certificate_pins.is_empty() || !certificate_pins.is_enforcing() {
            return Err(RemotePeerAdmissionError::InvalidTlsPeerPinSet { peer });
        }
        let computations = self.validate_computations(computations)?;
        self.grants.insert(
            peer,
            RemotePeerGrant {
                computations,
                tls_certificate_pins: Some(certificate_pins),
            },
        );
        Ok(())
    }

    /// Builds the hello metadata for a node using this policy's wire contract.
    #[must_use]
    pub fn hello_for(&self, peer_node: NodeId) -> RemotePeerHello {
        RemotePeerHello::new(
            peer_node,
            self.protocol_version,
            self.registry.fingerprint(),
        )
    }

    /// Admits a peer and freezes its granted computation set for the session.
    pub fn admit(
        &self,
        hello: &RemotePeerHello,
    ) -> Result<RemotePeerSession, RemotePeerAdmissionError> {
        let grant = self.grant_for(hello)?;
        #[cfg(feature = "tls")]
        if grant.tls_certificate_pins.is_some() {
            return Err(RemotePeerAdmissionError::TlsAuthenticationRequired {
                peer: hello.peer_node().clone(),
            });
        }
        self.admit_grant(hello, grant)
    }

    /// Admits a certificate-bound peer from an established TLS session.
    ///
    /// The TLS acceptor must have completed certificate verification before
    /// this method is called. For inbound peers that means configuring mutual
    /// TLS; a server-only TLS session has no client certificate and is refused.
    #[cfg(feature = "tls")]
    pub fn admit_tls_peer<IO>(
        &self,
        hello: &RemotePeerHello,
        tls_stream: &crate::tls::TlsStream<IO>,
    ) -> Result<RemotePeerSession, RemotePeerAdmissionError> {
        let grant = self.grant_for(hello)?;
        let certificate_pins = grant.tls_certificate_pins.as_ref().ok_or_else(|| {
            RemotePeerAdmissionError::TlsIdentityNotConfigured {
                peer: hello.peer_node().clone(),
            }
        })?;
        let certificate_der = tls_stream.peer_leaf_certificate_der().ok_or_else(|| {
            RemotePeerAdmissionError::TlsPeerCertificateMissing {
                peer: hello.peer_node().clone(),
            }
        })?;
        let certificate = crate::tls::Certificate::from_der(certificate_der);
        // `validate` reports a mismatch as `Ok(false)` when the pin set is in
        // report-only mode; admission must fail closed on that value too,
        // independently of the grant-time enforcing-set check.
        let pinned = certificate_pins.validate(&certificate).map_err(|error| {
            RemotePeerAdmissionError::TlsPeerCertificateRejected {
                peer: hello.peer_node().clone(),
                detail: error.to_string(),
            }
        })?;
        if !pinned {
            return Err(RemotePeerAdmissionError::TlsPeerCertificateRejected {
                peer: hello.peer_node().clone(),
                detail: "peer certificate matches no pin in the grant's pin set".to_owned(),
            });
        }
        self.admit_grant(hello, grant)
    }

    fn validate_computations<I, S>(
        &self,
        computations: I,
    ) -> Result<BTreeSet<String>, RemotePeerAdmissionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut granted = BTreeSet::new();
        for computation in computations {
            let computation = computation.as_ref();
            if !self.registry.contains(computation) {
                return Err(RemotePeerAdmissionError::UnknownGrantedComputation {
                    computation: computation.to_owned(),
                });
            }
            granted.insert(computation.to_owned());
        }
        Ok(granted)
    }

    fn grant_for(
        &self,
        hello: &RemotePeerHello,
    ) -> Result<&RemotePeerGrant, RemotePeerAdmissionError> {
        let Some(grant) = self.grants.get(hello.peer_node()) else {
            return Err(RemotePeerAdmissionError::UnauthorizedPeer {
                peer: hello.peer_node().clone(),
            });
        };
        Ok(grant)
    }

    fn admit_grant(
        &self,
        hello: &RemotePeerHello,
        grant: &RemotePeerGrant,
    ) -> Result<RemotePeerSession, RemotePeerAdmissionError> {
        if hello.protocol_version() != self.protocol_version {
            return Err(RemotePeerAdmissionError::ProtocolVersionMismatch {
                accepted: self.protocol_version,
                presented: hello.protocol_version(),
            });
        }
        let expected_registry = self.registry.fingerprint();
        if hello.registry_fingerprint() != expected_registry {
            return Err(RemotePeerAdmissionError::RegistryFingerprintMismatch {
                expected: expected_registry,
                presented: hello.registry_fingerprint(),
            });
        }
        Ok(RemotePeerSession {
            peer_node: hello.peer_node().clone(),
            protocol_version: self.protocol_version,
            registry_fingerprint: expected_registry,
            granted_computations: grant.computations.clone(),
        })
    }
}

/// Immutable capability grant produced by successful peer admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePeerSession {
    peer_node: NodeId,
    protocol_version: RemoteProtocolVersion,
    registry_fingerprint: ComputationRegistryFingerprint,
    granted_computations: BTreeSet<String>,
}

impl RemotePeerSession {
    /// Authenticated logical peer identity bound by the network adapter.
    #[must_use]
    pub const fn peer_node(&self) -> &NodeId {
        &self.peer_node
    }

    /// Negotiated protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> RemoteProtocolVersion {
        self.protocol_version
    }

    /// Negotiated complete computation-registry identity.
    #[must_use]
    pub const fn registry_fingerprint(&self) -> ComputationRegistryFingerprint {
        self.registry_fingerprint
    }

    /// Checks a named computation against this session's frozen capability set.
    pub fn authorize_computation(
        &self,
        computation: &ComputationName,
    ) -> Result<(), RemotePeerAdmissionError> {
        if self.granted_computations.contains(computation.as_str()) {
            Ok(())
        } else {
            Err(RemotePeerAdmissionError::ComputationNotAuthorized {
                peer: self.peer_node.clone(),
                computation: computation.as_str().to_owned(),
            })
        }
    }

    /// Applies the session capability to a protocol message before dispatch.
    ///
    /// Only spawn requests select code. Lifecycle messages are correlated to a
    /// task created under an already-authorized spawn and remain governed by
    /// the remote task state machine.
    pub fn authorize_message(
        &self,
        message: &RemoteMessage,
    ) -> Result<(), RemotePeerAdmissionError> {
        match message {
            RemoteMessage::SpawnRequest(request) => {
                self.authorize_computation(&request.computation)
            }
            RemoteMessage::SpawnAck(_)
            | RemoteMessage::CancelRequest(_)
            | RemoteMessage::ResultDelivery(_)
            | RemoteMessage::LeaseRenewal(_) => Ok(()),
        }
    }
}

/// Caller-owned future produced by a registered remote computation.
///
/// The registry never spawns this future. The service connection or scope that
/// awaits [`RemoteComputationRegistry::dispatch`] therefore remains its
/// structured owner, and dropping that owner drops the computation future.
pub type RemoteComputationFuture =
    Pin<Box<dyn Future<Output = Result<RemoteOutcome, RemoteError>> + Send + 'static>>;

type RemoteComputationHandler =
    Arc<dyn Fn(Cx, RemoteComputationInvocation) -> RemoteComputationFuture + Send + Sync>;

/// Authenticated invocation passed to executable named-computation handlers.
///
/// `peer_node` comes from the admitted session, not from the request payload.
/// Handlers can therefore use it for authorization-aware diagnostics without
/// trusting a caller-controlled `origin_node` field.
#[derive(Clone, Debug)]
pub struct RemoteComputationInvocation {
    peer_node: NodeId,
    request: SpawnRequest,
}

impl RemoteComputationInvocation {
    /// Transport-authenticated peer that requested the computation.
    #[must_use]
    pub const fn peer_node(&self) -> &NodeId {
        &self.peer_node
    }

    /// Admitted spawn request.
    #[must_use]
    pub const fn request(&self) -> &SpawnRequest {
        &self.request
    }

    /// Consumes the invocation and returns its spawn request.
    #[must_use]
    pub fn into_request(self) -> SpawnRequest {
        self.request
    }
}

/// Failure returned before or during executable named-computation dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteComputationDispatchError {
    /// The admitted peer session did not authorize the requested computation.
    Admission(RemotePeerAdmissionError),
    /// The registered handler failed while executing the computation.
    Execution(RemoteError),
}

impl fmt::Display for RemoteComputationDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "remote computation admission failed: {error}"),
            Self::Execution(error) => write!(f, "remote computation execution failed: {error}"),
        }
    }
}

impl std::error::Error for RemoteComputationDispatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error),
            Self::Execution(error) => Some(error),
        }
    }
}

/// Executable, schema-identified registry for remote named computations.
///
/// Registration couples every handler name to a declared input/output schema
/// pair, so the complete registry fingerprint used during peer negotiation
/// describes the code-selection surface that can actually run. The handler is
/// still responsible for enforcing those declared schemas when it decodes and
/// encodes its raw bytes; registration does not silently choose a codec.
/// Dispatch requires an immutable admitted session and supplies an explicit
/// [`Cx`] clone to the handler. The registry does not spawn tasks or provide
/// ambient authority.
#[derive(Clone, Default)]
pub struct RemoteComputationRegistry {
    schemas: ComputationSchemaRegistry,
    handlers: BTreeMap<String, RemoteComputationHandler>,
}

impl fmt::Debug for RemoteComputationRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationRegistry")
            .field("schemas", &self.schemas)
            .field("handler_names", &self.handlers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl RemoteComputationRegistry {
    /// Creates an empty executable registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a `Cx`-threaded asynchronous named computation.
    ///
    /// `I` and `O` define the stable wire schemas advertised during peer
    /// negotiation. The handler receives the raw admitted invocation so the
    /// application remains explicit about its chosen serialization codec.
    pub fn register<I, O, F, Fut>(
        &mut self,
        name: impl Into<String>,
        handler: F,
    ) -> Result<(), ComputationSchemaRegistryError>
    where
        I: HasSchema,
        O: HasSchema,
        F: Fn(Cx, RemoteComputationInvocation) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<RemoteOutcome, RemoteError>> + Send + 'static,
    {
        let name = name.into();
        self.schemas.register_typed::<I, O>(name.clone())?;
        let erased = move |cx: Cx,
                           invocation: RemoteComputationInvocation|
              -> RemoteComputationFuture { Box::pin(handler(cx, invocation)) };
        self.handlers.insert(name, Arc::new(erased));
        Ok(())
    }

    /// Schema registry that must be used to build the peer-admission policy.
    #[must_use]
    pub const fn schema_registry(&self) -> &ComputationSchemaRegistry {
        &self.schemas
    }

    /// Number of executable named computations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    /// Returns true when no executable computation is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }

    /// Authorizes and executes one named-computation request.
    ///
    /// No handler is invoked until the session capability accepts the name.
    /// The returned future is awaited inline and is never detached.
    pub async fn dispatch(
        &self,
        cx: &Cx,
        session: &RemotePeerSession,
        request: SpawnRequest,
    ) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
        session
            .authorize_computation(&request.computation)
            .map_err(RemoteComputationDispatchError::Admission)?;
        let handler = self
            .handlers
            .get(request.computation.as_str())
            .ok_or_else(|| {
                RemoteComputationDispatchError::Execution(RemoteError::UnknownComputation(
                    request.computation.as_str().to_owned(),
                ))
            })?;
        let invocation = RemoteComputationInvocation {
            peer_node: session.peer_node().clone(),
            request,
        };
        handler(cx.clone(), invocation)
            .await
            .map_err(RemoteComputationDispatchError::Execution)
    }
}

/// Default maximum encoded request or response frame for the remote service.
pub const DEFAULT_REMOTE_SERVICE_MAX_FRAME_BYTES: usize = 64 * 1024;
/// Default deadline for an authenticated peer to send its first complete frame.
pub const DEFAULT_REMOTE_SERVICE_INITIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
/// Default V2/V3 terminal-outcome retention window for retry replay.
pub const DEFAULT_REMOTE_SERVICE_IDEMPOTENCY_RETENTION: Duration = Duration::from_secs(300);
/// Default V2/V3 retained/in-flight key cap per authenticated peer.
pub const DEFAULT_REMOTE_SERVICE_MAX_IDEMPOTENCY_RECORDS_PER_PEER: usize = 4096;

/// Bounded framing policy for one authenticated remote-service exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteServiceWireLimits {
    max_frame_bytes: usize,
}

impl RemoteServiceWireLimits {
    /// Creates a framing policy with the supplied encoded-frame limit.
    #[must_use]
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self { max_frame_bytes }
    }

    /// Maximum encoded request or response bytes, excluding the length prefix.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }
}

impl Default for RemoteServiceWireLimits {
    fn default() -> Self {
        Self::new(DEFAULT_REMOTE_SERVICE_MAX_FRAME_BYTES)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteServiceStrictIdEnvelope {
    kind: String,
    index: u32,
    generation: u32,
}

impl RemoteServiceStrictIdEnvelope {
    fn into_region<E>(self) -> Result<RegionId, E>
    where
        E: de::Error,
    {
        if self.kind != "RegionId" {
            return Err(E::custom(format!(
                "remote wire ID kind mismatch: expected \"RegionId\", got {:?}",
                self.kind
            )));
        }
        Ok(RegionId::from_arena(ArenaIndex::new(
            self.index,
            self.generation,
        )))
    }

    fn into_task<E>(self) -> Result<TaskId, E>
    where
        E: de::Error,
    {
        if self.kind != "TaskId" {
            return Err(E::custom(format!(
                "remote wire ID kind mismatch: expected \"TaskId\", got {:?}",
                self.kind
            )));
        }
        Ok(TaskId::from_arena(ArenaIndex::new(
            self.index,
            self.generation,
        )))
    }
}

fn deserialize_remote_service_region_id<'de, D>(deserializer: D) -> Result<RegionId, D::Error>
where
    D: serde::Deserializer<'de>,
{
    RemoteServiceStrictIdEnvelope::deserialize(deserializer)?.into_region()
}

fn deserialize_remote_service_task_id<'de, D>(deserializer: D) -> Result<TaskId, D::Error>
where
    D: serde::Deserializer<'de>,
{
    RemoteServiceStrictIdEnvelope::deserialize(deserializer)?.into_task()
}

const REMOTE_SERVICE_CANCEL_REASON_MAX_CAUSE_DEPTH: usize = 64;
const REMOTE_SERVICE_CANCEL_REASON_FIELDS: &[&str] = &[
    "kind",
    "origin_region",
    "origin_task",
    "timestamp",
    "message",
    "cause",
    "truncated",
    "truncated_at_depth",
];

struct RemoteServiceCancelReasonSeed {
    cause_depth: usize,
}

impl<'de> DeserializeSeed<'de> for RemoteServiceCancelReasonSeed {
    type Value = CancelReason;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.cause_depth > REMOTE_SERVICE_CANCEL_REASON_MAX_CAUSE_DEPTH {
            return Err(de::Error::custom(format!(
                "remote cancellation cause-chain depth {} exceeds maximum {}",
                self.cause_depth, REMOTE_SERVICE_CANCEL_REASON_MAX_CAUSE_DEPTH
            )));
        }
        deserializer.deserialize_map(RemoteServiceCancelReasonVisitor {
            cause_depth: self.cause_depth,
        })
    }
}

struct RemoteServiceOptionalCancelReasonSeed {
    cause_depth: usize,
}

impl<'de> DeserializeSeed<'de> for RemoteServiceOptionalCancelReasonSeed {
    type Value = Option<Box<CancelReason>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_option(RemoteServiceOptionalCancelReasonVisitor {
            cause_depth: self.cause_depth,
        })
    }
}

struct RemoteServiceOptionalCancelReasonVisitor {
    cause_depth: usize,
}

impl<'de> Visitor<'de> for RemoteServiceOptionalCancelReasonVisitor {
    type Value = Option<Box<CancelReason>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a null or strict remote cancellation reason")
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        RemoteServiceCancelReasonSeed {
            cause_depth: self.cause_depth,
        }
        .deserialize(deserializer)
        .map(Box::new)
        .map(Some)
    }
}

struct RemoteServiceCancelReasonVisitor {
    cause_depth: usize,
}

impl<'de> Visitor<'de> for RemoteServiceCancelReasonVisitor {
    type Value = CancelReason;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict remote cancellation reason")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut kind = None;
        let mut origin_region = None;
        let mut origin_task = None;
        let mut timestamp = None;
        let mut message = None;
        let mut cause = None;
        let mut truncated = None;
        let mut truncated_at_depth = None;

        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "kind" => {
                    if kind.is_some() {
                        return Err(de::Error::duplicate_field("kind"));
                    }
                    kind = Some(map.next_value::<CancelKind>()?);
                }
                "origin_region" => {
                    if origin_region.is_some() {
                        return Err(de::Error::duplicate_field("origin_region"));
                    }
                    origin_region = Some(
                        map.next_value::<RemoteServiceStrictIdEnvelope>()?
                            .into_region::<A::Error>()?,
                    );
                }
                "origin_task" => {
                    if origin_task.is_some() {
                        return Err(de::Error::duplicate_field("origin_task"));
                    }
                    origin_task = Some(
                        map.next_value::<Option<RemoteServiceStrictIdEnvelope>>()?
                            .map(|id| id.into_task::<A::Error>())
                            .transpose()?,
                    );
                }
                "timestamp" => {
                    if timestamp.is_some() {
                        return Err(de::Error::duplicate_field("timestamp"));
                    }
                    timestamp = Some(map.next_value::<Time>()?);
                }
                "message" => {
                    if message.is_some() {
                        return Err(de::Error::duplicate_field("message"));
                    }
                    message = Some(map.next_value::<Option<String>>()?);
                }
                "cause" => {
                    if cause.is_some() {
                        return Err(de::Error::duplicate_field("cause"));
                    }
                    cause = Some(map.next_value_seed(RemoteServiceOptionalCancelReasonSeed {
                        cause_depth: self.cause_depth.saturating_add(1),
                    })?);
                }
                "truncated" => {
                    if truncated.is_some() {
                        return Err(de::Error::duplicate_field("truncated"));
                    }
                    truncated = Some(map.next_value::<bool>()?);
                }
                "truncated_at_depth" => {
                    if truncated_at_depth.is_some() {
                        return Err(de::Error::duplicate_field("truncated_at_depth"));
                    }
                    truncated_at_depth = Some(map.next_value::<Option<usize>>()?);
                }
                _ => {
                    return Err(de::Error::unknown_field(
                        &field,
                        REMOTE_SERVICE_CANCEL_REASON_FIELDS,
                    ));
                }
            }
        }

        Ok(CancelReason {
            kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
            origin_region: origin_region
                .ok_or_else(|| de::Error::missing_field("origin_region"))?,
            origin_task: origin_task.ok_or_else(|| de::Error::missing_field("origin_task"))?,
            timestamp: timestamp.ok_or_else(|| de::Error::missing_field("timestamp"))?,
            message: message.ok_or_else(|| de::Error::missing_field("message"))?,
            cause: cause.ok_or_else(|| de::Error::missing_field("cause"))?,
            truncated: truncated.ok_or_else(|| de::Error::missing_field("truncated"))?,
            truncated_at_depth: truncated_at_depth
                .ok_or_else(|| de::Error::missing_field("truncated_at_depth"))?,
        })
    }
}

fn deserialize_remote_service_cancel_reason<'de, D>(
    deserializer: D,
) -> Result<CancelReason, D::Error>
where
    D: serde::Deserializer<'de>,
{
    RemoteServiceCancelReasonSeed { cause_depth: 1 }.deserialize(deserializer)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteServiceWireBudget {
    deadline_nanos: Option<u64>,
    poll_quota: u32,
    cost_quota: Option<u64>,
    priority: u8,
}

impl RemoteServiceWireBudget {
    fn from_budget_at(budget: Budget, version: RemoteProtocolVersion, origin_now: Time) -> Self {
        let mut wire = Self::from(budget);
        if version.uses_relative_deadline() {
            wire.deadline_nanos = budget
                .deadline
                .map(|deadline| deadline.duration_since(origin_now));
        }
        wire
    }

    #[cfg(feature = "tls")]
    fn into_budget_at(self, version: RemoteProtocolVersion, receiver_now: Time) -> Budget {
        let mut budget = Budget::from(self);
        if version.uses_relative_deadline() {
            budget.deadline = self
                .deadline_nanos
                .map(|remaining| receiver_now.saturating_add_nanos(remaining));
        }
        budget
    }
}

impl From<Budget> for RemoteServiceWireBudget {
    fn from(budget: Budget) -> Self {
        Self {
            deadline_nanos: budget.deadline.map(Time::as_nanos),
            poll_quota: budget.poll_quota,
            cost_quota: budget.cost_quota,
            priority: budget.priority,
        }
    }
}

impl From<RemoteServiceWireBudget> for Budget {
    fn from(budget: RemoteServiceWireBudget) -> Self {
        Self {
            deadline: budget.deadline_nanos.map(Time::from_nanos),
            poll_quota: budget.poll_quota,
            cost_quota: budget.cost_quota,
            priority: budget.priority,
        }
    }
}

/// Stable wire request for one authenticated named computation.
///
/// The authenticated origin is carried only in `hello`; the service rebuilds
/// [`SpawnRequest::origin_node`] from the admitted session instead of trusting
/// a second caller-controlled identity field. Runtime-local region and task IDs
/// retain their type-tagged serde representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteServiceWireRequest {
    hello: RemotePeerHello,
    remote_task_id: u64,
    computation: String,
    input: Vec<u8>,
    lease_secs: u64,
    lease_subsec_nanos: u32,
    idempotency_key_high: u64,
    idempotency_key_low: u64,
    budget: Option<RemoteServiceWireBudget>,
    #[serde(deserialize_with = "deserialize_remote_service_region_id")]
    origin_region: RegionId,
    #[serde(deserialize_with = "deserialize_remote_service_task_id")]
    origin_task: TaskId,
}

impl RemoteServiceWireRequest {
    /// Builds a wire request after checking the asserted hello identity agrees
    /// with the local spawn request.
    ///
    /// Finite V4 deadlines require [`Self::from_spawn_request_at`] because an
    /// absolute process-local instant cannot be interpreted without its clock.
    pub fn from_spawn_request(
        hello: RemotePeerHello,
        request: &SpawnRequest,
    ) -> Result<Self, RemoteComputationServiceError> {
        if hello.protocol_version().uses_relative_deadline()
            && request
                .budget
                .is_some_and(|budget| budget.deadline.is_some())
        {
            return Err(Self::missing_origin_clock());
        }
        Self::from_spawn_request_at(hello, request, Time::ZERO)
    }

    /// Builds a request using an explicit reading of the origin's clock.
    ///
    /// V4 encodes a saturating remaining duration, including zero for an
    /// expired deadline. Older versions preserve their absolute wire values.
    /// Construct finite V4 snapshots immediately before sending on a custom
    /// transport. Retrying native clients should instead use
    /// `RemoteComputationClient::start_session_from_spawn_request`, which
    /// accounts for connection, queue, and retry delays at the actual write.
    pub fn from_spawn_request_at(
        hello: RemotePeerHello,
        request: &SpawnRequest,
        origin_now: Time,
    ) -> Result<Self, RemoteComputationServiceError> {
        if hello.peer_node() != &request.origin_node {
            return Err(RemoteComputationServiceError::OriginIdentityMismatch {
                hello_peer: hello.peer_node().clone(),
                request_origin: request.origin_node.clone(),
            });
        }
        let idempotency_key = request.idempotency_key.raw();
        let idempotency_key_high = u64::try_from(idempotency_key >> 64)
            .expect("right-shifted u128 idempotency key fits u64");
        let idempotency_key_low = u64::try_from(idempotency_key & u128::from(u64::MAX))
            .expect("masked u128 idempotency key fits u64");
        let version = hello.protocol_version();
        Ok(Self {
            hello,
            remote_task_id: request.remote_task_id.raw(),
            computation: request.computation.as_str().to_owned(),
            input: request.input.data().to_vec(),
            lease_secs: request.lease.as_secs(),
            lease_subsec_nanos: request.lease.subsec_nanos(),
            idempotency_key_high,
            idempotency_key_low,
            budget: request
                .budget
                .map(|budget| RemoteServiceWireBudget::from_budget_at(budget, version, origin_now)),
            origin_region: request.origin_region,
            origin_task: request.origin_task,
        })
    }

    fn missing_origin_clock() -> RemoteComputationServiceError {
        RemoteComputationServiceError::Transport(io::Error::new(
            io::ErrorKind::InvalidInput,
            "finite V4 deadlines require the original SpawnRequest and its origin clock",
        ))
    }

    #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
    fn has_relative_deadline(&self) -> bool {
        self.hello.protocol_version().uses_relative_deadline()
            && self
                .budget
                .is_some_and(|budget| budget.deadline_nanos.is_some())
    }

    /// Peer negotiation metadata presented on the authenticated stream.
    #[must_use]
    pub const fn hello(&self) -> &RemotePeerHello {
        &self.hello
    }

    /// Correlation ID supplied by this delivery attempt.
    #[must_use]
    pub const fn remote_task_id(&self) -> RemoteTaskId {
        RemoteTaskId::from_raw(self.remote_task_id)
    }

    #[cfg(feature = "tls")]
    fn session_lease(&self) -> Option<Duration> {
        (self.lease_subsec_nanos < 1_000_000_000)
            .then(|| Duration::new(self.lease_secs, self.lease_subsec_nanos))
            .filter(|lease| !lease.is_zero())
    }

    #[cfg(feature = "tls")]
    fn into_spawn_request_at(self, receiver_now: Time) -> Result<SpawnRequest, String> {
        if self.lease_subsec_nanos >= 1_000_000_000 {
            return Err(format!(
                "remote service lease nanoseconds must be below 1000000000, got {}",
                self.lease_subsec_nanos
            ));
        }
        let origin_node = self.hello.peer_node().clone();
        let version = self.hello.protocol_version();
        let idempotency_key =
            (u128::from(self.idempotency_key_high) << 64) | u128::from(self.idempotency_key_low);
        Ok(SpawnRequest {
            remote_task_id: RemoteTaskId::from_raw(self.remote_task_id),
            computation: ComputationName::new(self.computation),
            input: RemoteInput::new(self.input),
            lease: Duration::new(self.lease_secs, self.lease_subsec_nanos),
            idempotency_key: IdempotencyKey::from_raw(idempotency_key),
            budget: self
                .budget
                .map(|budget| budget.into_budget_at(version, receiver_now)),
            origin_node,
            origin_region: self.origin_region,
            origin_task: self.origin_task,
        })
    }
}

/// Stable terminal-outcome representation used by the remote-service adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RemoteServiceWireOutcome {
    /// Handler returned serialized output bytes.
    Success(Vec<u8>),
    /// Handler returned an application failure.
    Failed(String),
    /// Handler completed through cancellation.
    Cancelled(#[serde(deserialize_with = "deserialize_remote_service_cancel_reason")] CancelReason),
    /// Handler reported a panic boundary.
    Panicked(String),
}

impl From<RemoteOutcome> for RemoteServiceWireOutcome {
    fn from(outcome: RemoteOutcome) -> Self {
        match outcome {
            RemoteOutcome::Success(payload) => Self::Success(payload),
            RemoteOutcome::Failed(message) => Self::Failed(message),
            RemoteOutcome::Cancelled(reason) => Self::Cancelled(reason),
            RemoteOutcome::Panicked(message) => Self::Panicked(message),
        }
    }
}

impl From<RemoteServiceWireOutcome> for RemoteOutcome {
    fn from(outcome: RemoteServiceWireOutcome) -> Self {
        match outcome {
            RemoteServiceWireOutcome::Success(payload) => Self::Success(payload),
            RemoteServiceWireOutcome::Failed(message) => Self::Failed(message),
            RemoteServiceWireOutcome::Cancelled(reason) => Self::Cancelled(reason),
            RemoteServiceWireOutcome::Panicked(message) => Self::Panicked(message),
        }
    }
}

/// Machine-readable refusal category returned before a handler result exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RemoteServiceRejectionCode {
    /// TLS identity, protocol version, registry identity, or peer grant failed.
    AdmissionDenied,
    /// The admission policy and executable handler registry do not match.
    ExecutableRegistryDrift,
    /// The admitted peer lacks capability for the requested computation.
    ComputationDenied,
    /// A decoded request contained invalid protocol field values.
    MalformedRequest,
    /// The selected handler returned a runtime execution error.
    ExecutionFailed,
    /// V2/V3 semantics were requested from an adapter lacking required lifecycle state.
    LifecycleUnavailable,
    /// Matching authenticated-peer request is still executing ambiguously.
    OperationInFlight,
    /// The authenticated peer reused a key for different computation input.
    IdempotencyConflict,
    /// The authenticated peer exhausted its bounded retained-key capacity.
    IdempotencyCapacity,
}

/// One fully flushed outcome or fail-closed refusal from the remote service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteServiceWireResponse {
    /// Authorized handler reached a terminal outcome.
    Outcome {
        /// Correlation ID supplied by the request.
        remote_task_id: u64,
        /// Serialized terminal outcome.
        outcome: RemoteServiceWireOutcome,
    },
    /// Request was refused before a terminal handler outcome existed.
    Rejected {
        /// Correlation ID supplied by the request.
        remote_task_id: u64,
        /// Stable rejection category.
        code: RemoteServiceRejectionCode,
        /// Human-readable diagnostic; callers must branch on `code`.
        diagnostic: String,
    },
}

impl RemoteServiceWireResponse {
    /// Correlation ID supplied by the request.
    #[must_use]
    pub const fn remote_task_id(&self) -> RemoteTaskId {
        let raw = match self {
            Self::Outcome { remote_task_id, .. } | Self::Rejected { remote_task_id, .. } => {
                *remote_task_id
            }
        };
        RemoteTaskId::from_raw(raw)
    }
}

/// Authenticated lifecycle command for one protocol V3 computation session.
///
/// Commands intentionally omit peer identity and idempotency data: the initial
/// request and its mutually authenticated TLS connection are the authority.
#[cfg(feature = "tls")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum RemoteServiceSessionCommand {
    /// Cancel the active computation with an attributed reason.
    Cancel {
        /// Active task correlation ID.
        remote_task_id: u64,
        /// Caller-supplied cancellation reason.
        #[serde(deserialize_with = "deserialize_remote_service_cancel_reason")]
        reason: CancelReason,
    },
    /// Replace the active lease with a duration measured from receipt.
    RenewLease {
        /// Active task correlation ID.
        remote_task_id: u64,
        /// Strictly increasing command sequence number.
        renewal_id: u64,
        /// Whole seconds in the requested lease.
        lease_secs: u64,
        /// Subsecond nanoseconds in the requested lease.
        lease_subsec_nanos: u32,
    },
}

#[cfg(feature = "tls")]
impl RemoteServiceSessionCommand {
    /// Correlation ID for the active computation.
    #[must_use]
    pub const fn remote_task_id(&self) -> RemoteTaskId {
        let raw = match self {
            Self::Cancel { remote_task_id, .. } | Self::RenewLease { remote_task_id, .. } => {
                *remote_task_id
            }
        };
        RemoteTaskId::from_raw(raw)
    }
}

/// Server event emitted by a protocol V3 computation session.
#[cfg(feature = "tls")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum RemoteServiceSessionEvent {
    /// The operation is admitted and its child task is session-owned.
    Accepted {
        /// Active task correlation ID.
        remote_task_id: u64,
    },
    /// A numbered lease renewal became the active deadline.
    LeaseRenewed {
        /// Active task correlation ID.
        remote_task_id: u64,
        /// Command sequence number being acknowledged.
        renewal_id: u64,
        /// Whole seconds in the granted lease.
        lease_secs: u64,
        /// Subsecond nanoseconds in the granted lease.
        lease_subsec_nanos: u32,
    },
    /// A control frame was refused without mutating the active computation.
    CommandRejected {
        /// Correlation ID presented by the refused command.
        remote_task_id: u64,
        /// Renewal sequence number, when the command was a renewal.
        renewal_id: Option<u64>,
        /// Stable human-readable refusal diagnostic.
        diagnostic: String,
    },
    /// The operation reached its only terminal response.
    Terminal {
        /// Existing V1/V2 terminal representation, kept byte-stable itself.
        response: RemoteServiceWireResponse,
    },
}

#[cfg(feature = "tls")]
impl RemoteServiceSessionEvent {
    /// Correlation ID for the active computation.
    #[must_use]
    pub const fn remote_task_id(&self) -> RemoteTaskId {
        match self {
            Self::Accepted { remote_task_id }
            | Self::LeaseRenewed { remote_task_id, .. }
            | Self::CommandRejected { remote_task_id, .. } => {
                RemoteTaskId::from_raw(*remote_task_id)
            }
            Self::Terminal { response } => response.remote_task_id(),
        }
    }
}

#[cfg(feature = "tls")]
#[derive(Clone, Debug)]
struct CachedExecutionRejection {
    canonical_task_id: RemoteTaskId,
    diagnostic: String,
    expires_at: Time,
    #[cfg(not(target_arch = "wasm32"))]
    recovery: Option<RemoteServiceRejectionRecoveryMetadata>,
}

// Copy only the publication boundary. Retaining the reservation itself would
// retain task state and create a cycle back through the idempotency cache.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug)]
struct RemoteServiceRejectionRecoveryMetadata {
    generation: Arc<()>,
    clock: Option<crate::time::TimerDriverHandle>,
    max_frame_bytes: usize,
    session_envelope: bool,
}

#[cfg(feature = "tls")]
struct RemoteServicePeerIdempotency {
    store: IdempotencyStore,
    execution_rejections: DetHashMap<IdempotencyKey, CachedExecutionRejection>,
    // A peer may reuse both its key and task ID after terminal retention.
    reservations: DetHashMap<IdempotencyKey, Arc<()>>,
}

#[cfg(feature = "tls")]
impl RemoteServicePeerIdempotency {
    fn new(retention: Duration) -> Self {
        Self {
            store: IdempotencyStore::new(retention),
            execution_rejections: DetHashMap::default(),
            reservations: DetHashMap::default(),
        }
    }

    fn evict_expired(
        &mut self,
        key: &IdempotencyKey,
        now: Time,
    ) -> Option<CachedExecutionRejection> {
        if self.store.entries.get(key).is_some_and(|record| {
            record.outcome.is_some() && record.expires_at.is_some_and(|expiry| now >= expiry)
        }) {
            self.store.entries.remove(key);
        }
        if self
            .execution_rejections
            .get(key)
            .is_some_and(|rejection| now >= rejection.expires_at)
        {
            return self.execution_rejections.remove(key);
        }
        None
    }

    fn is_empty(&self) -> bool {
        self.store.len() == 0 && self.execution_rejections.is_empty()
    }

    fn key_expiry(&self, key: &IdempotencyKey) -> Option<Time> {
        self.store
            .entries
            .get(key)
            .filter(|record| record.outcome.is_some())
            .and_then(|record| record.expires_at)
            .into_iter()
            .chain(
                self.execution_rejections
                    .get(key)
                    .map(|rejection| rejection.expires_at),
            )
            .min()
    }
}

#[cfg(feature = "tls")]
struct RemoteServiceIdempotencyInner {
    peers: BTreeMap<NodeId, RemoteServicePeerIdempotency>,
    /// At most one expiry per retained peer/key; in-flight reservations have
    /// none. The index avoids rescanning every peer for each terminal expiry.
    expiries: BTreeSet<(Time, NodeId, u128)>,
}

#[cfg(feature = "tls")]
impl RemoteServiceIdempotencyInner {
    fn next_expiry(&self) -> Option<Time> {
        self.expiries.first().map(|(expiry, _, _)| *expiry)
    }

    fn record_expiry(
        &mut self,
        peer: &NodeId,
        key: IdempotencyKey,
        previous: Option<Time>,
        next: Option<Time>,
    ) -> bool {
        let previous_first = self.next_expiry();
        if previous != next {
            if let Some(previous) = previous {
                self.expiries.remove(&(previous, peer.clone(), key.raw()));
            }
            if let Some(next) = next {
                self.expiries.insert((next, peer.clone(), key.raw()));
            }
        }
        self.next_expiry()
            .is_some_and(|next| previous_first.is_none_or(|previous| next < previous))
    }

    fn evict_expired(
        &mut self,
        now: Time,
        retired: &mut Vec<CachedExecutionRejection>,
    ) -> Option<Time> {
        while self.next_expiry().is_some_and(|next| now >= next) {
            let Some((_, peer, raw_key)) = self.expiries.pop_first() else {
                break;
            };
            let Some(peer_state) = self.peers.get_mut(&peer) else {
                continue;
            };
            let key = IdempotencyKey::from_raw(raw_key);
            if let Some(rejection) = peer_state.evict_expired(&key, now) {
                retired.push(rejection);
            }
            if peer_state.is_empty() {
                self.peers.remove(&peer);
            } else if let Some(next) = peer_state.key_expiry(&key) {
                // A rejection and a subsequently refreshed outcome can have
                // different deadlines. Keep only the next one indexed.
                self.expiries.insert((next, peer, raw_key));
            }
        }
        self.next_expiry()
    }
}

#[cfg(feature = "tls")]
#[derive(Clone)]
struct RemoteServiceIdempotency {
    inner: Arc<Mutex<RemoteServiceIdempotencyInner>>,
    expiry_changed: Arc<crate::sync::Notify>,
    retention: Duration,
    max_records_per_peer: usize,
}

#[cfg(feature = "tls")]
fn remote_service_idempotency_now(cx: &Cx) -> Time {
    // A driverless owner must not borrow the poller's clock through Cx::now:
    // expiry waits use the process wall clock in that case.
    cx.timer_driver()
        .map_or_else(crate::time::raw_wall_now, |clock| clock.now())
}

#[cfg(feature = "tls")]
enum RemoteServiceIdempotencyAdmission {
    Execute,
    CachedOutcome(RemoteOutcome),
    CachedExecutionRejection(String),
    InFlight,
    Conflict,
    Capacity,
}

#[cfg(feature = "tls")]
impl RemoteServiceIdempotency {
    fn new(retention: Duration, max_records_per_peer: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RemoteServiceIdempotencyInner {
                peers: BTreeMap::new(),
                expiries: BTreeSet::new(),
            })),
            expiry_changed: Arc::new(crate::sync::Notify::new()),
            retention,
            max_records_per_peer,
        }
    }

    fn admit(
        &self,
        peer: &NodeId,
        request: &SpawnRequest,
        now: Time,
    ) -> RemoteServiceIdempotencyAdmission {
        // Declare retired values before the guard so every early return releases
        // the lock before dropping a retained clock or its timer wakers.
        let mut retired = Vec::new();
        let mut inner = self.inner.lock();
        // Retain lazy eviction for adapters without a listener, and free all
        // peers whose terminal retention has elapsed before admitting more work.
        let _ = inner.evict_expired(now, &mut retired);
        let peer_state = inner
            .peers
            .entry(peer.clone())
            .or_insert_with(|| RemoteServicePeerIdempotency::new(self.retention));

        let key = request.idempotency_key;
        if !peer_state.store.entries.contains_key(&key)
            && peer_state.store.len() >= self.max_records_per_peer
        {
            return RemoteServiceIdempotencyAdmission::Capacity;
        }

        let remote_task_id = request.remote_task_id;
        let fingerprint = IdempotencyRequestFingerprint::from_spawn_request(request);
        match peer_state
            .store
            .check_and_record(key, remote_task_id, fingerprint, now)
        {
            DedupDecision::New => {
                peer_state.reservations.insert(key, Arc::new(()));
                RemoteServiceIdempotencyAdmission::Execute
            }
            DedupDecision::Conflict => RemoteServiceIdempotencyAdmission::Conflict,
            DedupDecision::Duplicate(record) => {
                let Some(outcome) = record.outcome else {
                    return RemoteServiceIdempotencyAdmission::InFlight;
                };
                if let Some(rejection) = peer_state.execution_rejections.get(&key)
                    && rejection.canonical_task_id == record.remote_task_id
                    && now < rejection.expires_at
                {
                    return RemoteServiceIdempotencyAdmission::CachedExecutionRejection(
                        rejection.diagnostic.clone(),
                    );
                }
                RemoteServiceIdempotencyAdmission::CachedOutcome(outcome)
            }
        }
    }

    fn complete_outcome(
        &self,
        peer: &NodeId,
        key: IdempotencyKey,
        canonical_task_id: RemoteTaskId,
        outcome: RemoteOutcome,
        now: Time,
    ) -> bool {
        self.complete_terminal(
            RemoteServiceTerminalCommit::Outcome {
                peer: peer.clone(),
                key,
                canonical_task_id,
                outcome,
            },
            now,
            None,
        )
    }

    fn complete_execution_rejection(
        &self,
        peer: &NodeId,
        key: IdempotencyKey,
        canonical_task_id: RemoteTaskId,
        diagnostic: String,
        now: Time,
    ) -> bool {
        self.complete_terminal(
            RemoteServiceTerminalCommit::ExecutionRejection {
                peer: peer.clone(),
                key,
                canonical_task_id,
                diagnostic,
            },
            now,
            None,
        )
    }

    fn complete_terminal(
        &self,
        commit: RemoteServiceTerminalCommit,
        now: Time,
        reservation: Option<&RemoteServiceReservation>,
    ) -> bool {
        let (peer, key, canonical_task_id, outcome, rejection) = match commit {
            RemoteServiceTerminalCommit::Outcome {
                peer,
                key,
                canonical_task_id,
                outcome,
            } => (peer, key, canonical_task_id, outcome, None),
            RemoteServiceTerminalCommit::ExecutionRejection {
                peer,
                key,
                canonical_task_id,
                diagnostic,
            } => (
                peer,
                key,
                canonical_task_id,
                RemoteOutcome::Failed(diagnostic.clone()),
                Some(diagnostic),
            ),
            RemoteServiceTerminalCommit::Reserved { commit, guard } => {
                let completed = self.complete_terminal(*commit, now, Some(guard.as_ref()));
                drop(guard);
                return completed;
            }
        };
        let mut inner = self.inner.lock();
        let Some(peer_state) = inner.peers.get_mut(&peer) else {
            return false;
        };
        // Fence both normal publication and abandoned-exchange cleanup. A
        // delayed guard cannot overwrite a completed or re-admitted request.
        if let Some(reservation) = reservation
            && !peer_state
                .reservations
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &reservation.generation))
        {
            return false;
        }
        let previous_expiry = peer_state.key_expiry(&key);
        let completed = peer_state
            .store
            .complete(&key, canonical_task_id, outcome, now);
        if completed {
            peer_state.reservations.remove(&key);
        }
        let retired = if completed && let Some(diagnostic) = rejection {
            peer_state.execution_rejections.insert(
                key,
                CachedExecutionRejection {
                    canonical_task_id,
                    diagnostic,
                    expires_at: now + self.retention,
                    #[cfg(not(target_arch = "wasm32"))]
                    recovery: reservation.map(|reservation| {
                        RemoteServiceRejectionRecoveryMetadata {
                            generation: Arc::clone(&reservation.generation),
                            clock: reservation.clock.clone(),
                            max_frame_bytes: reservation.max_frame_bytes,
                            session_envelope: reservation.session_envelope,
                        }
                    }),
                },
            )
        } else {
            None
        };
        let next_expiry = peer_state.key_expiry(&key);
        let notify = completed && inner.record_expiry(&peer, key, previous_expiry, next_expiry);
        drop(inner);
        drop(retired);
        if notify {
            self.expiry_changed.notify_one();
        }
        completed
    }

    fn protect_in_flight(
        &self,
        cx: &Cx,
        peer: &NodeId,
        request: &SpawnRequest,
        max_frame_bytes: usize,
        session_envelope: bool,
    ) -> Arc<RemoteServiceReservation> {
        let generation =
            Arc::clone(&self.inner.lock().peers[peer].reservations[&request.idempotency_key]);
        Arc::new(RemoteServiceReservation {
            state: self.clone(),
            peer: peer.clone(),
            key: request.idempotency_key,
            canonical_task_id: request.remote_task_id,
            generation,
            clock: cx.timer_driver(),
            max_frame_bytes,
            session_envelope,
            task: Mutex::new(RemoteServiceRetainedTask::Unstarted),
            task_changed: crate::sync::Notify::new(),
        })
    }

    fn reservation_is_current(
        &self,
        peer: &NodeId,
        key: IdempotencyKey,
        generation: &Arc<()>,
    ) -> bool {
        self.inner
            .lock()
            .peers
            .get(peer)
            .and_then(|peer| peer.reservations.get(&key))
            .is_some_and(|current| Arc::ptr_eq(current, generation))
    }

    /// Runs inside the listener's accept wait, using one retained timer and no
    /// background task. A quiet service releases cached input/outcome bytes at
    /// their terminal expiry even if no peer ever connects again.
    #[cfg(not(target_arch = "wasm32"))]
    async fn maintain_expiry(&self, cx: &Cx) {
        let clock = cx.timer_driver();
        loop {
            // notify_one stores a permit if completion races this condition
            // check and the first poll, so the first deadline cannot be lost.
            let mut changed = core::pin::pin!(self.expiry_changed.notified());
            let now = clock.as_ref().map_or_else(
                crate::time::raw_wall_now,
                crate::time::TimerDriverHandle::now,
            );
            let mut retired = Vec::new();
            let deadline = self.inner.lock().evict_expired(now, &mut retired);
            drop(retired);
            let mut timer = deadline.map(|deadline| match &clock {
                Some(clock) => crate::time::Sleep::with_timer_driver(deadline, clock.clone()),
                None => crate::time::Sleep::with_wall_clock(deadline),
            });

            std::future::poll_fn(|task_cx| {
                if changed.as_mut().poll(task_cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
                match timer.as_mut() {
                    Some(timer) => Pin::new(timer).poll_deadline(task_cx),
                    None => std::task::Poll::Pending,
                }
            })
            .await;
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
type RemoteServiceTaskHandle =
    crate::runtime::TaskHandle<Result<RemoteOutcome, RemoteComputationDispatchError>>;

#[cfg(feature = "tls")]
type RemoteServiceJoined =
    Result<Result<RemoteOutcome, RemoteComputationDispatchError>, crate::runtime::JoinError>;

#[cfg(feature = "tls")]
enum RemoteServiceRetainedTask {
    Unstarted,
    #[cfg(not(target_arch = "wasm32"))]
    Starting,
    #[cfg(not(target_arch = "wasm32"))]
    ExchangeOwned,
    #[cfg(not(target_arch = "wasm32"))]
    Transferred(RemoteServiceTaskHandle),
    #[cfg(not(target_arch = "wasm32"))]
    Joining,
    Terminal(RemoteServiceJoined),
}

/// The exchange and a child finalizer share this reservation. An abandoned
/// exchange begins terminal retention only on their last drop; transport loss
/// must not allow duplicate execution while the original descendants still run.
#[cfg(feature = "tls")]
struct RemoteServiceReservation {
    state: RemoteServiceIdempotency,
    peer: NodeId,
    key: IdempotencyKey,
    canonical_task_id: RemoteTaskId,
    generation: Arc<()>,
    clock: Option<crate::time::TimerDriverHandle>,
    max_frame_bytes: usize,
    session_envelope: bool,
    task: Mutex<RemoteServiceRetainedTask>,
    task_changed: crate::sync::Notify,
}

#[cfg(feature = "tls")]
impl RemoteServiceReservation {
    fn set_task(&self, task: RemoteServiceRetainedTask) {
        // A transferred handle can own user wakers. Retire the previous value
        // and wake the finalizer only after releasing the bookkeeping lock.
        let previous = std::mem::replace(&mut *self.task.lock(), task);
        drop(previous);
        self.task_changed.notify_one();
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn starting(&self) {
        self.set_task(RemoteServiceRetainedTask::Starting);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_refused(&self) {
        self.set_task(RemoteServiceRetainedTask::Unstarted);
    }

    /// The exchange either already observed the exact native result or hands
    /// over its unconsumed handle before awaiting child close. There is one
    /// join owner at a time; no polling or user waker callback holds our lock.
    #[cfg(not(target_arch = "wasm32"))]
    async fn finish_task(&self) {
        loop {
            let changed = self.task_changed.notified();
            let transferred = {
                let mut slot = self.task.lock();
                match &*slot {
                    RemoteServiceRetainedTask::Unstarted
                    | RemoteServiceRetainedTask::Terminal(_) => return,
                    RemoteServiceRetainedTask::Transferred(_) => {
                        match std::mem::replace(&mut *slot, RemoteServiceRetainedTask::Joining) {
                            RemoteServiceRetainedTask::Transferred(task) => Some(task),
                            _ => unreachable!("the transferred handle is held under its slot lock"),
                        }
                    }
                    RemoteServiceRetainedTask::Starting
                    | RemoteServiceRetainedTask::ExchangeOwned
                    | RemoteServiceRetainedTask::Joining => None,
                }
            };
            if let Some(mut task) = transferred {
                // The handler's post-lock retirement opens its barrier
                // independently of this finalizer, even on one worker.
                let joined = std::future::poll_fn(|cx| task.poll_join(cx)).await;
                self.set_task(RemoteServiceRetainedTask::Terminal(joined));
                return;
            }
            changed.await;
        }
    }
}

/// Keeps the native join handle exclusively with the exchange until completion
/// or abandonment. Drop transfers it to the already-enrolled async finalizer.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct RemoteServicePendingTask {
    task: Option<RemoteServiceTaskHandle>,
    reservation: Option<Arc<RemoteServiceReservation>>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteServicePendingTask {
    fn new(
        task: RemoteServiceTaskHandle,
        reservation: Option<&Arc<RemoteServiceReservation>>,
    ) -> Self {
        if let Some(reservation) = reservation {
            reservation.set_task(RemoteServiceRetainedTask::ExchangeOwned);
        }
        Self {
            task: Some(task),
            reservation: reservation.cloned(),
        }
    }

    fn poll_join(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<RemoteServiceJoined> {
        let Some(task) = self.task.as_mut() else {
            return std::task::Poll::Ready(Err(crate::runtime::JoinError::PolledAfterCompletion));
        };
        match task.poll_join(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(joined) => {
                if let Some(reservation) = &self.reservation {
                    reservation.set_task(RemoteServiceRetainedTask::Terminal(joined.clone()));
                }
                drop(self.task.take());
                std::task::Poll::Ready(joined)
            }
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Drop for RemoteServicePendingTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.take()
            && let Some(reservation) = &self.reservation
        {
            reservation.set_task(RemoteServiceRetainedTask::Transferred(task));
        }
    }
}

#[cfg(feature = "tls")]
impl Drop for RemoteServiceReservation {
    fn drop(&mut self) {
        if !self
            .state
            .reservation_is_current(&self.peer, self.key, &self.generation)
        {
            return;
        }
        let slot = std::mem::replace(self.task.get_mut(), RemoteServiceRetainedTask::Unstarted);
        let published = match slot {
            RemoteServiceRetainedTask::Terminal(joined) => Some(joined),
            // A forcibly abandoned finalizer may not have consumed a transferred
            // result. Recover it if already published; never poll or block here.
            #[cfg(not(target_arch = "wasm32"))]
            RemoteServiceRetainedTask::Transferred(mut task) => match task.try_join() {
                Ok(Some(result)) => Some(Ok(result)),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            },
            _ => None,
        };
        let terminal = published
            .map(remote_service_joined_outcome)
            .unwrap_or_else(|| {
                Err(RemoteComputationDispatchError::Execution(
                    RemoteError::TransportError(
                        "remote computation exchange ended before terminal publication".to_owned(),
                    ),
                ))
            });
        let (response, commit) = match terminal {
            Ok(outcome) => (
                RemoteServiceWireResponse::Outcome {
                    remote_task_id: self.canonical_task_id.raw(),
                    outcome: outcome.clone().into(),
                },
                RemoteServiceTerminalCommit::Outcome {
                    peer: self.peer.clone(),
                    key: self.key,
                    canonical_task_id: self.canonical_task_id,
                    outcome,
                },
            ),
            Err(error) => {
                let diagnostic = error.to_string();
                (
                    RemoteServiceWireResponse::Rejected {
                        remote_task_id: self.canonical_task_id.raw(),
                        code: RemoteServiceRejectionCode::ExecutionFailed,
                        diagnostic: diagnostic.clone(),
                    },
                    RemoteServiceTerminalCommit::ExecutionRejection {
                        peer: self.peer.clone(),
                        key: self.key,
                        canonical_task_id: self.canonical_task_id,
                        diagnostic,
                    },
                )
            }
        };
        // Abandoned and delivered results obey the same bounded-cache policy.
        let (_, commit, _) = remote_service_prepare_terminal_encoding(
            response,
            Some(commit),
            self.max_frame_bytes,
            self.session_envelope,
        );
        let now = self.clock.as_ref().map_or_else(
            crate::time::raw_wall_now,
            crate::time::TimerDriverHandle::now,
        );
        if let Some(commit) = commit {
            let _ = self.state.complete_terminal(commit, now, Some(self));
        }
    }
}

/// Local failure while constructing or transporting a remote-service exchange.
#[derive(Debug)]
pub enum RemoteComputationServiceError {
    /// A zero-byte frame limit cannot admit any encoded request.
    InvalidFrameLimit,
    /// Client hello and spawn metadata asserted different logical origins.
    OriginIdentityMismatch {
        /// Origin asserted by the peer hello.
        hello_peer: NodeId,
        /// Origin carried by the spawn request.
        request_origin: NodeId,
    },
    /// Established transport failed while reading or fully flushing a frame.
    Transport(io::Error),
    /// Tagged request or response could not be serialized or decoded.
    Serialization(serde_json::Error),
    /// An encoded outbound frame exceeded the configured byte limit.
    FrameTooLarge {
        /// Maximum encoded bytes permitted for this exchange.
        max_frame_bytes: usize,
    },
    /// Peer closed the stream before one complete frame arrived.
    UnexpectedEof,
    /// Authenticated peer did not send one complete initial request in time.
    InitialFrameTimeout {
        /// Configured bound for the first framed request.
        timeout: Duration,
    },
    /// Listener-owned V2/V3 state disappeared before terminal publication.
    IdempotencyStateLost,
}

impl fmt::Display for RemoteComputationServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLimit => write!(f, "remote service frame limit must be nonzero"),
            Self::OriginIdentityMismatch {
                hello_peer,
                request_origin,
            } => write!(
                f,
                "remote service origin mismatch: hello {hello_peer}, request {request_origin}"
            ),
            Self::Transport(error) => write!(f, "remote service transport error: {error}"),
            Self::Serialization(error) => {
                write!(f, "remote service serialization error: {error}")
            }
            Self::FrameTooLarge { max_frame_bytes } => write!(
                f,
                "remote service encoded frame exceeds {max_frame_bytes}-byte limit"
            ),
            Self::UnexpectedEof => write!(f, "remote service peer closed before a complete frame"),
            Self::InitialFrameTimeout { timeout } => write!(
                f,
                "remote service peer did not send an initial frame within {timeout:?}"
            ),
            Self::IdempotencyStateLost => {
                write!(f, "remote service idempotency state lost before completion")
            }
        }
    }
}

impl std::error::Error for RemoteComputationServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Serialization(error) => Some(error),
            Self::InvalidFrameLimit
            | Self::OriginIdentityMismatch { .. }
            | Self::FrameTooLarge { .. }
            | Self::UnexpectedEof
            | Self::InitialFrameTimeout { .. }
            | Self::IdempotencyStateLost => None,
        }
    }
}

#[cfg(feature = "tls")]
struct RemoteServiceFrameWriter {
    encoded: Vec<u8>,
    max_frame_bytes: usize,
    exceeded: bool,
}

#[cfg(feature = "tls")]
impl RemoteServiceFrameWriter {
    fn new(max_frame_bytes: usize) -> Self {
        Self {
            encoded: Vec::new(),
            max_frame_bytes,
            exceeded: false,
        }
    }

    fn into_encoded(self) -> Vec<u8> {
        self.encoded
    }
}

#[cfg(feature = "tls")]
impl io::Write for RemoteServiceFrameWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.max_frame_bytes.saturating_sub(self.encoded.len()) {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote service encoded frame exceeds configured limit",
            ));
        }
        self.encoded.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "tls")]
fn remote_service_framed<IO>(
    stream: IO,
    limits: RemoteServiceWireLimits,
) -> Result<Framed<IO, LengthDelimitedCodec>, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    if limits.max_frame_bytes == 0 {
        return Err(RemoteComputationServiceError::InvalidFrameLimit);
    }
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(limits.max_frame_bytes)
        .big_endian()
        .new_codec();
    Ok(Framed::new(stream, codec).with_max_buffer_len(limits.max_frame_bytes.saturating_add(4)))
}

#[cfg(feature = "tls")]
async fn read_remote_service_frame<T, IO>(
    _cx: &Cx,
    framed: &mut Framed<IO, LengthDelimitedCodec>,
) -> Result<T, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    T: DeserializeOwned,
{
    let frame = framed
        .next()
        .await
        .ok_or(RemoteComputationServiceError::UnexpectedEof)?
        .map_err(RemoteComputationServiceError::Transport)?;
    serde_json::from_slice(&frame).map_err(RemoteComputationServiceError::Serialization)
}

#[cfg(feature = "tls")]
fn encode_remote_service_frame<T>(
    value: &T,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, RemoteComputationServiceError>
where
    T: Serialize + ?Sized,
{
    let mut writer = RemoteServiceFrameWriter::new(max_frame_bytes);
    if let Err(error) = serde_json::to_writer(&mut writer, value) {
        if writer.exceeded {
            return Err(RemoteComputationServiceError::FrameTooLarge { max_frame_bytes });
        }
        return Err(RemoteComputationServiceError::Serialization(error));
    }
    Ok(writer.into_encoded())
}

#[cfg(feature = "tls")]
async fn send_remote_service_frame<IO>(
    _cx: &Cx,
    framed: &mut Framed<IO, LengthDelimitedCodec>,
    encoded: &[u8],
) -> Result<(), RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    framed
        .send(BytesMut::from(encoded))
        .map_err(RemoteComputationServiceError::Transport)?;
    std::future::poll_fn(|task_cx| framed.poll_flush(task_cx))
        .await
        .map_err(RemoteComputationServiceError::Transport)
}

#[cfg(feature = "tls")]
async fn write_remote_service_frame<T, IO>(
    cx: &Cx,
    framed: &mut Framed<IO, LengthDelimitedCodec>,
    value: &T,
    max_frame_bytes: usize,
) -> Result<(), RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    T: Serialize + ?Sized + Sync,
{
    let encoded = encode_remote_service_frame(value, max_frame_bytes)?;
    send_remote_service_frame(cx, framed, &encoded).await
}

/// Protocol or transport failure while driving one V3 computation session.
#[cfg(feature = "tls")]
#[derive(Debug)]
#[non_exhaustive]
pub enum RemoteServiceSessionError {
    /// A session was started with a request that did not negotiate V3.
    WrongProtocol {
        /// Protocol version supplied by the request.
        presented: RemoteProtocolVersion,
    },
    /// A renewal duration was zero or otherwise not representable on the wire.
    InvalidLease,
    /// The peer emitted an event that is invalid at the current session phase.
    UnexpectedEvent {
        /// Event kind required by the current operation.
        expected: &'static str,
    },
    /// A command or event referred to a different task on the authenticated stream.
    TaskMismatch {
        /// Active task ID.
        expected: u64,
        /// Received task ID.
        actual: u64,
    },
    /// A renewal acknowledgement did not match the outstanding command.
    RenewalMismatch {
        /// Outstanding renewal sequence number.
        expected: u64,
        /// Received renewal sequence number.
        actual: u64,
    },
    /// A renewal acknowledgement granted a zero lease, or a longer one than
    /// the client requested. A shorter grant (for example a server-side cap)
    /// is accepted and returned in the event.
    RenewalLeaseMismatch {
        /// Duration sent by the client.
        expected: Duration,
        /// Duration echoed by the server.
        actual: Duration,
    },
    /// Every strictly increasing renewal sequence number has been used.
    RenewalSequenceExhausted,
    /// The caller context was cancelled while session I/O was pending.
    Cancelled,
    /// A prior terminal error already closed the session transport.
    SessionEnded,
    /// Framing, serialization, or transport failed.
    Service(RemoteComputationServiceError),
}

#[cfg(feature = "tls")]
impl fmt::Display for RemoteServiceSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongProtocol { presented } => {
                write!(
                    f,
                    "remote computation session requires protocol V3 or V4, got {presented}"
                )
            }
            Self::InvalidLease => write!(f, "remote computation session lease must be nonzero"),
            Self::UnexpectedEvent { expected } => {
                write!(f, "remote computation session expected {expected}")
            }
            Self::TaskMismatch { expected, actual } => write!(
                f,
                "remote computation session task mismatch: expected {expected}, got {actual}"
            ),
            Self::RenewalMismatch { expected, actual } => write!(
                f,
                "remote computation session renewal mismatch: expected {expected}, got {actual}"
            ),
            Self::RenewalLeaseMismatch { expected, actual } => write!(
                f,
                "remote computation session renewal lease mismatch: expected {expected:?}, got {actual:?}"
            ),
            Self::RenewalSequenceExhausted => {
                write!(
                    f,
                    "remote computation session renewal sequence is exhausted"
                )
            }
            Self::Cancelled => write!(f, "remote computation session caller was cancelled"),
            Self::SessionEnded => write!(f, "remote computation session already ended"),
            Self::Service(error) => write!(f, "remote computation session I/O failed: {error}"),
        }
    }
}

#[cfg(feature = "tls")]
impl std::error::Error for RemoteServiceSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::WrongProtocol { .. }
            | Self::InvalidLease
            | Self::UnexpectedEvent { .. }
            | Self::TaskMismatch { .. }
            | Self::RenewalMismatch { .. }
            | Self::RenewalLeaseMismatch { .. }
            | Self::RenewalSequenceExhausted
            | Self::Cancelled
            | Self::SessionEnded => None,
        }
    }
}

#[cfg(feature = "tls")]
impl From<RemoteComputationServiceError> for RemoteServiceSessionError {
    fn from(error: RemoteComputationServiceError) -> Self {
        Self::Service(error)
    }
}

/// Result of starting one V3 computation on an authenticated stream.
#[cfg(feature = "tls")]
#[non_exhaustive]
pub enum RemoteComputationSessionStart<IO> {
    /// The server admitted the request and now owns its running child task.
    Running(RemoteComputationSession<IO>),
    /// The request reached a terminal response without starting a live session.
    Terminal(RemoteServiceWireResponse),
}

#[cfg(feature = "tls")]
enum RemoteSessionIoRace<T> {
    Completed(T),
    Cancelled,
}

#[cfg(feature = "tls")]
async fn remote_session_wait_for_cancellation(cx: &Cx) {
    if cx.checkpoint().is_err() {
        return;
    }
    let (sender, mut receiver) = oneshot::channel::<()>();
    let _ = receiver.recv(cx).await;
    drop(sender);
}

#[cfg(feature = "tls")]
async fn remote_session_race_io<F>(cx: &Cx, future: F) -> RemoteSessionIoRace<F::Output>
where
    F: Future,
{
    futures_lite::future::race(
        async { RemoteSessionIoRace::Completed(future.await) },
        async {
            remote_session_wait_for_cancellation(cx).await;
            RemoteSessionIoRace::Cancelled
        },
    )
    .await
}

/// One active V3 remote computation bound to one authenticated transport.
///
/// The value owns its framed transport, preventing two operations from sharing
/// a connection or losing decoder-buffered bytes between lifecycle messages.
/// Session I/O remains pending through server-side lease-expiry cleanup so the
/// caller can receive the canonical drained terminal; caller-context
/// cancellation is the explicit transport bound and drops the connection.
#[cfg(feature = "tls")]
pub struct RemoteComputationSession<IO> {
    framed: Option<Framed<IO, LengthDelimitedCodec>>,
    remote_task_id: RemoteTaskId,
    max_frame_bytes: usize,
    next_renewal_id: Option<u64>,
    #[cfg(not(target_arch = "wasm32"))]
    origin: Option<RemoteRequestOrigin>,
}

#[cfg(feature = "tls")]
impl<IO> fmt::Debug for RemoteComputationSession<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationSession")
            .field("remote_task_id", &self.remote_task_id)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("next_renewal_id", &self.next_renewal_id)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "tls")]
impl<IO> RemoteComputationSession<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Starts one V3 or V4 operation over an already-authenticated transport.
    ///
    /// A finite V4 request is a publication-time snapshot: construct it with
    /// `from_spawn_request_at` immediately before this call. The native client
    /// accepts the original spawn request to account for establishment delays.
    pub async fn start(
        cx: &Cx,
        transport: IO,
        request: &RemoteServiceWireRequest,
        limits: RemoteServiceWireLimits,
    ) -> Result<RemoteComputationSessionStart<IO>, RemoteServiceSessionError> {
        let presented = request.hello().protocol_version();
        if !presented.uses_session() {
            return Err(RemoteServiceSessionError::WrongProtocol { presented });
        }
        if request.session_lease().is_none() {
            return Err(RemoteServiceSessionError::InvalidLease);
        }
        let remote_task_id = request.remote_task_id();
        let mut framed = remote_service_framed(transport, limits)?;
        let exchange = remote_session_race_io(cx, async {
            write_remote_service_frame(cx, &mut framed, request, limits.max_frame_bytes()).await?;
            read_remote_service_frame(cx, &mut framed).await
        })
        .await;
        let event: RemoteServiceSessionEvent = match exchange {
            RemoteSessionIoRace::Completed(result) => result?,
            RemoteSessionIoRace::Cancelled => return Err(RemoteServiceSessionError::Cancelled),
        };
        Self::validate_task(remote_task_id, &event)?;
        match event {
            RemoteServiceSessionEvent::Accepted { .. } => {
                Ok(RemoteComputationSessionStart::Running(Self {
                    framed: Some(framed),
                    remote_task_id,
                    max_frame_bytes: limits.max_frame_bytes(),
                    next_renewal_id: Some(1),
                    #[cfg(not(target_arch = "wasm32"))]
                    origin: None,
                }))
            }
            RemoteServiceSessionEvent::Terminal { response } => {
                Ok(RemoteComputationSessionStart::Terminal(response))
            }
            RemoteServiceSessionEvent::LeaseRenewed { .. } => {
                Err(RemoteServiceSessionError::UnexpectedEvent {
                    expected: "accepted or terminal event",
                })
            }
            RemoteServiceSessionEvent::CommandRejected { .. } => {
                Err(RemoteServiceSessionError::UnexpectedEvent {
                    expected: "accepted or terminal event",
                })
            }
        }
    }

    /// Active task correlation ID.
    #[must_use]
    pub const fn remote_task_id(&self) -> RemoteTaskId {
        self.remote_task_id
    }

    /// Renews the lease relative to server receipt time.
    ///
    /// A terminal event means completion or expiry won the race before the
    /// renewal was applied. The returned event is always task-correlated.
    /// The server may grant a shorter lease than requested; a `LeaseRenewed`
    /// event carries the granted lease, which is what the caller should
    /// schedule the next renewal from.
    pub async fn renew_lease(
        &mut self,
        cx: &Cx,
        lease: Duration,
    ) -> Result<RemoteServiceSessionEvent, RemoteServiceSessionError> {
        if lease.is_zero() {
            return Err(RemoteServiceSessionError::InvalidLease);
        }
        let renewal_id = self
            .next_renewal_id
            .ok_or(RemoteServiceSessionError::RenewalSequenceExhausted)?;
        let command = RemoteServiceSessionCommand::RenewLease {
            remote_task_id: self.remote_task_id.raw(),
            renewal_id,
            lease_secs: lease.as_secs(),
            lease_subsec_nanos: lease.subsec_nanos(),
        };
        let event = self.exchange_event(cx, Some(&command)).await?;
        if let Err(error) = Self::validate_task(self.remote_task_id, &event) {
            self.framed.take();
            return Err(error);
        }
        match &event {
            RemoteServiceSessionEvent::LeaseRenewed {
                renewal_id: actual, ..
            } if *actual != renewal_id => {
                self.framed.take();
                return Err(RemoteServiceSessionError::RenewalMismatch {
                    expected: renewal_id,
                    actual: *actual,
                });
            }
            RemoteServiceSessionEvent::LeaseRenewed {
                lease_secs,
                lease_subsec_nanos,
                ..
            } => {
                if *lease_subsec_nanos >= 1_000_000_000 {
                    self.framed.take();
                    return Err(RemoteServiceSessionError::UnexpectedEvent {
                        expected: "lease-renewed event with valid nanoseconds",
                    });
                }
                let actual = Duration::new(*lease_secs, *lease_subsec_nanos);
                if let Err(error) = granted_renewal_lease(lease, actual) {
                    self.framed.take();
                    return Err(error);
                }
                self.next_renewal_id = renewal_id.checked_add(1);
            }
            RemoteServiceSessionEvent::Terminal { .. } => {
                self.framed.take();
            }
            RemoteServiceSessionEvent::CommandRejected { .. } => {}
            RemoteServiceSessionEvent::Accepted { .. } => {
                self.framed.take();
                return Err(RemoteServiceSessionError::UnexpectedEvent {
                    expected: "lease-renewed, command-rejected, or terminal event",
                });
            }
        }
        Ok(event)
    }

    /// Cancels the active task and waits for its drained terminal response.
    pub async fn cancel(
        mut self,
        cx: &Cx,
        reason: CancelReason,
    ) -> Result<RemoteServiceWireResponse, RemoteServiceSessionError> {
        let command = RemoteServiceSessionCommand::Cancel {
            remote_task_id: self.remote_task_id.raw(),
            reason,
        };
        let event = self.exchange_event(cx, Some(&command)).await?;
        self.into_terminal(event)
    }

    /// Waits for handler completion or lease expiry.
    pub async fn wait(
        mut self,
        cx: &Cx,
    ) -> Result<RemoteServiceWireResponse, RemoteServiceSessionError> {
        let event = self
            .exchange_event::<RemoteServiceSessionCommand>(cx, None)
            .await?;
        self.into_terminal(event)
    }

    async fn exchange_event<T>(
        &mut self,
        cx: &Cx,
        command: Option<&T>,
    ) -> Result<RemoteServiceSessionEvent, RemoteServiceSessionError>
    where
        T: Serialize + ?Sized + Sync,
    {
        let framed = self
            .framed
            .as_mut()
            .ok_or(RemoteServiceSessionError::SessionEnded)?;
        let exchange = remote_session_race_io(cx, async {
            if let Some(command) = command {
                write_remote_service_frame(cx, framed, command, self.max_frame_bytes).await?;
            }
            read_remote_service_frame(cx, framed).await
        });
        #[cfg(not(target_arch = "wasm32"))]
        let exchange = match self.origin.as_ref() {
            Some(origin) => {
                futures_lite::future::race(exchange, async {
                    origin.cancellation().await;
                    RemoteSessionIoRace::Cancelled
                })
                .await
            }
            None => exchange.await,
        };
        #[cfg(target_arch = "wasm32")]
        let exchange = exchange.await;
        match exchange {
            RemoteSessionIoRace::Completed(Ok(event)) => Ok(event),
            RemoteSessionIoRace::Completed(Err(error)) => {
                self.framed.take();
                Err(RemoteServiceSessionError::Service(error))
            }
            RemoteSessionIoRace::Cancelled => {
                self.framed.take();
                Err(RemoteServiceSessionError::Cancelled)
            }
        }
    }

    fn into_terminal(
        mut self,
        event: RemoteServiceSessionEvent,
    ) -> Result<RemoteServiceWireResponse, RemoteServiceSessionError> {
        Self::validate_task(self.remote_task_id, &event)?;
        self.framed.take();
        match event {
            RemoteServiceSessionEvent::Terminal { response } => Ok(response),
            RemoteServiceSessionEvent::Accepted { .. }
            | RemoteServiceSessionEvent::LeaseRenewed { .. }
            | RemoteServiceSessionEvent::CommandRejected { .. } => {
                Err(RemoteServiceSessionError::UnexpectedEvent {
                    expected: "terminal event",
                })
            }
        }
    }

    fn validate_task(
        expected: RemoteTaskId,
        event: &RemoteServiceSessionEvent,
    ) -> Result<(), RemoteServiceSessionError> {
        let actual = event.remote_task_id();
        if actual != expected {
            return Err(RemoteServiceSessionError::TaskMismatch {
                expected: expected.raw(),
                actual: actual.raw(),
            });
        }
        Ok(())
    }
}

/// Validates the lease a renewal acknowledgement grants against the one the
/// client requested (R27c). A server may cap the request, so any non-zero
/// grant no longer than the request is accepted. A zero or longer grant is a
/// protocol violation.
#[cfg(feature = "tls")]
fn granted_renewal_lease(
    requested: Duration,
    actual: Duration,
) -> Result<Duration, RemoteServiceSessionError> {
    if actual.is_zero() || actual > requested {
        return Err(RemoteServiceSessionError::RenewalLeaseMismatch {
            expected: requested,
            actual,
        });
    }
    Ok(actual)
}

#[cfg(feature = "tls")]
enum RemoteServiceTerminalCommit {
    Outcome {
        peer: NodeId,
        key: IdempotencyKey,
        canonical_task_id: RemoteTaskId,
        outcome: RemoteOutcome,
    },
    ExecutionRejection {
        peer: NodeId,
        key: IdempotencyKey,
        canonical_task_id: RemoteTaskId,
        diagnostic: String,
    },
    Reserved {
        commit: Box<Self>,
        guard: Arc<RemoteServiceReservation>,
    },
}

#[cfg(feature = "tls")]
impl RemoteServiceTerminalCommit {
    fn complete(self, state: &RemoteServiceIdempotency, now: Time) -> bool {
        match self {
            Self::Outcome {
                peer,
                key,
                canonical_task_id,
                outcome,
            } => state.complete_outcome(&peer, key, canonical_task_id, outcome, now),
            Self::ExecutionRejection {
                peer,
                key,
                canonical_task_id,
                diagnostic,
            } => state.complete_execution_rejection(&peer, key, canonical_task_id, diagnostic, now),
            Self::Reserved { commit, guard } => {
                let completed = state.complete_terminal(*commit, now, Some(guard.as_ref()));
                drop(guard);
                completed
            }
        }
    }

    fn with_reservation(self, guard: Option<Arc<RemoteServiceReservation>>) -> Self {
        match guard {
            Some(guard) => Self::Reserved {
                commit: Box::new(self),
                guard,
            },
            None => self,
        }
    }

    fn into_encoding_rejection(self, diagnostic: String) -> Self {
        let (peer, key, canonical_task_id) = match self {
            Self::Outcome {
                peer,
                key,
                canonical_task_id,
                ..
            }
            | Self::ExecutionRejection {
                peer,
                key,
                canonical_task_id,
                ..
            } => (peer, key, canonical_task_id),
            Self::Reserved { commit, guard } => {
                return Self::Reserved {
                    commit: Box::new(commit.into_encoding_rejection(diagnostic)),
                    guard,
                };
            }
        };
        Self::ExecutionRejection {
            peer,
            key,
            canonical_task_id,
            diagnostic,
        }
    }
}

#[cfg(feature = "tls")]
fn remote_service_prepare_terminal_encoding(
    mut response: RemoteServiceWireResponse,
    mut commit: Option<RemoteServiceTerminalCommit>,
    max_frame_bytes: usize,
    session_envelope: bool,
) -> (
    RemoteServiceWireResponse,
    Option<RemoteServiceTerminalCommit>,
    Result<Vec<u8>, RemoteComputationServiceError>,
) {
    let encode = |response: &RemoteServiceWireResponse| {
        if session_envelope {
            encode_remote_service_frame(
                &RemoteServiceSessionEvent::Terminal {
                    response: response.clone(),
                },
                max_frame_bytes,
            )
        } else {
            encode_remote_service_frame(response, max_frame_bytes)
        }
    };
    let mut encoded = encode(&response);
    if encoded.is_err()
        && let Some(pending) = commit.take()
    {
        let diagnostic =
            "remote computation terminal exceeded the configured wire frame limit".to_owned();
        response = RemoteServiceWireResponse::Rejected {
            remote_task_id: response.remote_task_id().raw(),
            code: RemoteServiceRejectionCode::ExecutionFailed,
            diagnostic: diagnostic.clone(),
        };
        commit = Some(pending.into_encoding_rejection(diagnostic));
        encoded = encode(&response);
    }
    (response, commit, encoded)
}

#[cfg(feature = "tls")]
trait RemoteServiceResponseExt {
    fn with_no_commit(self) -> (Self, Option<RemoteServiceTerminalCommit>)
    where
        Self: Sized;
}

#[cfg(feature = "tls")]
impl RemoteServiceResponseExt for RemoteServiceWireResponse {
    fn with_no_commit(self) -> (Self, Option<RemoteServiceTerminalCommit>) {
        (self, None)
    }
}

#[cfg(feature = "tls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteServiceExecutionMode {
    Inline,
    #[cfg(not(target_arch = "wasm32"))]
    LeaseBound,
}

#[cfg(feature = "tls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteServiceProtocolKind {
    V1OneShot,
    V2Idempotent,
    V3Session,
    Unsupported,
}

#[cfg(feature = "tls")]
const fn remote_service_protocol_kind(version: RemoteProtocolVersion) -> RemoteServiceProtocolKind {
    if version.major == RemoteProtocolVersion::V1.major
        && version.minor == RemoteProtocolVersion::V1.minor
    {
        RemoteServiceProtocolKind::V1OneShot
    } else if version.major == RemoteProtocolVersion::V2.major
        && version.minor == RemoteProtocolVersion::V2.minor
    {
        RemoteServiceProtocolKind::V2Idempotent
    } else if version.uses_session() {
        RemoteServiceProtocolKind::V3Session
    } else {
        RemoteServiceProtocolKind::Unsupported
    }
}

#[cfg(feature = "tls")]
impl RemoteServiceExecutionMode {
    const fn enforces_request_lease(self) -> bool {
        match self {
            Self::Inline => false,
            #[cfg(not(target_arch = "wasm32"))]
            Self::LeaseBound => true,
        }
    }
}

/// Fixed-cardinality accounting for authenticated listener exchanges.
///
/// Only configured policy identities have counters. Presented hello/origin
/// strings never insert keys, and retired exchanges leave no per-request state.
#[cfg(feature = "tls")]
struct RemoteServicePeerAdmission {
    max_exchanges: usize,
    active: BTreeMap<NodeId, Arc<AtomicUsize>>,
}

#[cfg(feature = "tls")]
impl RemoteServicePeerAdmission {
    fn new(policy: &RemotePeerAdmissionPolicy, max_exchanges: usize) -> Self {
        Self {
            max_exchanges,
            active: policy
                .grants
                .keys()
                .map(|peer| (peer.clone(), Arc::new(AtomicUsize::new(0))))
                .collect(),
        }
    }

    fn try_acquire(&self, peer: &NodeId) -> Option<Arc<RemoteServicePeerPermit>> {
        let active = self.active.get(peer)?;
        let mut observed = active.load(Ordering::Acquire);
        loop {
            if observed >= self.max_exchanges {
                return None;
            }
            // observed < max_exchanges <= usize::MAX, so the increment cannot
            // overflow, including the explicitly unbounded-sized limit.
            match active.compare_exchange_weak(
                observed,
                observed + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Arc::new(RemoteServicePeerPermit {
                        active: Arc::clone(active),
                    }));
                }
                Err(current) => observed = current,
            }
        }
    }

    fn active(&self, peer: &NodeId) -> Option<usize> {
        self.active
            .get(peer)
            .map(|active| active.load(Ordering::Acquire))
    }
}

/// One counted exchange, shared by transport ownership and region finalization.
/// A disconnected/force-closed transport cannot return the slot while admitted
/// descendants or finalizers still hold the region's copy.
#[cfg(feature = "tls")]
struct RemoteServicePeerPermit {
    active: Arc<AtomicUsize>,
}

#[cfg(feature = "tls")]
impl Drop for RemoteServicePeerPermit {
    fn drop(&mut self) {
        let previous = self.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "remote peer exchange credit underflow");
    }
}

/// Admission before application framing or JSON decoding. Only a key
/// matching an enforcing configured grant reaches this table. Certificate
/// renewal and logical aliases cannot multiply the quota for the same SPKI.
#[cfg(feature = "tls")]
struct RemoteServiceTlsAdmission {
    max_sessions: usize,
    active: Mutex<BTreeMap<[u8; 32], usize>>,
}

#[cfg(feature = "tls")]
impl RemoteServiceTlsAdmission {
    fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            active: Mutex::new(BTreeMap::new()),
        }
    }

    fn acquire<IO>(
        self: &Arc<Self>,
        stream: &crate::tls::TlsStream<IO>,
        policy: &RemotePeerAdmissionPolicy,
    ) -> Result<Arc<RemoteServiceTlsPermit>, RemoteComputationServiceError> {
        let refused = || {
            RemoteComputationServiceError::Transport(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remote TLS key was not admitted before request framing",
            ))
        };
        let certificate = crate::tls::Certificate::from_der(
            stream.peer_leaf_certificate_der().ok_or_else(refused)?,
        );
        // The handshake has verified the certificate. Check that some local
        // grant pins it before inserting any key; an untrusted hello is never
        // needed to establish this predecode accounting identity. Logical-peer,
        // protocol, registry and computation checks still run after decoding.
        let mut granted = false;
        for grant in policy.grants.values() {
            if let Some(pins) = &grant.tls_certificate_pins {
                granted |= pins.is_enforcing()
                    && !pins.is_empty()
                    && pins.validate(&certificate).unwrap_or(false);
            }
        }
        if !granted {
            return Err(refused());
        }
        let pin = crate::tls::CertificatePin::compute_spki_sha256(&certificate)
            .map_err(|_| refused())?;
        let key: [u8; 32] = pin.hash_bytes().try_into().map_err(|_| refused())?;
        self.try_acquire(key).ok_or_else(|| {
            RemoteComputationServiceError::Transport(io::Error::new(
                io::ErrorKind::WouldBlock,
                "remote TLS key active-session limit reached before request framing",
            ))
        })
    }

    fn try_acquire(self: &Arc<Self>, key: [u8; 32]) -> Option<Arc<RemoteServiceTlsPermit>> {
        let mut active = self.active.lock();
        let count = active.get(&key).copied().unwrap_or(0);
        if count >= self.max_sessions {
            return None;
        }
        // count < max_sessions <= usize::MAX, so the increment cannot overflow.
        active.insert(key, count + 1);
        drop(active);
        Some(Arc::new(RemoteServiceTlsPermit {
            admission: Arc::clone(self),
            key,
        }))
    }

    fn active(&self, key: &[u8; 32]) -> usize {
        self.active.lock().get(key).copied().unwrap_or(0)
    }
}

#[cfg(feature = "tls")]
struct RemoteServiceTlsPermit {
    admission: Arc<RemoteServiceTlsAdmission>,
    key: [u8; 32],
}

#[cfg(feature = "tls")]
impl Drop for RemoteServiceTlsPermit {
    fn drop(&mut self) {
        let mut active = self.admission.active.lock();
        if let Some(count) = active.get_mut(&self.key) {
            debug_assert!(*count > 0, "remote TLS session credit underflow");
            *count -= 1;
            if *count == 0 {
                active.remove(&self.key);
            }
        } else {
            debug_assert!(false, "remote TLS session credit lost its key");
        }
    }
}

/// Both admission boundaries are retained by transport publication and the
/// computation region. A disconnect cannot recycle a key while cleanup runs.
#[cfg(feature = "tls")]
#[derive(Clone, Default)]
struct RemoteServicePermits {
    peer: Option<Arc<RemoteServicePeerPermit>>,
    tls: Option<Arc<RemoteServiceTlsPermit>>,
}

/// Executes one bounded authenticated named computation over established TLS.
///
/// The caller owns the TLS handshake and the connection lifetime. This adapter
/// reads exactly one length-delimited tagged request, binds its hello to the
/// verified peer certificate, refuses policy/handler-registry drift, awaits the
/// selected handler inline under `cx`, and returns only after its tagged response
/// is fully flushed. It never spawns or detaches work. This one-shot adapter
/// accepts V1 only; it refuses V2 because it does not own shared listener
/// idempotency state and refuses V3 because it does not own a lifecycle
/// session. Unknown versions also fail closed instead of inheriting V1
/// semantics. V1 callers must not retry an ambiguous delivery as an
/// exactly-once lifecycle service.
#[cfg(feature = "tls")]
pub async fn serve_tls_computation_once<IO>(
    cx: &Cx,
    stream: &mut crate::tls::TlsStream<IO>,
    policy: &RemotePeerAdmissionPolicy,
    computations: &RemoteComputationRegistry,
    limits: RemoteServiceWireLimits,
) -> Result<RemoteServiceWireResponse, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    serve_tls_computation_once_with_idempotency(
        cx,
        stream,
        policy,
        computations,
        limits,
        None,
        RemoteServiceExecutionMode::Inline,
        None,
        None,
        None,
    )
    .await
}

#[cfg(feature = "tls")]
async fn serve_tls_computation_once_with_idempotency<IO>(
    cx: &Cx,
    stream: &mut crate::tls::TlsStream<IO>,
    policy: &RemotePeerAdmissionPolicy,
    computations: &RemoteComputationRegistry,
    limits: RemoteServiceWireLimits,
    idempotency: Option<&RemoteServiceIdempotency>,
    execution_mode: RemoteServiceExecutionMode,
    initial_frame_timeout: Option<Duration>,
    peer_admission: Option<&RemoteServicePeerAdmission>,
    tls_admission: Option<&Arc<RemoteServiceTlsAdmission>>,
) -> Result<RemoteServiceWireResponse, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut permits = RemoteServicePermits {
        peer: None,
        tls: tls_admission
            .map(|admission| admission.acquire(stream, policy))
            .transpose()?,
    };
    let mut framed = remote_service_framed(stream, limits)?;
    let wire_request: RemoteServiceWireRequest = if let Some(timeout) = initial_frame_timeout {
        match crate::time::timeout(
            cx.now(),
            timeout,
            read_remote_service_frame(cx, &mut framed),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Err(RemoteComputationServiceError::InitialFrameTimeout { timeout }),
        }
    } else {
        read_remote_service_frame(cx, &mut framed).await?
    };
    let remote_task_id = wire_request.remote_task_id;
    // A V3 client decodes every reply as a session event, including the
    // `LifecycleUnavailable` refusal an inline-mode server sends it; the
    // envelope therefore follows the peer's protocol version, not the
    // server's execution mode.
    let uses_v3_session_envelope = wire_request.hello().protocol_version().uses_session();
    // Retain the transport's copy until the response is completely flushed.
    // Lease-bound execution also gives its child region a copy before spawn.
    let (response, terminal_commit) = match policy
        .admit_tls_peer(wire_request.hello(), &**framed.get_ref())
    {
        Err(error) => RemoteServiceWireResponse::Rejected {
            remote_task_id,
            code: RemoteServiceRejectionCode::AdmissionDenied,
            diagnostic: remote_service_admission_diagnostic(&error),
        }
        .with_no_commit(),
        Ok(session)
            if session.registry_fingerprint() != computations.schema_registry().fingerprint() =>
        {
            RemoteServiceWireResponse::Rejected {
                remote_task_id,
                code: RemoteServiceRejectionCode::ExecutableRegistryDrift,
                diagnostic: "admission policy registry differs from executable registry".to_owned(),
            }
            .with_no_commit()
        }
        Ok(session) => {
            let admitted = peer_admission.is_none_or(|admission| {
                permits.peer = admission.try_acquire(session.peer_node());
                permits.peer.is_some()
            });
            if !admitted {
                RemoteServiceWireResponse::Rejected {
                    remote_task_id,
                    code: RemoteServiceRejectionCode::AdmissionDenied,
                    diagnostic: "authenticated peer active-exchange limit reached".to_owned(),
                }
                .with_no_commit()
            } else {
                // Relative deadlines acquire a receiver-local epoch only after
                // TLS identity, version, registry, and capacity admission.
                match wire_request.into_spawn_request_at(cx.now()) {
                    Err(diagnostic) => RemoteServiceWireResponse::Rejected {
                        remote_task_id,
                        code: RemoteServiceRejectionCode::MalformedRequest,
                        diagnostic,
                    }
                    .with_no_commit(),
                    Ok(request) => {
                        if remote_service_protocol_kind(session.protocol_version())
                            == RemoteServiceProtocolKind::V3Session
                            && execution_mode == RemoteServiceExecutionMode::LeaseBound
                        {
                            let state = idempotency
                                .ok_or(RemoteComputationServiceError::IdempotencyStateLost)?;
                            return serve_tls_computation_v3_session(
                                cx,
                                &mut framed,
                                &session,
                                computations,
                                request,
                                state,
                                limits.max_frame_bytes(),
                                Some(&permits),
                            )
                            .await;
                        }
                        remote_service_dispatch_with_idempotency(
                            cx,
                            &session,
                            computations,
                            request,
                            idempotency,
                            execution_mode,
                            Some(&permits),
                            limits.max_frame_bytes(),
                        )
                        .await
                    }
                }
            }
        }
    };
    let (response, terminal_commit, encoded) = remote_service_prepare_terminal_encoding(
        response,
        terminal_commit,
        limits.max_frame_bytes(),
        uses_v3_session_envelope,
    );
    if let Some(commit) = terminal_commit
        && !commit.complete(
            idempotency.ok_or(RemoteComputationServiceError::IdempotencyStateLost)?,
            remote_service_idempotency_now(cx),
        )
    {
        return Err(RemoteComputationServiceError::IdempotencyStateLost);
    }
    let encoded = encoded?;
    send_remote_service_frame(cx, &mut framed, &encoded).await?;
    Ok(response)
}

/// Keep certificate/grant diagnostics local until the asserted identity has
/// been authenticated. In particular, pin-validation errors include the
/// configured pin set, and distinguishing an unknown node from a pin mismatch
/// would let any CA-trusted client enumerate logical peer grants.
#[cfg(feature = "tls")]
fn remote_service_admission_diagnostic(error: &RemotePeerAdmissionError) -> String {
    match error {
        // admit_tls_peer reaches these checks only after the client certificate
        // has matched the asserted peer's enforcing pin set. Preserve the
        // actionable negotiation diagnostics for that authenticated peer.
        RemotePeerAdmissionError::ProtocolVersionMismatch { .. }
        | RemotePeerAdmissionError::RegistryFingerprintMismatch { .. } => error.to_string(),
        _ => "remote TLS peer identity was not admitted".to_owned(),
    }
}

#[cfg(feature = "tls")]
async fn remote_service_dispatch_with_idempotency(
    cx: &Cx,
    session: &RemotePeerSession,
    computations: &RemoteComputationRegistry,
    request: SpawnRequest,
    idempotency: Option<&RemoteServiceIdempotency>,
    execution_mode: RemoteServiceExecutionMode,
    permits: Option<&RemoteServicePermits>,
    max_frame_bytes: usize,
) -> (
    RemoteServiceWireResponse,
    Option<RemoteServiceTerminalCommit>,
) {
    let remote_task_id = request.remote_task_id;
    if let Err(error) = session.authorize_computation(&request.computation) {
        return RemoteServiceWireResponse::Rejected {
            remote_task_id: remote_task_id.raw(),
            code: RemoteServiceRejectionCode::ComputationDenied,
            diagnostic: error.to_string(),
        }
        .with_no_commit();
    }
    if execution_mode.enforces_request_lease() && request.lease.is_zero() {
        return RemoteServiceWireResponse::Rejected {
            remote_task_id: remote_task_id.raw(),
            code: RemoteServiceRejectionCode::MalformedRequest,
            diagnostic: "remote computation lease must be nonzero".to_owned(),
        }
        .with_no_commit();
    }

    let admission = match remote_service_protocol_kind(session.protocol_version()) {
        RemoteServiceProtocolKind::V1OneShot => None,
        RemoteServiceProtocolKind::V2Idempotent => {
            let Some(state) = idempotency else {
                return RemoteServiceWireResponse::Rejected {
                    remote_task_id: remote_task_id.raw(),
                    code: RemoteServiceRejectionCode::LifecycleUnavailable,
                    diagnostic: "protocol V2 requires listener-owned idempotency state".to_owned(),
                }
                .with_no_commit();
            };
            Some(state.admit(
                session.peer_node(),
                &request,
                remote_service_idempotency_now(cx),
            ))
        }
        RemoteServiceProtocolKind::V3Session => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::LifecycleUnavailable,
                diagnostic: "protocol V3 requires same-connection lifecycle session handling"
                    .to_owned(),
            }
            .with_no_commit();
        }
        RemoteServiceProtocolKind::Unsupported => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::LifecycleUnavailable,
                diagnostic: format!(
                    "unsupported remote service protocol version {}",
                    session.protocol_version()
                ),
            }
            .with_no_commit();
        }
    };
    let should_commit = matches!(admission, Some(RemoteServiceIdempotencyAdmission::Execute));

    match admission {
        Some(RemoteServiceIdempotencyAdmission::CachedOutcome(outcome)) => {
            return RemoteServiceWireResponse::Outcome {
                remote_task_id: remote_task_id.raw(),
                outcome: outcome.into(),
            }
            .with_no_commit();
        }
        Some(RemoteServiceIdempotencyAdmission::CachedExecutionRejection(diagnostic)) => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ExecutionFailed,
                diagnostic,
            }
            .with_no_commit();
        }
        Some(RemoteServiceIdempotencyAdmission::InFlight) => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::OperationInFlight,
                diagnostic: "matching protocol V2 operation is still in flight".to_owned(),
            }
            .with_no_commit();
        }
        Some(RemoteServiceIdempotencyAdmission::Conflict) => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::IdempotencyConflict,
                diagnostic: "idempotency key was already used for different computation input"
                    .to_owned(),
            }
            .with_no_commit();
        }
        Some(RemoteServiceIdempotencyAdmission::Capacity) => {
            return RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::IdempotencyCapacity,
                diagnostic: "authenticated peer exhausted retained idempotency capacity".to_owned(),
            }
            .with_no_commit();
        }
        Some(RemoteServiceIdempotencyAdmission::Execute) | None => {}
    }

    let reservation = should_commit.then(|| {
        idempotency
            .expect("V2 admission retains its idempotency state")
            .protect_in_flight(cx, session.peer_node(), &request, max_frame_bytes, false)
    });
    let terminal = match execution_mode {
        RemoteServiceExecutionMode::Inline => {
            let terminal = computations.dispatch(cx, session, request.clone()).await;
            if let Some(reservation) = &reservation {
                reservation.set_task(RemoteServiceRetainedTask::Terminal(Ok(terminal.clone())));
            }
            terminal
        }
        #[cfg(not(target_arch = "wasm32"))]
        RemoteServiceExecutionMode::LeaseBound => {
            remote_service_dispatch_with_lease(
                cx,
                session,
                computations,
                request.clone(),
                permits,
                reservation.as_ref(),
            )
            .await
        }
    };
    let (response, commit) = match terminal {
        Ok(outcome) => {
            let response = RemoteServiceWireResponse::Outcome {
                remote_task_id: remote_task_id.raw(),
                outcome: outcome.clone().into(),
            };
            let commit = should_commit.then(|| RemoteServiceTerminalCommit::Outcome {
                peer: session.peer_node().clone(),
                key: request.idempotency_key,
                canonical_task_id: remote_task_id,
                outcome,
            });
            (response, commit)
        }
        Err(RemoteComputationDispatchError::Admission(error)) => {
            RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ComputationDenied,
                diagnostic: error.to_string(),
            }
            .with_no_commit()
        }
        Err(RemoteComputationDispatchError::Execution(error)) => {
            let diagnostic = error.to_string();
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ExecutionFailed,
                diagnostic: diagnostic.clone(),
            };
            let commit = should_commit.then(|| RemoteServiceTerminalCommit::ExecutionRejection {
                peer: session.peer_node().clone(),
                key: request.idempotency_key,
                canonical_task_id: remote_task_id,
                diagnostic,
            });
            (response, commit)
        }
    };
    (
        response,
        commit.map(|commit| commit.with_reservation(reservation)),
    )
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum RemoteServiceV3Race {
    Expired,
    Completed(
        Result<Result<RemoteOutcome, RemoteComputationDispatchError>, crate::runtime::JoinError>,
    ),
    Flushed,
    FlushFailed(io::Error),
    Command(Option<io::Result<BytesMut>>),
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum RemoteServiceV3AcceptedFlush {
    Flushed,
    Expired,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
const fn remote_service_v3_next_renewal_id(last: Option<u64>) -> Option<u64> {
    match last {
        None => Some(1),
        Some(last) => last.checked_add(1),
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn serve_tls_computation_v3_session<IO>(
    cx: &Cx,
    framed: &mut Framed<&mut crate::tls::TlsStream<IO>, LengthDelimitedCodec>,
    session: &RemotePeerSession,
    computations: &RemoteComputationRegistry,
    request: SpawnRequest,
    idempotency: &RemoteServiceIdempotency,
    max_frame_bytes: usize,
    permits: Option<&RemoteServicePermits>,
) -> Result<RemoteServiceWireResponse, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let remote_task_id = request.remote_task_id;
    if let Err(error) = session.authorize_computation(&request.computation) {
        let response = RemoteServiceWireResponse::Rejected {
            remote_task_id: remote_task_id.raw(),
            code: RemoteServiceRejectionCode::ComputationDenied,
            diagnostic: error.to_string(),
        };
        return remote_service_v3_send_terminal(
            cx,
            framed,
            response,
            None,
            idempotency,
            max_frame_bytes,
        )
        .await;
    }
    if request.lease.is_zero() {
        let response = RemoteServiceWireResponse::Rejected {
            remote_task_id: remote_task_id.raw(),
            code: RemoteServiceRejectionCode::MalformedRequest,
            diagnostic: "remote computation lease must be nonzero".to_owned(),
        };
        return remote_service_v3_send_terminal(
            cx,
            framed,
            response,
            None,
            idempotency,
            max_frame_bytes,
        )
        .await;
    }

    match idempotency.admit(
        session.peer_node(),
        &request,
        remote_service_idempotency_now(cx),
    ) {
        RemoteServiceIdempotencyAdmission::CachedOutcome(outcome) => {
            let response = RemoteServiceWireResponse::Outcome {
                remote_task_id: remote_task_id.raw(),
                outcome: outcome.into(),
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                None,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        RemoteServiceIdempotencyAdmission::CachedExecutionRejection(diagnostic) => {
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ExecutionFailed,
                diagnostic,
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                None,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        RemoteServiceIdempotencyAdmission::InFlight => {
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::OperationInFlight,
                diagnostic: "matching protocol V3 operation is still in flight".to_owned(),
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                None,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        RemoteServiceIdempotencyAdmission::Conflict => {
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::IdempotencyConflict,
                diagnostic: "idempotency key was already used for different computation input"
                    .to_owned(),
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                None,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        RemoteServiceIdempotencyAdmission::Capacity => {
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::IdempotencyCapacity,
                diagnostic: "authenticated peer exhausted retained idempotency capacity".to_owned(),
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                None,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        RemoteServiceIdempotencyAdmission::Execute => {}
    }

    let reservation =
        idempotency.protect_in_flight(cx, session.peer_node(), &request, max_frame_bytes, true);
    let accepted_at = cx.now();
    let mut expires_at = accepted_at + remote_service_clamp_lease(request.lease);
    let child_spec = remote_service_child_spec(cx.budget(), request.budget);
    let child =
        match remote_service_open_child(cx, child_spec, permits, Some(&reservation)).await {
            Ok(child) => child,
            Err(error) => {
                let diagnostic =
                    format!("remote computation lifecycle could not create child region: {error}");
                let response = RemoteServiceWireResponse::Rejected {
                    remote_task_id: remote_task_id.raw(),
                    code: RemoteServiceRejectionCode::ExecutionFailed,
                    diagnostic: diagnostic.clone(),
                };
                let commit = RemoteServiceTerminalCommit::ExecutionRejection {
                    peer: session.peer_node().clone(),
                    key: request.idempotency_key,
                    canonical_task_id: remote_task_id,
                    diagnostic,
                };
                return remote_service_v3_send_terminal(
                    cx,
                    framed,
                    response,
                    Some(commit.with_reservation(Some(Arc::clone(&reservation)))),
                    idempotency,
                    max_frame_bytes,
                )
                .await;
            }
        };
    let child_region_id = child.region_id();

    let accepted = RemoteServiceSessionEvent::Accepted {
        remote_task_id: remote_task_id.raw(),
    };
    match remote_service_v3_flush_accepted(cx, framed, &accepted, max_frame_bytes, expires_at).await
    {
        Ok(RemoteServiceV3AcceptedFlush::Flushed) => {}
        Ok(RemoteServiceV3AcceptedFlush::Expired) => {
            let terminal = remote_service_expire_child(cx, child, child_region_id).await;
            let (response, commit) =
                remote_service_v3_terminal_response(session, &request, terminal, &reservation);
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                commit,
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
        Err(error) => {
            return Err(remote_service_v3_abort_after_transport(
                cx,
                child,
                child_region_id,
                session,
                &request,
                &reservation,
                error,
            )
            .await);
        }
    }

    let owned_computations = computations.clone();
    let owned_session = session.clone();
    let retained_request = request.clone();
    reservation.starting();
    let task = match child.cx().spawn(move |task_cx| async move {
        owned_computations
            .dispatch(&task_cx, &owned_session, retained_request)
            .await
    }) {
        Ok(task) => task,
        Err(error) => {
            reservation.spawn_refused();
            let close_result = child.close().await;
            let diagnostic = match close_result {
                Ok(()) => format!("spawn V3 computation: {error}"),
                Err(close_error) => {
                    format!("spawn V3 computation: {error}; close child region: {close_error}")
                }
            };
            let response = RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ExecutionFailed,
                diagnostic: diagnostic.clone(),
            };
            let commit = RemoteServiceTerminalCommit::ExecutionRejection {
                peer: session.peer_node().clone(),
                key: request.idempotency_key,
                canonical_task_id: remote_task_id,
                diagnostic,
            };
            return remote_service_v3_send_terminal(
                cx,
                framed,
                response,
                Some(commit.with_reservation(Some(Arc::clone(&reservation)))),
                idempotency,
                max_frame_bytes,
            )
            .await;
        }
    };

    let mut task = RemoteServicePendingTask::new(task, Some(&reservation));
    let mut last_renewal: Option<(u64, Duration)> = None;
    let mut flush_pending = false;
    let terminal = loop {
        let mut deadline = Box::pin(crate::time::sleep_until(expires_at));
        let raced = std::future::poll_fn(|task_cx| {
            // A result the handler already published stands, even if the lease
            // ran out while this task waited to run: nothing cancelled the
            // handler, and reporting Cancelled would discard (and cache) work
            // that completed.
            if let std::task::Poll::Ready(joined) = task.poll_join(task_cx) {
                return std::task::Poll::Ready(RemoteServiceV3Race::Completed(joined));
            }
            if remote_service_lease_expired(cx.now(), expires_at) {
                return std::task::Poll::Ready(RemoteServiceV3Race::Expired);
            }
            if deadline.as_mut().poll(task_cx).is_ready() {
                return std::task::Poll::Ready(RemoteServiceV3Race::Expired);
            }
            if flush_pending {
                return match framed.poll_flush(task_cx) {
                    std::task::Poll::Ready(Ok(())) => {
                        std::task::Poll::Ready(RemoteServiceV3Race::Flushed)
                    }
                    std::task::Poll::Ready(Err(error)) => {
                        std::task::Poll::Ready(RemoteServiceV3Race::FlushFailed(error))
                    }
                    std::task::Poll::Pending => std::task::Poll::Pending,
                };
            }
            Pin::new(&mut *framed)
                .poll_next(task_cx)
                .map(RemoteServiceV3Race::Command)
        })
        .await;

        match raced {
            RemoteServiceV3Race::Expired => {
                drop(task);
                break remote_service_expire_child(cx, child, child_region_id).await;
            }
            RemoteServiceV3Race::Completed(joined) => {
                drop(task);
                // A close failure is a terminal outcome of this request, not
                // an early exit: returning here would skip the idempotency
                // commit below and leave the key in flight for the peer's
                // record budget (never evicted while in flight).
                if let Err(error) = child.close().await {
                    break Err(remote_service_execution_lifecycle_error(
                        "close V3 child region",
                        error,
                    ));
                }
                break remote_service_joined_outcome(joined);
            }
            RemoteServiceV3Race::Flushed => {
                flush_pending = false;
            }
            RemoteServiceV3Race::FlushFailed(error) => {
                drop(task);
                let error = RemoteComputationServiceError::Transport(error);
                return Err(remote_service_v3_abort_after_transport(
                    cx,
                    child,
                    child_region_id,
                    session,
                    &request,
                    &reservation,
                    error,
                )
                .await);
            }
            RemoteServiceV3Race::Command(None) => {
                drop(task);
                let error = RemoteComputationServiceError::UnexpectedEof;
                return Err(remote_service_v3_abort_after_transport(
                    cx,
                    child,
                    child_region_id,
                    session,
                    &request,
                    &reservation,
                    error,
                )
                .await);
            }
            RemoteServiceV3Race::Command(Some(Err(error))) => {
                drop(task);
                let error = RemoteComputationServiceError::Transport(error);
                return Err(remote_service_v3_abort_after_transport(
                    cx,
                    child,
                    child_region_id,
                    session,
                    &request,
                    &reservation,
                    error,
                )
                .await);
            }
            RemoteServiceV3Race::Command(Some(Ok(frame))) => {
                let command: RemoteServiceSessionCommand = match serde_json::from_slice(&frame) {
                    Ok(command) => command,
                    Err(error) => {
                        drop(task);
                        let error = RemoteComputationServiceError::Serialization(error);
                        return Err(remote_service_v3_abort_after_transport(
                            cx,
                            child,
                            child_region_id,
                            session,
                            &request,
                            &reservation,
                            error,
                        )
                        .await);
                    }
                };
                let presented_task_id = command.remote_task_id();
                if presented_task_id != remote_task_id {
                    let rejected = RemoteServiceSessionEvent::CommandRejected {
                        remote_task_id: presented_task_id.raw(),
                        renewal_id: match command {
                            RemoteServiceSessionCommand::RenewLease { renewal_id, .. } => {
                                Some(renewal_id)
                            }
                            RemoteServiceSessionCommand::Cancel { .. } => None,
                        },
                        diagnostic: format!(
                            "session controls task {remote_task_id}, not {presented_task_id}"
                        ),
                    };
                    if let Err(error) =
                        remote_service_v3_queue_event(framed, &rejected, max_frame_bytes)
                    {
                        drop(task);
                        return Err(remote_service_v3_abort_after_transport(
                            cx,
                            child,
                            child_region_id,
                            session,
                            &request,
                            &reservation,
                            error,
                        )
                        .await);
                    }
                    flush_pending = true;
                    continue;
                }
                match command {
                    RemoteServiceSessionCommand::Cancel { reason, .. } => {
                        drop(task);
                        break remote_service_cancel_child(cx, child, child_region_id, reason)
                            .await;
                    }
                    RemoteServiceSessionCommand::RenewLease {
                        renewal_id,
                        lease_secs,
                        lease_subsec_nanos,
                        ..
                    } => {
                        if remote_service_lease_expired(cx.now(), expires_at) {
                            drop(task);
                            break remote_service_expire_child(cx, child, child_region_id).await;
                        }
                        let lease = (lease_subsec_nanos < 1_000_000_000)
                            .then(|| Duration::new(lease_secs, lease_subsec_nanos));
                        let expected_renewal_id = remote_service_v3_next_renewal_id(
                            last_renewal.map(|(last_id, _)| last_id),
                        );
                        let is_replay = last_renewal == lease.map(|lease| (renewal_id, lease));
                        if lease.is_none_or(|duration| duration.is_zero())
                            || (!is_replay && expected_renewal_id != Some(renewal_id))
                        {
                            let expected = expected_renewal_id.map_or_else(
                                || "no further renewal ID after u64::MAX".to_owned(),
                                |expected| expected.to_string(),
                            );
                            let rejected = RemoteServiceSessionEvent::CommandRejected {
                                remote_task_id: remote_task_id.raw(),
                                renewal_id: Some(renewal_id),
                                diagnostic: format!(
                                    "invalid V3 lease renewal {renewal_id}; expected {expected} with a nonzero duration"
                                ),
                            };
                            if let Err(error) =
                                remote_service_v3_queue_event(framed, &rejected, max_frame_bytes)
                            {
                                drop(task);
                                return Err(remote_service_v3_abort_after_transport(
                                    cx,
                                    child,
                                    child_region_id,
                                    session,
                                    &request,
                                    &reservation,
                                    error,
                                )
                                .await);
                            }
                            flush_pending = true;
                            continue;
                        }
                        let lease = lease.expect("validated V3 renewal lease");
                        let granted = remote_service_clamp_lease(lease);
                        if !is_replay {
                            expires_at = cx.now() + granted;
                            // Replay identity is the original request: two
                            // different durations can produce the same capped
                            // grant, but must not reuse one renewal ID.
                            last_renewal = Some((renewal_id, lease));
                        }
                        let renewed = RemoteServiceSessionEvent::LeaseRenewed {
                            remote_task_id: remote_task_id.raw(),
                            renewal_id,
                            lease_secs: granted.as_secs(),
                            lease_subsec_nanos: granted.subsec_nanos(),
                        };
                        if let Err(error) =
                            remote_service_v3_queue_event(framed, &renewed, max_frame_bytes)
                        {
                            drop(task);
                            return Err(remote_service_v3_abort_after_transport(
                                cx,
                                child,
                                child_region_id,
                                session,
                                &request,
                                &reservation,
                                error,
                            )
                            .await);
                        }
                        flush_pending = true;
                    }
                }
            }
        }
    };

    let (response, commit) =
        remote_service_v3_terminal_response(session, &request, terminal, &reservation);
    remote_service_v3_send_terminal(cx, framed, response, commit, idempotency, max_frame_bytes)
        .await
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_v3_queue_event<IO>(
    framed: &mut Framed<&mut crate::tls::TlsStream<IO>, LengthDelimitedCodec>,
    event: &RemoteServiceSessionEvent,
    max_frame_bytes: usize,
) -> Result<(), RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let encoded = encode_remote_service_frame(event, max_frame_bytes)?;
    framed
        .send(BytesMut::from(encoded.as_slice()))
        .map_err(RemoteComputationServiceError::Transport)
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_v3_flush_accepted<IO>(
    cx: &Cx,
    framed: &mut Framed<&mut crate::tls::TlsStream<IO>, LengthDelimitedCodec>,
    event: &RemoteServiceSessionEvent,
    max_frame_bytes: usize,
    expires_at: Time,
) -> Result<RemoteServiceV3AcceptedFlush, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    remote_service_v3_queue_event(framed, event, max_frame_bytes)?;
    let mut deadline = Box::pin(crate::time::sleep_until(expires_at));
    std::future::poll_fn(|task_cx| {
        if remote_service_lease_expired(cx.now(), expires_at) {
            return std::task::Poll::Ready(Ok(RemoteServiceV3AcceptedFlush::Expired));
        }
        if deadline.as_mut().poll(task_cx).is_ready() {
            return std::task::Poll::Ready(Ok(RemoteServiceV3AcceptedFlush::Expired));
        }
        match framed.poll_flush(task_cx) {
            std::task::Poll::Ready(Ok(())) => {
                std::task::Poll::Ready(Ok(RemoteServiceV3AcceptedFlush::Flushed))
            }
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(RemoteComputationServiceError::Transport(error)))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_v3_send_terminal<IO>(
    cx: &Cx,
    framed: &mut Framed<&mut crate::tls::TlsStream<IO>, LengthDelimitedCodec>,
    response: RemoteServiceWireResponse,
    commit: Option<RemoteServiceTerminalCommit>,
    idempotency: &RemoteServiceIdempotency,
    max_frame_bytes: usize,
) -> Result<RemoteServiceWireResponse, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let (response, commit, encoded) =
        remote_service_prepare_terminal_encoding(response, commit, max_frame_bytes, true);
    if let Some(commit) = commit
        && !commit.complete(idempotency, remote_service_idempotency_now(cx))
    {
        return Err(RemoteComputationServiceError::IdempotencyStateLost);
    }
    let encoded = encoded?;
    send_remote_service_frame(cx, framed, &encoded).await?;
    Ok(response)
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_v3_terminal_response(
    session: &RemotePeerSession,
    request: &SpawnRequest,
    terminal: Result<RemoteOutcome, RemoteComputationDispatchError>,
    reservation: &Arc<RemoteServiceReservation>,
) -> (
    RemoteServiceWireResponse,
    Option<RemoteServiceTerminalCommit>,
) {
    let remote_task_id = request.remote_task_id;
    let (response, commit) = match terminal {
        Ok(outcome) => (
            RemoteServiceWireResponse::Outcome {
                remote_task_id: remote_task_id.raw(),
                outcome: outcome.clone().into(),
            },
            Some(RemoteServiceTerminalCommit::Outcome {
                peer: session.peer_node().clone(),
                key: request.idempotency_key,
                canonical_task_id: remote_task_id,
                outcome,
            }),
        ),
        Err(RemoteComputationDispatchError::Admission(error)) => (
            RemoteServiceWireResponse::Rejected {
                remote_task_id: remote_task_id.raw(),
                code: RemoteServiceRejectionCode::ComputationDenied,
                diagnostic: error.to_string(),
            },
            None,
        ),
        Err(RemoteComputationDispatchError::Execution(error)) => {
            let diagnostic = error.to_string();
            (
                RemoteServiceWireResponse::Rejected {
                    remote_task_id: remote_task_id.raw(),
                    code: RemoteServiceRejectionCode::ExecutionFailed,
                    diagnostic: diagnostic.clone(),
                },
                Some(RemoteServiceTerminalCommit::ExecutionRejection {
                    peer: session.peer_node().clone(),
                    key: request.idempotency_key,
                    canonical_task_id: remote_task_id,
                    diagnostic,
                }),
            )
        }
    };
    (
        response,
        commit.map(|commit| commit.with_reservation(Some(Arc::clone(reservation)))),
    )
}

#[cfg(feature = "tls")]
fn remote_service_joined_outcome(
    joined: Result<
        Result<RemoteOutcome, RemoteComputationDispatchError>,
        crate::runtime::JoinError,
    >,
) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
    match joined {
        Ok(terminal) => terminal,
        Err(crate::runtime::JoinError::Cancelled(reason)) => Ok(RemoteOutcome::Cancelled(reason)),
        Err(crate::runtime::JoinError::Panicked(payload)) => {
            Ok(RemoteOutcome::Panicked(payload.message().to_owned()))
        }
        Err(crate::runtime::JoinError::PolledAfterCompletion) => Err(
            RemoteComputationDispatchError::Execution(RemoteError::TransportError(
                "V3 computation join handle was polled after completion".to_owned(),
            )),
        ),
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_v3_abort_after_transport(
    cx: &Cx,
    child: crate::cx::ChildRegion,
    child_region_id: RegionId,
    session: &RemotePeerSession,
    request: &SpawnRequest,
    reservation: &RemoteServiceReservation,
    source: RemoteComputationServiceError,
) -> RemoteComputationServiceError {
    let reason = CancelReason::with_origin(
        crate::types::CancelKind::Shutdown,
        child_region_id,
        cx.now(),
    )
    .with_message("remote computation session transport closed");
    match remote_service_cancel_child(cx, child, child_region_id, reason).await {
        Ok(outcome) => {
            let commit = RemoteServiceTerminalCommit::Outcome {
                peer: session.peer_node().clone(),
                key: request.idempotency_key,
                canonical_task_id: request.remote_task_id,
                outcome,
            };
            if reservation.state.complete_terminal(
                commit,
                remote_service_idempotency_now(cx),
                Some(reservation),
            ) {
                source
            } else {
                RemoteComputationServiceError::IdempotencyStateLost
            }
        }
        Err(error) => RemoteComputationServiceError::Transport(io::Error::other(format!(
            "{source}; V3 disconnect cleanup failed: {error}"
        ))),
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_dispatch_with_lease(
    cx: &Cx,
    session: &RemotePeerSession,
    computations: &RemoteComputationRegistry,
    request: SpawnRequest,
    permits: Option<&RemoteServicePermits>,
    reservation: Option<&Arc<RemoteServiceReservation>>,
) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
    let accepted_at = cx.now();
    let expires_at = accepted_at + remote_service_clamp_lease(request.lease);
    // The lease race below is the one expiry authority, as in the V3 session:
    // at the deadline it cancels the region with the lease reason. A budget
    // deadline at the same instant let the runtime's proactive deadline
    // (br-asupersync-pev2xi) cancel the task first, so the computation's own
    // reaction to that cancellation was reported instead of the lease expiry.
    let child = remote_service_open_child(cx, ChildRegionSpec::inherit(), permits, reservation)
        .await
        .map_err(|error| remote_service_execution_lifecycle_error("create child region", error))?;
    let child_region_id = child.region_id();

    if remote_service_lease_expired(cx.now(), expires_at) {
        return remote_service_expire_child(cx, child, child_region_id).await;
    }

    let owned_computations = computations.clone();
    let owned_session = session.clone();
    if let Some(reservation) = reservation {
        reservation.starting();
    }
    let task = match child.cx().spawn(move |task_cx| async move {
        owned_computations
            .dispatch(&task_cx, &owned_session, request)
            .await
    }) {
        Ok(task) => task,
        Err(error) => {
            if let Some(reservation) = reservation {
                reservation.spawn_refused();
            }
            let close_result = child.close().await;
            let diagnostic = match close_result {
                Ok(()) => format!("spawn leased computation: {error}"),
                Err(close_error) => {
                    format!("spawn leased computation: {error}; close child region: {close_error}")
                }
            };
            return Err(RemoteComputationDispatchError::Execution(
                RemoteError::TransportError(diagnostic),
            ));
        }
    };
    let mut task = RemoteServicePendingTask::new(task, reservation);
    let mut deadline = Box::pin(crate::time::sleep_until(expires_at));

    enum LeaseRace<T> {
        Completed(T),
        Expired,
    }

    let raced = std::future::poll_fn(|task_cx| {
        // As in the V3 session: a result already published stands.
        if let std::task::Poll::Ready(joined) = task.poll_join(task_cx) {
            return std::task::Poll::Ready(LeaseRace::Completed(joined));
        }
        if remote_service_lease_expired(cx.now(), expires_at) {
            return std::task::Poll::Ready(LeaseRace::Expired);
        }
        if deadline.as_mut().poll(task_cx).is_ready() {
            return std::task::Poll::Ready(LeaseRace::Expired);
        }
        std::task::Poll::Pending
    })
    .await;
    // The async region finalizer is the only remaining join owner while the
    // region drains, including the task-retirement publication barrier.
    drop(task);

    match raced {
        LeaseRace::Expired => remote_service_expire_child(cx, child, child_region_id).await,
        LeaseRace::Completed(joined) => {
            child.close().await.map_err(|error| {
                remote_service_execution_lifecycle_error("close child region", error)
            })?;
            match joined {
                Ok(terminal) => terminal,
                Err(crate::runtime::JoinError::Cancelled(reason)) => {
                    Ok(RemoteOutcome::Cancelled(reason))
                }
                Err(crate::runtime::JoinError::Panicked(payload)) => {
                    Ok(RemoteOutcome::Panicked(payload.message().to_owned()))
                }
                Err(crate::runtime::JoinError::PolledAfterCompletion) => Err(
                    RemoteComputationDispatchError::Execution(RemoteError::TransportError(
                        "leased computation join handle was polled after completion".to_owned(),
                    )),
                ),
            }
        }
    }
}

/// Enroll retained admission before exposing the computation's child context.
/// LIFO finalization drains user cleanup, awaits native task retirement, then
/// releases peer credit. A dropped exchange cannot free either reservation
/// while owned cleanup still runs.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_open_child(
    cx: &Cx,
    spec: ChildRegionSpec,
    permits: Option<&RemoteServicePermits>,
    reservation: Option<&Arc<RemoteServiceReservation>>,
) -> Result<crate::cx::ChildRegion, ChildRegionError> {
    let child = cx.open_child_region(spec).await?;
    if let Some(permits) = permits
        && (permits.peer.is_some() || permits.tls.is_some())
        && let Err(error) = child.retain_until_finalized(permits.clone()).await
    {
        child.close().await?;
        return Err(error);
    }
    if let Some(reservation) = reservation {
        let retained = Arc::clone(reservation);
        if let Err(error) = child
            .finalize_async(async move {
                retained.finish_task().await;
                drop(retained);
            })
            .await
        {
            child.close().await?;
            return Err(error);
        }
    }
    Ok(child)
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_lease_expired(now: Time, expires_at: Time) -> bool {
    now >= expires_at
}

/// Maximum lease duration the V3 remote service will enforce for one task,
/// regardless of the peer-requested value. A peer supplies `lease_secs` as an
/// unbounded `u64`, so without a cap a single admitted-but-adversarial peer can
/// pin its child task, region and admission slot indefinitely
/// (`Time + Duration` saturates). Renewal acknowledgements report the enforced
/// grant so the client can schedule its next renewal from the actual duration.
/// Replay identity retains the original requested duration
/// (br-asupersync-35qp1j, br-asupersync-z8vd8c).
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
const MAX_REMOTE_LEASE: Duration = Duration::from_secs(86_400);

/// Bound a peer-requested lease to [`MAX_REMOTE_LEASE`] for enforcement
/// and renewal acknowledgements. Leases at or below the cap pass through unchanged.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_clamp_lease(lease: Duration) -> Duration {
    lease.min(MAX_REMOTE_LEASE)
}

/// The admission envelope for a peer's computation region.
///
/// A peer's wire budget may tighten the region (deadline, poll and cost
/// quotas) but never raise its scheduling priority above the serving task's:
/// `Budget::combine` keeps the higher priority, so an unclamped peer could ask
/// for 255 and outrank all local ready work, although `RemoteCap::remote_budget`
/// is documented as a ceiling (br-asupersync-remote-service-audit-pjrlqa M1).
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_child_spec(local: Budget, requested: Option<Budget>) -> ChildRegionSpec {
    requested.map_or_else(ChildRegionSpec::inherit, |mut budget| {
        budget.priority = budget.priority.min(local.priority);
        ChildRegionSpec::inherit().with_budget(budget)
    })
}

#[cfg(all(test, feature = "tls", not(target_arch = "wasm32")))]
#[test]
fn remote_service_peer_budget_cannot_raise_priority() {
    let local = Budget::INFINITE.with_priority(64);
    let requested = Budget::INFINITE.with_priority(255).with_poll_quota(7);
    let spec = remote_service_child_spec(local, Some(requested));
    let budget = spec.budget.expect("peer budget is applied");
    assert_eq!(
        budget.priority, 64,
        "the peer's priority is capped at the server's"
    );
    assert_eq!(budget.poll_quota, 7, "tightening fields pass through");
    assert_eq!(budget.combine(local).priority, 64);

    let lower = Budget::INFINITE.with_priority(3);
    let spec = remote_service_child_spec(local, Some(lower));
    assert_eq!(spec.budget.expect("peer budget").priority, 3);
    assert!(remote_service_child_spec(local, None).budget.is_none());
}

#[cfg(all(test, feature = "tls", not(target_arch = "wasm32")))]
#[test]
fn remote_service_clamps_oversized_peer_lease() {
    // Under and at the cap pass through unchanged; over the cap — up to the
    // pathological `u64::MAX` pin-forever request — is bounded to
    // `MAX_REMOTE_LEASE` so an adversarial peer cannot hold a task, region and
    // slot indefinitely (br-asupersync-35qp1j). Enforcement only.
    assert_eq!(
        remote_service_clamp_lease(Duration::from_secs(30)),
        Duration::from_secs(30)
    );
    assert_eq!(
        remote_service_clamp_lease(MAX_REMOTE_LEASE),
        MAX_REMOTE_LEASE
    );
    assert_eq!(
        remote_service_clamp_lease(MAX_REMOTE_LEASE + Duration::from_secs(1)),
        MAX_REMOTE_LEASE
    );
    assert_eq!(
        remote_service_clamp_lease(Duration::new(u64::MAX, 999_999_999)),
        MAX_REMOTE_LEASE
    );
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_expire_child(
    cx: &Cx,
    child: crate::cx::ChildRegion,
    child_region_id: RegionId,
) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
    let reason = CancelReason::with_origin(
        crate::types::CancelKind::Deadline,
        child_region_id,
        cx.now(),
    )
    .with_message("remote computation lease expired");
    remote_service_cancel_child(cx, child, child_region_id, reason).await
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_cancel_child(
    _cx: &Cx,
    child: crate::cx::ChildRegion,
    _child_region_id: RegionId,
    reason: CancelReason,
) -> Result<RemoteOutcome, RemoteComputationDispatchError> {
    child
        .cancel(reason.clone())
        .map_err(|error| remote_service_execution_lifecycle_error("cancel child region", error))?;
    child.close().await.map_err(|error| {
        remote_service_execution_lifecycle_error("close cancelled child region", error)
    })?;
    Ok(RemoteOutcome::Cancelled(reason))
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_execution_lifecycle_error(
    operation: &str,
    error: impl fmt::Display,
) -> RemoteComputationDispatchError {
    RemoteComputationDispatchError::Execution(RemoteError::TransportError(format!(
        "remote computation lifecycle could not {operation}: {error}"
    )))
}

/// Sends one bounded request and awaits its fully decoded TLS response.
///
/// This is the client half of [`serve_tls_computation_once`]. The caller owns
/// handshake, timeout, and connection reuse policy. A V1 caller must not retry
/// an ambiguous delivery. A V2 request can be retried with the same key and
/// semantic fingerprint only when the server is a structured listener.
#[cfg(feature = "tls")]
pub async fn call_tls_computation_once<IO>(
    cx: &Cx,
    stream: &mut crate::tls::TlsStream<IO>,
    request: &RemoteServiceWireRequest,
    limits: RemoteServiceWireLimits,
) -> Result<RemoteServiceWireResponse, RemoteComputationServiceError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = remote_service_framed(stream, limits)?;
    write_remote_service_frame(cx, &mut framed, request, limits.max_frame_bytes()).await?;
    read_remote_service_frame(cx, &mut framed).await
}

/// Bounded connection and retry policy for [`RemoteComputationClient`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteComputationClientConfig {
    wire_limits: RemoteServiceWireLimits,
    connect_timeout: Duration,
    attempt_timeout: Duration,
    max_attempts: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
    full_jitter: bool,
    tcp_nodelay: bool,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationClientConfig {
    /// Creates a production-oriented bounded client policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wire_limits: RemoteServiceWireLimits::new(DEFAULT_REMOTE_SERVICE_MAX_FRAME_BYTES),
            connect_timeout: Duration::from_secs(5),
            attempt_timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(1),
            full_jitter: true,
            tcp_nodelay: true,
        }
    }

    /// Sets the maximum encoded request and response frame size.
    #[must_use]
    pub const fn with_wire_limits(mut self, wire_limits: RemoteServiceWireLimits) -> Self {
        self.wire_limits = wire_limits;
        self
    }

    /// Sets the timeout for each TCP connection attempt.
    #[must_use]
    pub const fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the total timeout for one connect, handshake, and exchange attempt.
    #[must_use]
    pub const fn with_attempt_timeout(mut self, attempt_timeout: Duration) -> Self {
        self.attempt_timeout = attempt_timeout;
        self
    }

    /// Sets the total attempt cap, including the first attempt.
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Sets the initial and maximum exponential retry delay.
    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, maximum: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = maximum;
        self
    }

    /// Enables or disables deterministic-context full jitter.
    #[must_use]
    pub const fn with_full_jitter(mut self, enabled: bool) -> Self {
        self.full_jitter = enabled;
        self
    }

    /// Enables or disables TCP_NODELAY on successful connections.
    #[must_use]
    pub const fn with_tcp_nodelay(mut self, enabled: bool) -> Self {
        self.tcp_nodelay = enabled;
        self
    }

    /// Encoded-frame policy applied to every attempt.
    #[must_use]
    pub const fn wire_limits(self) -> RemoteServiceWireLimits {
        self.wire_limits
    }

    /// Timeout for each TCP connection attempt.
    #[must_use]
    pub const fn connect_timeout(self) -> Duration {
        self.connect_timeout
    }

    /// Total timeout for one connect, handshake, and exchange attempt.
    #[must_use]
    pub const fn attempt_timeout(self) -> Duration {
        self.attempt_timeout
    }

    /// Total attempt cap, including the first attempt.
    #[must_use]
    pub const fn max_attempts(self) -> usize {
        self.max_attempts
    }

    /// Initial exponential retry delay.
    #[must_use]
    pub const fn initial_backoff(self) -> Duration {
        self.initial_backoff
    }

    /// Maximum exponential retry delay.
    #[must_use]
    pub const fn max_backoff(self) -> Duration {
        self.max_backoff
    }

    /// Whether retry delays use deterministic-context full jitter.
    #[must_use]
    pub const fn full_jitter(self) -> bool {
        self.full_jitter
    }

    /// Whether successful sockets enable TCP_NODELAY.
    #[must_use]
    pub const fn tcp_nodelay(self) -> bool {
        self.tcp_nodelay
    }

    fn validate(self) -> Result<(), RemoteComputationClientError> {
        if self.wire_limits.max_frame_bytes() == 0 {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client frame limit must be nonzero",
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client connect timeout must be nonzero",
            ));
        }
        if self.attempt_timeout.is_zero() {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client attempt timeout must be nonzero",
            ));
        }
        if self.max_attempts == 0 {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client max attempts must be nonzero",
            ));
        }
        if self.initial_backoff > self.max_backoff {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client initial backoff exceeds maximum backoff",
            ));
        }
        Ok(())
    }

    fn retry_delay(self, cx: &Cx, completed_attempts: usize) -> Duration {
        let exponent = u32::try_from(completed_attempts.saturating_sub(1).min(31))
            .expect("retry exponent is capped at 31");
        let multiplier = 1_u32 << exponent;
        let capped = self
            .initial_backoff
            .saturating_mul(multiplier)
            .min(self.max_backoff);
        if !self.full_jitter || capped.is_zero() {
            return capped;
        }
        let inclusive_max = u64::try_from(capped.as_nanos()).unwrap_or(u64::MAX);
        let nanos = if inclusive_max == u64::MAX {
            cx.random_u64()
        } else {
            cx.random_u64() % inclusive_max.saturating_add(1)
        };
        Duration::from_nanos(nanos)
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Default for RemoteComputationClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Terminal local failure from a native remote-computation client call.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug)]
#[non_exhaustive]
pub enum RemoteComputationClientError {
    /// Static client configuration cannot safely execute a call.
    InvalidConfig(&'static str),
    /// The supplied TLS server name is invalid.
    InvalidServerName(TlsError),
    /// The caller context cancelled before another attempt could start.
    Cancelled {
        /// Number of attempts started.
        attempts: usize,
    },
    /// Caller cancellation interrupted an attempt after delivery became uncertain.
    CancelledDuringAttempt {
        /// Number of attempts started.
        attempts: usize,
    },
    /// TCP connection attempts ended without a usable socket.
    Connect {
        /// Number of attempts started.
        attempts: usize,
        /// Last TCP failure.
        source: io::Error,
    },
    /// TLS handshake attempts ended without an authenticated stream.
    Tls {
        /// Number of attempts started.
        attempts: usize,
        /// Last TLS failure.
        source: TlsError,
    },
    /// An attempt timed out after work may have reached the authenticated peer.
    ///
    /// All protocol versions stop here because process-local deduplication
    /// cannot make a fresh-connection replay safe across restart or eviction.
    AttemptTimeout {
        /// Number of attempts started.
        attempts: usize,
        /// Bound applied to the final attempt.
        timeout: Duration,
    },
    /// The authenticated exchange lost transport after delivery became ambiguous.
    ///
    /// All protocol versions surface the first such failure. Process-local
    /// deduplication cannot make a replay safe across restart or eviction.
    AmbiguousExchange {
        /// Number of attempts started.
        attempts: usize,
        /// Final transport loss.
        source: RemoteComputationServiceError,
    },
    /// An authenticated response carried the wrong request correlation ID.
    ResponseTaskMismatch {
        /// Number of attempts started.
        attempts: usize,
        /// Correlation ID from the request.
        expected: u64,
        /// Correlation ID from the response.
        actual: u64,
    },
    /// A request exchange failed after TLS authentication.
    Exchange {
        /// Number of attempts started.
        attempts: usize,
        /// Last framing, serialization, or transport failure.
        source: RemoteComputationServiceError,
    },
    /// A V3 session failed during admission or lifecycle framing.
    Session {
        /// Number of connection attempts started.
        attempts: usize,
        /// Typed session failure.
        source: RemoteServiceSessionError,
    },
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationClientError {
    /// Number of network attempts started before this failure.
    #[must_use]
    pub const fn attempts(&self) -> usize {
        match self {
            Self::InvalidConfig(_) | Self::InvalidServerName(_) => 0,
            Self::Cancelled { attempts }
            | Self::CancelledDuringAttempt { attempts }
            | Self::Connect { attempts, .. }
            | Self::Tls { attempts, .. }
            | Self::AttemptTimeout { attempts, .. }
            | Self::AmbiguousExchange { attempts, .. }
            | Self::ResponseTaskMismatch { attempts, .. }
            | Self::Exchange { attempts, .. }
            | Self::Session { attempts, .. } => *attempts,
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for RemoteComputationClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(diagnostic) => f.write_str(diagnostic),
            Self::InvalidServerName(error) => write!(f, "remote client server name: {error}"),
            Self::Cancelled { attempts } => {
                write!(f, "remote client cancelled after {attempts} attempt(s)")
            }
            Self::CancelledDuringAttempt { attempts } => write!(
                f,
                "remote client cancelled during attempt {attempts}; request delivery is uncertain"
            ),
            Self::Connect { attempts, source } => {
                write!(
                    f,
                    "remote client TCP failed after {attempts} attempt(s): {source}"
                )
            }
            Self::Tls { attempts, source } => {
                write!(
                    f,
                    "remote client TLS failed after {attempts} attempt(s): {source}"
                )
            }
            Self::AttemptTimeout { attempts, timeout } => write!(
                f,
                "remote client attempt timed out after {attempts} attempt(s) at {timeout:?}; request delivery is uncertain"
            ),
            Self::AmbiguousExchange { attempts, source } => write!(
                f,
                "remote client transport was lost after {attempts} exchange attempt(s); request delivery is uncertain: {source}"
            ),
            Self::ResponseTaskMismatch {
                attempts,
                expected,
                actual,
            } => write!(
                f,
                "remote client response task mismatch after {attempts} attempt(s): expected {expected}, got {actual}"
            ),
            Self::Exchange { attempts, source } => write!(
                f,
                "remote client exchange failed after {attempts} attempt(s): {source}"
            ),
            Self::Session { attempts, source } => write!(
                f,
                "remote client V3 session failed after {attempts} attempt(s): {source}"
            ),
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::error::Error for RemoteComputationClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidServerName(error) => Some(error),
            Self::Connect { source, .. } => Some(source),
            Self::Tls { source, .. } => Some(source),
            Self::AmbiguousExchange { source, .. } => Some(source),
            Self::Exchange { source, .. } => Some(source),
            Self::Session { source, .. } => Some(source),
            Self::InvalidConfig(_)
            | Self::Cancelled { .. }
            | Self::CancelledDuringAttempt { .. }
            | Self::AttemptTimeout { .. }
            | Self::ResponseTaskMismatch { .. } => None,
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum RemoteComputationClientAttemptError {
    Connect(io::Error),
    Tls(TlsError),
    Timeout(Duration),
    Exchange(RemoteComputationServiceError),
    Session(RemoteServiceSessionError),
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationClientAttemptError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Connect(error) => remote_client_io_error_is_transient(error),
            Self::Tls(TlsError::Io(error)) => remote_client_io_error_is_transient(error),
            Self::Tls(TlsError::Timeout(_)) => true,
            Self::Tls(_) => false,
            Self::Timeout(_) | Self::Exchange(_) | Self::Session(_) => false,
        }
    }

    fn into_public(self, attempts: usize) -> RemoteComputationClientError {
        match self {
            Self::Connect(source) => RemoteComputationClientError::Connect { attempts, source },
            Self::Tls(source) => RemoteComputationClientError::Tls { attempts, source },
            Self::Timeout(timeout) => {
                RemoteComputationClientError::AttemptTimeout { attempts, timeout }
            }
            Self::Exchange(source) => {
                RemoteComputationClientError::AmbiguousExchange { attempts, source }
            }
            Self::Session(source) => RemoteComputationClientError::Session { attempts, source },
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_client_io_error_is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::AddrNotAvailable
    )
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum RemoteClientCancelRace<T> {
    Completed(T),
    Cancelled,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_client_owner_now(cx: &Cx) -> Time {
    let _owner = cx.clone().set_current_restricted();
    cx.now()
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_client_is_cancelled(cx: &Cx) -> bool {
    let _owner = cx.clone().set_current_restricted();
    cx.checkpoint().is_err()
}

/// Keep deadline arithmetic and wake registration on the explicit caller's
/// clock while leaving TCP/TLS polling on the polling runtime's I/O driver.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_client_attempt_timeout<F: Future>(
    cx: &Cx,
    duration: Duration,
    future: F,
) -> Result<F::Output, ()> {
    use std::task::Poll;

    let deadline = remote_client_owner_now(cx) + duration;
    let mut timer = std::pin::pin!(cx.sleep_until_on_clock(deadline));
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|task_cx| {
        // Match TimeoutFuture: ready work wins exactly at the boundary, but
        // an overdue attempt cannot start another exchange before timing out.
        if remote_client_owner_now(cx) > deadline
            && timer.as_mut().poll_deadline(task_cx).is_ready()
        {
            return Poll::Ready(Err(()));
        }
        if let Poll::Ready(output) = future.as_mut().poll(task_cx) {
            return Poll::Ready(Ok(output));
        }
        timer.as_mut().poll_deadline(task_cx).map(|()| Err(()))
    })
    .await
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_client_sleep_on_owner_clock(cx: &Cx, duration: Duration) {
    let deadline = remote_client_owner_now(cx) + duration;
    let mut timer = std::pin::pin!(cx.sleep_until_on_clock(deadline));
    // Caller cancellation is raced separately. The poller's cancellation
    // must neither complete a backoff early nor substitute its clock.
    std::future::poll_fn(|task_cx| timer.as_mut().poll_deadline(task_cx)).await;
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_client_wait_for_cancellation(cx: &Cx) {
    use std::task::Poll;

    let mut cancellation = std::pin::pin!(async {
        if cx.checkpoint().is_err() {
            return;
        }
        let (sender, mut receiver) = oneshot::channel::<()>();
        let _ = receiver.recv(cx).await;
        drop(sender);
    });
    let mut budget_timer = None;
    let mut observed_deadline = None;
    std::future::poll_fn(|task_cx| {
        let _owner = cx.clone().set_current_restricted();
        if cancellation.as_mut().poll(task_cx).is_ready() {
            return Poll::Ready(());
        }
        if cx.budget().deadline != observed_deadline {
            budget_timer = cx.budget_deadline_sleep();
            observed_deadline = budget_timer.as_ref().map(crate::time::Sleep::deadline);
        }
        if let Some(timer) = &mut budget_timer
            && Pin::new(timer).poll_deadline(task_cx).is_ready()
        {
            // A parked caller's earlier budget must wake this wait itself.
            // Keep the observed deadline after a masked expiry so it is not
            // rearmed; the oneshot keeps its cancellation wake for unmasking.
            budget_timer = None;
            return cancellation.as_mut().poll(task_cx);
        }
        Poll::Pending
    })
    .await;
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_client_race_cancellation<F>(cx: &Cx, future: F) -> RemoteClientCancelRace<F::Output>
where
    F: Future,
{
    futures_lite::future::race(
        async { RemoteClientCancelRace::Completed(future.await) },
        async {
            remote_client_wait_for_cancellation(cx).await;
            RemoteClientCancelRace::Cancelled
        },
    )
    .await
}

/// Local publication state deliberately kept outside the serialized request.
/// Retaining the absolute deadline prevents retries or scheduler queueing from
/// refreshing a V4 duration. Retaining the Cx also keeps the origin's clock and
/// cancellation live after the synchronous spawn call returns.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone)]
struct RemoteRequestOrigin {
    cx: Cx,
    request_deadline: Option<Time>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteRequestOrigin {
    fn new(cx: &Cx, request: &SpawnRequest) -> Self {
        Self {
            cx: cx.clone(),
            request_deadline: request.budget.and_then(|budget| budget.deadline),
        }
    }

    fn request_at_dispatch(&self, request: &RemoteServiceWireRequest) -> RemoteServiceWireRequest {
        // A driverless origin owns the wall clock, even when a native driver
        // dispatches its request from a different virtual-clock context.
        let _current = self.cx.clone().set_current_restricted();
        let mut request = request.clone();
        if request.hello.protocol_version().uses_relative_deadline() {
            if let Some(budget) = request.budget.as_mut() {
                budget.deadline_nanos = self
                    .request_deadline
                    .map(|deadline| deadline.duration_since(self.cx.now()));
            }
        }
        request
    }

    fn deadline(&self) -> Option<Time> {
        match (self.request_deadline, self.cx.budget().deadline) {
            (Some(request), Some(caller)) => Some(request.min(caller)),
            (request, caller) => request.or(caller),
        }
    }

    fn deadline_reason(&self) -> CancelReason {
        let _current = self.cx.clone().set_current_restricted();
        CancelReason::with_origin(CancelKind::Deadline, self.cx.region_id(), self.cx.now())
            .with_message("remote origin deadline expired")
    }

    /// Whether this origin's own deadline has passed on its own clock.
    fn deadline_expired(&self) -> bool {
        let _current = self.cx.clone().set_current_restricted();
        self.deadline()
            .is_some_and(|deadline| self.cx.now() >= deadline)
    }

    fn is_cancelled(&self) -> bool {
        self.cancellation_reason().is_some()
    }

    fn cancellation_reason(&self) -> Option<CancelReason> {
        let _current = self.cx.clone().set_current_restricted();
        if self.deadline_expired() {
            return Some(self.deadline_reason());
        }
        self.cx.checkpoint().err().map(|_| {
            self.cx
                .cancel_reason()
                .unwrap_or_else(CancelReason::parent_cancelled)
        })
    }

    async fn cancellation(&self) -> CancelReason {
        let mut cancellation = std::pin::pin!(async {
            if self
                .deadline()
                .is_some_and(|deadline| self.cx.now() >= deadline)
            {
                return self.deadline_reason();
            }
            let cancelled = async {
                remote_client_wait_for_cancellation(&self.cx).await;
                self.cx
                    .cancel_reason()
                    .unwrap_or_else(CancelReason::parent_cancelled)
            };
            match self.deadline() {
                Some(deadline) => {
                    let mut sleep = std::pin::pin!(self.cx.sleep_until_on_clock(deadline));
                    futures_lite::future::race(cancelled, async {
                        // Only the origin clock may classify this as Deadline.
                        // A cancelled ambient driver must not complete the timer
                        // early and replace its User/Shutdown cancellation cause.
                        std::future::poll_fn(|task_cx| sleep.as_mut().poll_deadline(task_cx)).await;
                        self.deadline_reason()
                    })
                    .await
                }
                None => cancelled.await,
            }
        });
        std::future::poll_fn(|task_cx| {
            // Scope each poll, never an await: checkpoint and oneshot polling
            // must keep the origin's driverless fallback without changing the
            // surrounding driver's context while this future is suspended.
            let _current = self.cx.clone().set_current_restricted();
            cancellation.as_mut().poll(task_cx)
        })
        .await
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_client_race_origin<F>(
    origin: Option<&RemoteRequestOrigin>,
    future: F,
) -> RemoteClientCancelRace<F::Output>
where
    F: Future,
{
    match origin {
        Some(origin) => {
            futures_lite::future::race(
                async { RemoteClientCancelRace::Completed(future.await) },
                async {
                    origin.cancellation().await;
                    RemoteClientCancelRace::Cancelled
                },
            )
            .await
        }
        None => RemoteClientCancelRace::Completed(future.await),
    }
}

/// Native TCP+mTLS client for the authenticated remote-computation service.
///
/// Every protocol version retries only failures proven to precede request
/// delivery. Delivery-ambiguous timeout, framing, or transport loss fails closed,
/// as does a typed V2 in-flight response: listener deduplication is process-local
/// and cannot make a fresh-connection replay safe across restart or eviction.
/// The attempt cap and backoff are finite, and caller cancellation wakes both an
/// active attempt and its retry delay.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone)]
pub struct RemoteComputationClient {
    endpoint: SocketAddr,
    bootstrap_endpoints: Arc<[SocketAddr]>,
    server_name: String,
    tls_connector: TlsConnector,
    config: RemoteComputationClientConfig,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Debug for RemoteComputationClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationClient")
            .field("endpoint", &self.endpoint)
            .field("bootstrap_endpoints", &self.bootstrap_endpoints)
            .field("server_name", &self.server_name)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationClient {
    /// Creates a native remote client after validating its static policy.
    pub fn new(
        endpoint: SocketAddr,
        server_name: impl Into<String>,
        tls_connector: TlsConnector,
        config: RemoteComputationClientConfig,
    ) -> Result<Self, RemoteComputationClientError> {
        Self::from_bootstrap_endpoints([endpoint], server_name, tls_connector, config)
    }

    /// Creates a native remote client from an ordered static bootstrap set.
    ///
    /// The first endpoint remains the primary endpoint returned by
    /// [`Self::endpoint`]. Later endpoints are tried in order, wrapping only
    /// when the configured attempt cap exceeds the set length. Failover is
    /// restricted to transient TCP or TLS failures that occur before request
    /// publication; delivery-ambiguous failures never advance the set.
    pub fn from_bootstrap_endpoints(
        endpoints: impl IntoIterator<Item = SocketAddr>,
        server_name: impl Into<String>,
        tls_connector: TlsConnector,
        config: RemoteComputationClientConfig,
    ) -> Result<Self, RemoteComputationClientError> {
        config.validate()?;
        let server_name = server_name.into();
        TlsConnector::validate_domain(&server_name)
            .map_err(RemoteComputationClientError::InvalidServerName)?;
        let bootstrap_endpoints = endpoints.into_iter().collect::<Vec<_>>();
        let Some(&endpoint) = bootstrap_endpoints.first() else {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client bootstrap endpoints must be nonempty",
            ));
        };
        if bootstrap_endpoints
            .iter()
            .enumerate()
            .any(|(index, endpoint)| bootstrap_endpoints[..index].contains(endpoint))
        {
            return Err(RemoteComputationClientError::InvalidConfig(
                "remote client bootstrap endpoints must be unique",
            ));
        }
        Ok(Self {
            endpoint,
            bootstrap_endpoints: Arc::from(bootstrap_endpoints.into_boxed_slice()),
            server_name,
            tls_connector,
            config,
        })
    }

    /// Clones this client with a replacement ordered bootstrap endpoint set.
    ///
    /// Server-name validation, TLS trust and client identity, enforcing
    /// certificate pins, frame limits, and retry/time bounds are retained from
    /// this client. The replacement is validated before it is returned, so an
    /// empty or duplicate endpoint set cannot become a publishable route.
    pub fn with_bootstrap_endpoints(
        &self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, RemoteComputationClientError> {
        Self::from_bootstrap_endpoints(
            endpoints,
            self.server_name.clone(),
            self.tls_connector.clone(),
            self.config,
        )
    }

    /// Clones this client against the current endpoint snapshot from discovery.
    ///
    /// Callers remain responsible for successfully polling the discovery
    /// source before reading its snapshot and for publishing the returned
    /// client or route. This method starts no polling task and reads no ambient
    /// clock or resolver itself.
    pub fn with_discovered_endpoints<D>(
        &self,
        discovery: &D,
    ) -> Result<Self, RemoteComputationClientError>
    where
        D: crate::service::Discover<Key = SocketAddr> + ?Sized,
    {
        self.with_bootstrap_endpoints(discovery.endpoints())
    }

    /// Primary destination socket, retained for single-endpoint API compatibility.
    #[must_use]
    pub const fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// Ordered static endpoints eligible for pre-delivery failover.
    #[must_use]
    pub fn bootstrap_endpoints(&self) -> &[SocketAddr] {
        &self.bootstrap_endpoints
    }

    /// TLS SNI/server-certificate name.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Bounded connection and retry policy.
    #[must_use]
    pub const fn config(&self) -> RemoteComputationClientConfig {
        self.config
    }

    fn endpoint_for_attempt(&self, attempt: usize) -> SocketAddr {
        debug_assert!(attempt > 0, "remote client attempts are one-based");
        self.bootstrap_endpoints[(attempt.saturating_sub(1)) % self.bootstrap_endpoints.len()]
    }

    /// Connects, authenticates, and starts one same-connection V3 or V4 operation.
    ///
    /// The configured attempt timeout bounds TCP, TLS, request delivery, and
    /// the initial accepted/terminal event only. Once returned, the session's
    /// request lease and caller context govern operation lifetime. This method
    /// retries only transient TCP or TLS establishment failures that precede
    /// the request write. A dropped authenticated stream causes the V3 listener
    /// to cancel and drain its connection-owned child and is never replayed.
    pub async fn start_session(
        &self,
        cx: &Cx,
        request: &RemoteServiceWireRequest,
    ) -> Result<
        RemoteComputationSessionStart<crate::tls::TlsStream<TcpStream>>,
        RemoteComputationClientError,
    > {
        self.start_session_before_dispatch(cx, request, None, None)
            .await
    }

    /// Starts a session while preserving the original request's local deadline.
    ///
    /// Finite V4 budgets are converted immediately before request publication,
    /// after TCP, TLS, and any retry backoff. The caller must continue using its
    /// context while collecting the session outcome: relative wire deadlines
    /// cannot account for time spent in transit between independent clocks.
    pub async fn start_session_from_spawn_request(
        &self,
        cx: &Cx,
        hello: RemotePeerHello,
        request: &SpawnRequest,
    ) -> Result<
        RemoteComputationSessionStart<crate::tls::TlsStream<TcpStream>>,
        RemoteComputationClientError,
    > {
        let wire = RemoteServiceWireRequest::from_spawn_request_at(
            hello,
            request,
            remote_client_owner_now(cx),
        )
        .map_err(|source| RemoteComputationClientError::Session {
            attempts: 0,
            source: RemoteServiceSessionError::Service(source),
        })?;
        let origin = RemoteRequestOrigin::new(cx, request);
        let mut started = self
            .start_session_before_dispatch(cx, &wire, Some(&origin), None)
            .await?;
        if let RemoteComputationSessionStart::Running(session) = &mut started {
            session.origin = Some(origin);
        }
        Ok(started)
    }

    async fn start_session_before_dispatch(
        &self,
        cx: &Cx,
        request: &RemoteServiceWireRequest,
        origin: Option<&RemoteRequestOrigin>,
        before_dispatch: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<
        RemoteComputationSessionStart<crate::tls::TlsStream<TcpStream>>,
        RemoteComputationClientError,
    > {
        if remote_client_is_cancelled(cx) || origin.is_some_and(RemoteRequestOrigin::is_cancelled) {
            return Err(RemoteComputationClientError::Cancelled { attempts: 0 });
        }
        let presented = request.hello().protocol_version();
        if !presented.uses_session() {
            return Err(RemoteComputationClientError::Session {
                attempts: 0,
                source: RemoteServiceSessionError::WrongProtocol { presented },
            });
        }
        if request.has_relative_deadline() && origin.is_none() {
            return Err(RemoteComputationClientError::Session {
                attempts: 0,
                source: RemoteServiceSessionError::Service(
                    RemoteServiceWireRequest::missing_origin_clock(),
                ),
            });
        }
        if let Err(source) =
            encode_remote_service_frame(request, self.config.wire_limits.max_frame_bytes())
        {
            return Err(RemoteComputationClientError::Session {
                attempts: 0,
                source: RemoteServiceSessionError::Service(source),
            });
        }

        let mut attempts = 0_usize;
        loop {
            if remote_client_is_cancelled(cx)
                || origin.is_some_and(RemoteRequestOrigin::is_cancelled)
            {
                return Err(RemoteComputationClientError::Cancelled { attempts });
            }
            attempts = attempts.saturating_add(1);
            let endpoint = self.endpoint_for_attempt(attempts);
            let attempt = match remote_client_race_origin(
                origin,
                remote_client_race_cancellation(
                    cx,
                    remote_client_attempt_timeout(
                        cx,
                        self.config.attempt_timeout,
                        // As in `call`.
                        crate::util::erase_send(self.start_session_once(
                            endpoint,
                            cx,
                            request,
                            origin,
                            before_dispatch,
                        )),
                    ),
                ),
            )
            .await
            {
                RemoteClientCancelRace::Completed(RemoteClientCancelRace::Completed(result)) => {
                    result.unwrap_or_else(|_| {
                        Err(RemoteComputationClientAttemptError::Timeout(
                            self.config.attempt_timeout,
                        ))
                    })
                }
                RemoteClientCancelRace::Completed(RemoteClientCancelRace::Cancelled)
                | RemoteClientCancelRace::Cancelled => {
                    return Err(RemoteComputationClientError::CancelledDuringAttempt { attempts });
                }
            };
            if remote_client_is_cancelled(cx)
                || origin.is_some_and(RemoteRequestOrigin::is_cancelled)
            {
                return Err(RemoteComputationClientError::CancelledDuringAttempt { attempts });
            }
            match attempt {
                Ok(started) => return Ok(started),
                Err(error) if attempts < self.config.max_attempts && error.is_retryable() => {
                    match remote_client_race_origin(origin, self.sleep_before_retry(cx, attempts))
                        .await
                    {
                        RemoteClientCancelRace::Completed(result) => result?,
                        RemoteClientCancelRace::Cancelled => {
                            return Err(RemoteComputationClientError::Cancelled { attempts });
                        }
                    }
                }
                Err(error) => return Err(error.into_public(attempts)),
            }
        }
    }

    /// Connects, authenticates, and executes one bounded request.
    pub async fn call(
        &self,
        cx: &Cx,
        request: &RemoteServiceWireRequest,
    ) -> Result<RemoteServiceWireResponse, RemoteComputationClientError> {
        if remote_client_is_cancelled(cx) {
            return Err(RemoteComputationClientError::Cancelled { attempts: 0 });
        }
        if request.has_relative_deadline() {
            return Err(RemoteComputationClientError::Exchange {
                attempts: 0,
                source: RemoteServiceWireRequest::missing_origin_clock(),
            });
        }
        if let Err(source) =
            encode_remote_service_frame(request, self.config.wire_limits.max_frame_bytes())
        {
            return Err(RemoteComputationClientError::Exchange {
                attempts: 0,
                source,
            });
        }
        let mut attempts = 0_usize;
        loop {
            if remote_client_is_cancelled(cx) {
                return Err(RemoteComputationClientError::Cancelled { attempts });
            }
            attempts = attempts.saturating_add(1);
            let endpoint = self.endpoint_for_attempt(attempts);
            let attempt = match remote_client_race_cancellation(
                cx,
                remote_client_attempt_timeout(
                    cx,
                    self.config.attempt_timeout,
                    // Dial, TLS handshake and exchange are a large future, and an unoptimized
                    // build keeps a copy of it in every layer above. One allocation for each
                    // new connection keeps it off the caller's stack.
                    crate::util::erase_send(self.call_once(endpoint, cx, request)),
                ),
            )
            .await
            {
                RemoteClientCancelRace::Completed(result) => result.unwrap_or_else(|_| {
                    Err(RemoteComputationClientAttemptError::Timeout(
                        self.config.attempt_timeout,
                    ))
                }),
                RemoteClientCancelRace::Cancelled => {
                    return Err(RemoteComputationClientError::CancelledDuringAttempt { attempts });
                }
            };
            if remote_client_is_cancelled(cx) {
                return Err(RemoteComputationClientError::CancelledDuringAttempt { attempts });
            }
            match attempt {
                Ok(response) => {
                    let expected = request.remote_task_id().raw();
                    let actual = response.remote_task_id().raw();
                    if actual != expected {
                        return Err(RemoteComputationClientError::ResponseTaskMismatch {
                            attempts,
                            expected,
                            actual,
                        });
                    }
                    return Ok(response);
                }
                Err(error) if attempts < self.config.max_attempts && error.is_retryable() => {
                    self.sleep_before_retry(cx, attempts).await?;
                }
                Err(error) => return Err(error.into_public(attempts)),
            }
        }
    }

    async fn call_once(
        &self,
        endpoint: SocketAddr,
        cx: &Cx,
        request: &RemoteServiceWireRequest,
    ) -> Result<RemoteServiceWireResponse, RemoteComputationClientAttemptError> {
        if request.hello().protocol_version().uses_session() {
            // V3 sends an Accepted/Terminal session envelope, not the bare
            // V1/V2 response. Retain the session's framed decoder through
            // terminal collection so buffered events are not discarded.
            return match self
                .start_session_once(endpoint, cx, request, None, None)
                .await?
            {
                RemoteComputationSessionStart::Running(session) => session
                    .wait(cx)
                    .await
                    .map_err(RemoteComputationClientAttemptError::Session),
                RemoteComputationSessionStart::Terminal(response) => Ok(response),
            };
        }
        let stream = TcpStreamBuilder::new(endpoint)
            .connect_timeout(self.config.connect_timeout)
            .nodelay(self.config.tcp_nodelay)
            .connect()
            .await
            .map_err(RemoteComputationClientAttemptError::Connect)?;
        let mut stream = self
            .tls_connector
            .connect(&self.server_name, stream)
            .await
            .map_err(RemoteComputationClientAttemptError::Tls)?;
        call_tls_computation_once(cx, &mut stream, request, self.config.wire_limits)
            .await
            .map_err(RemoteComputationClientAttemptError::Exchange)
    }

    async fn start_session_once(
        &self,
        endpoint: SocketAddr,
        cx: &Cx,
        request: &RemoteServiceWireRequest,
        origin: Option<&RemoteRequestOrigin>,
        before_dispatch: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<
        RemoteComputationSessionStart<crate::tls::TlsStream<TcpStream>>,
        RemoteComputationClientAttemptError,
    > {
        let stream = TcpStreamBuilder::new(endpoint)
            .connect_timeout(self.config.connect_timeout)
            .nodelay(self.config.tcp_nodelay)
            .connect()
            .await
            .map_err(RemoteComputationClientAttemptError::Connect)?;
        let stream = self
            .tls_connector
            .connect(&self.server_name, stream)
            .await
            .map_err(RemoteComputationClientAttemptError::Tls)?;
        if origin.is_some_and(RemoteRequestOrigin::is_cancelled) {
            return Err(RemoteComputationClientAttemptError::Session(
                RemoteServiceSessionError::Cancelled,
            ));
        }
        if before_dispatch.is_some_and(|admit| !admit()) {
            return Err(RemoteComputationClientAttemptError::Session(
                RemoteServiceSessionError::Cancelled,
            ));
        }
        // No await separates this clock reading from frame serialization. The
        // original absolute deadline survives every pre-delivery retry.
        let refreshed = origin.map(|origin| origin.request_at_dispatch(request));
        RemoteComputationSession::start(
            cx,
            stream,
            refreshed.as_ref().unwrap_or(request),
            self.config.wire_limits,
        )
        .await
        .map_err(RemoteComputationClientAttemptError::Session)
    }

    async fn sleep_before_retry(
        &self,
        cx: &Cx,
        completed_attempts: usize,
    ) -> Result<(), RemoteComputationClientError> {
        if remote_client_is_cancelled(cx) {
            return Err(RemoteComputationClientError::Cancelled {
                attempts: completed_attempts,
            });
        }
        let delay = self.config.retry_delay(cx, completed_attempts);
        if !delay.is_zero() {
            if matches!(
                remote_client_race_cancellation(cx, remote_client_sleep_on_owner_clock(cx, delay))
                    .await,
                RemoteClientCancelRace::Cancelled
            ) {
                return Err(RemoteComputationClientError::Cancelled {
                    attempts: completed_attempts,
                });
            }
        }
        if remote_client_is_cancelled(cx) {
            return Err(RemoteComputationClientError::Cancelled {
                attempts: completed_attempts,
            });
        }
        Ok(())
    }
}

/// Default cap on live operations admitted by [`NativeRemoteRuntime`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub const DEFAULT_NATIVE_REMOTE_MAX_IN_FLIGHT: usize = 256;

/// Provisioned destination route for [`NativeRemoteRuntime`].
///
/// This value deliberately binds one logical destination to one validated
/// client/bootstrap policy and one V3 peer hello. A caller can manually convert
/// a successful [`crate::service::Discover`] snapshot through
/// [`Self::with_discovered_endpoints`] and publish it with
/// [`NativeRemoteRuntime::replace_routes`], or run a
/// [`NativeRemoteDiscoveryDriver`] as a caller-owned structured task.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug)]
pub struct NativeRemoteRoute {
    destination: NodeId,
    hello: RemotePeerHello,
    client: RemoteComputationClient,
    membership: Option<(
        crate::distributed::membership::owned::OwnedMembershipController,
        u64,
    )>,
    swim_liveness: Option<crate::distributed::membership::driver::SwimObserver>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteRoute {
    /// Creates one immutable logical-node route.
    #[must_use]
    pub const fn new(
        destination: NodeId,
        hello: RemotePeerHello,
        client: RemoteComputationClient,
    ) -> Self {
        Self {
            destination,
            hello,
            client,
            membership: None,
            swim_liveness: None,
        }
    }

    /// Logical destination selected by [`spawn_remote`].
    #[must_use]
    pub const fn destination(&self) -> &NodeId {
        &self.destination
    }

    /// V3 hello bound to the authenticated client identity.
    #[must_use]
    pub const fn hello(&self) -> &RemotePeerHello {
        &self.hello
    }

    /// TCP+mTLS client used for this destination.
    #[must_use]
    pub const fn client(&self) -> &RemoteComputationClient {
        &self.client
    }

    /// Bind new native admissions to one authenticated membership incarnation.
    ///
    /// This is an explicit local authorization: the route's logical destination
    /// and `incarnation` are bound to the client's single enforcing server SPKI
    /// pin. Missing, audit-only, certificate-only or multiple pins are refused.
    /// Provision that identity independently; membership statements do not
    /// attest a process incarnation, replace TLS pins, or issue capabilities.
    ///
    /// A native runtime selects this route only while the shared controller is
    /// open and its latest authenticated statement is Alive at exactly this
    /// incarnation. Unknown, Suspect, Dead, Left and superseded members refuse
    /// new work. No polling loop, event cursor or discovery snapshot can leave
    /// an older authorization cached. Endpoint refresh preserves this binding.
    /// A same-incarnation recovery from Suspect can resume admission; rejoin at
    /// a newer incarnation requires an explicitly rebound route publication.
    ///
    /// Eligibility linearizes when native submission selects its route; a later
    /// decision does not retract that selection. Admitted operations retain
    /// their client for cancellation and drain. This gate alone does not revoke
    /// them. Use the controller's `run_remote` ownership API when membership loss
    /// must also cancel and drain existing work and settle its checked runtime
    /// lease. Fixed admitted native domains recheck this gate at commit.
    ///
    /// This method starts no work and accepts no raw gossip as authority.
    pub fn with_membership(
        mut self,
        controller: crate::distributed::membership::owned::OwnedMembershipController,
        incarnation: u64,
    ) -> Result<Self, RemoteComputationClientError> {
        if self.client.tls_connector.single_enforcing_spki().is_none() {
            return Err(RemoteComputationClientError::InvalidConfig(
                "membership routes require one enforcing server SPKI pin",
            ));
        }
        self.membership = Some((controller, incarnation));
        Ok(self)
    }

    /// Tighten authenticated admission with a runtime-driven SWIM liveness veto.
    ///
    /// Call [`Self::with_membership`] first. The separately provisioned authority,
    /// exact incarnation and enforcing TLS pin remain mandatory. Gossip cannot
    /// grant permission, replace endpoints or pins, or revive a revoked generation.
    /// The observer must see the same logical destination as this route.
    ///
    /// New submissions require both current authenticated permission and direct
    /// contact with an Alive peer from a running detector. Merely configuring a
    /// seed is insufficient. Unknown, suspect, departed and stopped observations
    /// refuse new work. An Alive rumor after suspicion needs renewed direct
    /// contact before it removes the veto. Discovery endpoint refresh retains
    /// this binding; bounded admission reservations recheck it at dispatch.
    ///
    /// SWIM remains unauthenticated failure detection on a trusted network, not
    /// identity evidence or a wall-clock availability guarantee. It can deny
    /// service but cannot create authority. This gate does not cancel existing
    /// operations: their original client and control capacity remain available
    /// for drain. Use membership-owned work and authenticated controller updates
    /// when actual lease revocation and subtree cleanup are required.
    ///
    /// The caller owns and runs the detector task; this method starts no work.
    /// Routes without this opt-in preserve their existing behavior.
    pub fn with_swim_liveness(
        mut self,
        observer: crate::distributed::membership::driver::SwimObserver,
    ) -> Result<Self, RemoteComputationClientError> {
        if self.membership.is_none() {
            return Err(RemoteComputationClientError::InvalidConfig(
                "SWIM route liveness requires authenticated membership",
            ));
        }
        self.swim_liveness = Some(observer);
        Ok(self)
    }

    /// Clones this route with a replacement ordered bootstrap endpoint set.
    ///
    /// The logical destination and V3 hello are retained exactly, while the
    /// client preserves its complete TLS and bounded-attempt policy.
    pub fn with_bootstrap_endpoints(
        &self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, RemoteComputationClientError> {
        Ok(Self {
            destination: self.destination.clone(),
            hello: self.hello.clone(),
            client: self.client.with_bootstrap_endpoints(endpoints)?,
            membership: self.membership.clone(),
            swim_liveness: self.swim_liveness.clone(),
        })
    }

    /// Clones this route against the current caller-polled discovery snapshot.
    ///
    /// This is a synchronous snapshot conversion only. It does not poll,
    /// schedule, retry, or publish discovery changes on the caller's behalf.
    pub fn with_discovered_endpoints<D>(
        &self,
        discovery: &D,
    ) -> Result<Self, RemoteComputationClientError>
    where
        D: crate::service::Discover<Key = SocketAddr> + ?Sized,
    {
        Ok(Self {
            destination: self.destination.clone(),
            hello: self.hello.clone(),
            client: self.client.with_discovered_endpoints(discovery)?,
            membership: self.membership.clone(),
            swim_liveness: self.swim_liveness.clone(),
        })
    }
}

/// Default interval between successful native remote discovery polls.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub const DEFAULT_NATIVE_REMOTE_DISCOVERY_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Default delay after a refused or failed native remote discovery poll.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub const DEFAULT_NATIVE_REMOTE_DISCOVERY_RETRY_BACKOFF: Duration = Duration::from_secs(5);

/// Default consecutive discovery-failure budget before the driver stops.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub const DEFAULT_NATIVE_REMOTE_DISCOVERY_MAX_CONSECUTIVE_FAILURES: usize = 8;

/// Polling and retry policy for [`NativeRemoteDiscoveryDriver`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeRemoteDiscoveryConfig {
    poll_interval: Duration,
    retry_backoff: Duration,
    max_consecutive_failures: usize,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteDiscoveryConfig {
    /// Creates the production-oriented active discovery policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            poll_interval: DEFAULT_NATIVE_REMOTE_DISCOVERY_POLL_INTERVAL,
            retry_backoff: DEFAULT_NATIVE_REMOTE_DISCOVERY_RETRY_BACKOFF,
            max_consecutive_failures: DEFAULT_NATIVE_REMOTE_DISCOVERY_MAX_CONSECUTIVE_FAILURES,
        }
    }

    /// Sets the interval after a successful or unchanged poll.
    #[must_use]
    pub const fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Sets the bounded delay after a source or snapshot failure.
    #[must_use]
    pub const fn with_retry_backoff(mut self, retry_backoff: Duration) -> Self {
        self.retry_backoff = retry_backoff;
        self
    }

    /// Sets the consecutive failure budget before the driver terminates.
    #[must_use]
    pub const fn with_max_consecutive_failures(mut self, max_consecutive_failures: usize) -> Self {
        self.max_consecutive_failures = max_consecutive_failures;
        self
    }

    /// Interval after a successful or unchanged poll.
    #[must_use]
    pub const fn poll_interval(self) -> Duration {
        self.poll_interval
    }

    /// Delay after a source or snapshot failure.
    #[must_use]
    pub const fn retry_backoff(self) -> Duration {
        self.retry_backoff
    }

    /// Consecutive failure budget before terminal refusal.
    #[must_use]
    pub const fn max_consecutive_failures(self) -> usize {
        self.max_consecutive_failures
    }

    pub(crate) fn validate(self) -> Result<(), NativeRemoteDiscoveryBuildError> {
        if self.poll_interval.is_zero() {
            return Err(NativeRemoteDiscoveryBuildError::ZeroPollInterval);
        }
        if self.retry_backoff.is_zero() {
            return Err(NativeRemoteDiscoveryBuildError::ZeroRetryBackoff);
        }
        if self.max_consecutive_failures == 0 {
            return Err(NativeRemoteDiscoveryBuildError::ZeroMaxConsecutiveFailures);
        }
        Ok(())
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Default for NativeRemoteDiscoveryConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Invalid active-discovery driver configuration.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeRemoteDiscoveryBuildError {
    /// Successful polls must not create a zero-delay loop.
    ZeroPollInterval,
    /// Failed polls must not create a zero-delay retry loop.
    ZeroRetryBackoff,
    /// A zero failure budget would prevent the initial poll.
    ZeroMaxConsecutiveFailures,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for NativeRemoteDiscoveryBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroPollInterval => {
                f.write_str("native remote discovery poll interval must be nonzero")
            }
            Self::ZeroRetryBackoff => {
                f.write_str("native remote discovery retry backoff must be nonzero")
            }
            Self::ZeroMaxConsecutiveFailures => {
                f.write_str("native remote discovery max consecutive failures must be nonzero")
            }
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::error::Error for NativeRemoteDiscoveryBuildError {}

/// Terminal accounting from one caller-owned discovery driver run.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeRemoteDiscoveryReport {
    polls: u64,
    route_publications: u64,
    unchanged_snapshots: u64,
    source_failures: u64,
    refused_snapshots: u64,
    final_route_generation: u64,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteDiscoveryReport {
    /// Completed source polls, including failed polls.
    #[must_use]
    pub const fn polls(&self) -> u64 {
        self.polls
    }

    /// Changed endpoint snapshots published to the selected destination.
    #[must_use]
    pub const fn route_publications(&self) -> u64 {
        self.route_publications
    }

    /// Valid endpoint snapshots that already matched the live route.
    #[must_use]
    pub const fn unchanged_snapshots(&self) -> u64 {
        self.unchanged_snapshots
    }

    /// Discovery-source poll failures.
    #[must_use]
    pub const fn source_failures(&self) -> u64 {
        self.source_failures
    }

    /// Empty, duplicate, or otherwise invalid endpoint snapshots.
    #[must_use]
    pub const fn refused_snapshots(&self) -> u64 {
        self.refused_snapshots
    }

    /// Route generation observed when the driver stopped.
    #[must_use]
    pub const fn final_route_generation(&self) -> u64 {
        self.final_route_generation
    }
}

/// Terminal failure from [`NativeRemoteDiscoveryDriver::run`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeRemoteDiscoveryError {
    /// The supplied context does not carry blocking-pool authority.
    BlockingPoolUnavailable {
        /// Logical destination whose discovery source was not polled.
        destination: NodeId,
        /// Zero-poll accounting captured at refusal.
        report: NativeRemoteDiscoveryReport,
    },
    /// The selected destination was removed while the driver was active.
    DestinationRemoved {
        /// Logical destination that must not be resurrected.
        destination: NodeId,
        /// Accounting through the terminal poll.
        report: NativeRemoteDiscoveryReport,
    },
    /// Consecutive source or snapshot failures exhausted the configured budget.
    RetryExhausted {
        /// Logical destination whose route retained its last-known-good value.
        destination: NodeId,
        /// Consecutive failures observed.
        consecutive_failures: usize,
        /// Last typed source or validation diagnostic.
        last_failure: String,
        /// Accounting through the terminal failure.
        report: NativeRemoteDiscoveryReport,
    },
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteDiscoveryError {
    /// Terminal accounting captured with the failure.
    #[must_use]
    pub const fn report(&self) -> &NativeRemoteDiscoveryReport {
        match self {
            Self::BlockingPoolUnavailable { report, .. }
            | Self::DestinationRemoved { report, .. }
            | Self::RetryExhausted { report, .. } => report,
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for NativeRemoteDiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockingPoolUnavailable { destination, .. } => write!(
                f,
                "native remote discovery for {destination} requires blocking-pool authority"
            ),
            Self::DestinationRemoved { destination, .. } => write!(
                f,
                "native remote discovery destination {destination} was removed"
            ),
            Self::RetryExhausted {
                destination,
                consecutive_failures,
                last_failure,
                ..
            } => write!(
                f,
                "native remote discovery for {destination} exhausted {consecutive_failures} consecutive failures: {last_failure}"
            ),
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::error::Error for NativeRemoteDiscoveryError {}

/// Caller-owned active discovery driver for one native remote destination.
///
/// The driver never spawns or detaches itself. Callers run it in an owned
/// region task and cancel that task when refresh should stop. Synchronous
/// discovery polling runs on the supplied context's blocking pool and is always
/// awaited to completion, so cancellation can wait for the current source poll;
/// production discovery sources must therefore bound their own poll operation.
/// A context without blocking-pool authority is refused before the first poll.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub struct NativeRemoteDiscoveryDriver<D> {
    runtime: Arc<dyn NativeRemoteDiscoveryRoutes>,
    destination: NodeId,
    discovery: Arc<D>,
    config: NativeRemoteDiscoveryConfig,
}

// A node must update its provisioning catalog and native routes together. This
// private target seam keeps the public standalone driver's behavior unchanged.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub(crate) trait NativeRemoteDiscoveryRoutes: Send + Sync {
    fn route_generation(&self) -> u64;

    fn stop_reason(&self, _destination: &NodeId) -> Option<NativeRemoteDiscoveryStop> {
        None
    }

    fn refresh_discovered_route(
        &self,
        destination: &NodeId,
        endpoints: Vec<SocketAddr>,
    ) -> Result<NativeRemoteRouteRefresh, NativeRemoteRouteRefreshError>;
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy)]
pub(crate) enum NativeRemoteDiscoveryStop {
    Cancelled,
    DestinationRemoved,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl<D> fmt::Debug for NativeRemoteDiscoveryDriver<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeRemoteDiscoveryDriver")
            .field("destination", &self.destination)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl<D> NativeRemoteDiscoveryDriver<D>
where
    D: crate::service::Discover<Key = SocketAddr> + Send + Sync + 'static,
{
    /// Validates and constructs a driver without starting any work.
    pub fn new(
        runtime: Arc<NativeRemoteRuntime>,
        destination: NodeId,
        discovery: Arc<D>,
        config: NativeRemoteDiscoveryConfig,
    ) -> Result<Self, NativeRemoteDiscoveryBuildError> {
        Self::with_routes(runtime, destination, discovery, config)
    }

    pub(crate) fn with_routes(
        runtime: Arc<dyn NativeRemoteDiscoveryRoutes>,
        destination: NodeId,
        discovery: Arc<D>,
        config: NativeRemoteDiscoveryConfig,
    ) -> Result<Self, NativeRemoteDiscoveryBuildError> {
        config.validate()?;
        Ok(Self {
            runtime,
            destination,
            discovery,
            config,
        })
    }

    /// Logical destination updated by this driver.
    #[must_use]
    pub const fn destination(&self) -> &NodeId {
        &self.destination
    }

    fn stopped(
        &self,
        reason: NativeRemoteDiscoveryStop,
        mut report: NativeRemoteDiscoveryReport,
    ) -> Result<NativeRemoteDiscoveryReport, NativeRemoteDiscoveryError> {
        report.final_route_generation = self.runtime.route_generation();
        match reason {
            NativeRemoteDiscoveryStop::Cancelled => Ok(report),
            NativeRemoteDiscoveryStop::DestinationRemoved => {
                Err(NativeRemoteDiscoveryError::DestinationRemoved {
                    destination: self.destination.clone(),
                    report,
                })
            }
        }
    }

    /// Runs immediate and periodic discovery until caller cancellation.
    ///
    /// Cancellation is a successful structured stop and returns the terminal
    /// report. Removing the selected destination or exhausting the bounded
    /// failure budget returns a typed terminal error. Every invalid snapshot
    /// retains the last-known-good route.
    pub async fn run(
        &self,
        cx: &Cx,
    ) -> Result<NativeRemoteDiscoveryReport, NativeRemoteDiscoveryError> {
        let mut report = NativeRemoteDiscoveryReport {
            final_route_generation: self.runtime.route_generation(),
            ..NativeRemoteDiscoveryReport::default()
        };
        if cx.checkpoint().is_err() {
            return Ok(report);
        }
        // A pool that forbids blocking work is no pool for this driver: it polls discovery on the pool.
        let Some(blocking_pool) = cx
            .blocking_pool_handle()
            .filter(|pool| !pool.forbids_blocking())
        else {
            return Err(NativeRemoteDiscoveryError::BlockingPoolUnavailable {
                destination: self.destination.clone(),
                report,
            });
        };
        let mut consecutive_failures = 0usize;

        loop {
            if cx.checkpoint().is_err() {
                report.final_route_generation = self.runtime.route_generation();
                return Ok(report);
            }

            if let Some(reason) = self.runtime.stop_reason(&self.destination) {
                return self.stopped(reason, report);
            }

            let discovery = Arc::clone(&self.discovery);
            let poll_result = crate::runtime::spawn_blocking::spawn_blocking_on_pool(
                blocking_pool.clone(),
                move || {
                    let changes = discovery.poll_discover()?;
                    Ok::<_, D::Error>((changes, discovery.endpoints()))
                },
            )
            .await;
            report.polls = report.polls.saturating_add(1);

            // A blocking source is always drained, but its late snapshot must
            // not restore a node's withdrawn/replaced authority or closed owner.
            // The standalone target has no additional stop policy.
            if let Some(reason) = self.runtime.stop_reason(&self.destination) {
                return self.stopped(reason, report);
            }

            let failure = match poll_result {
                Ok((_changes, endpoints)) => match self
                    .runtime
                    .refresh_discovered_route(&self.destination, endpoints)
                {
                    Ok(NativeRemoteRouteRefresh::Published(generation)) => {
                        report.route_publications = report.route_publications.saturating_add(1);
                        report.final_route_generation = generation;
                        consecutive_failures = 0;
                        None
                    }
                    Ok(NativeRemoteRouteRefresh::Unchanged(generation)) => {
                        report.unchanged_snapshots = report.unchanged_snapshots.saturating_add(1);
                        report.final_route_generation = generation;
                        consecutive_failures = 0;
                        None
                    }
                    Err(NativeRemoteRouteRefreshError::DestinationRemoved) => {
                        report.final_route_generation = self.runtime.route_generation();
                        return Err(NativeRemoteDiscoveryError::DestinationRemoved {
                            destination: self.destination.clone(),
                            report,
                        });
                    }
                    Err(NativeRemoteRouteRefreshError::InvalidSnapshot(error)) => {
                        report.refused_snapshots = report.refused_snapshots.saturating_add(1);
                        Some(error.to_string())
                    }
                    Err(NativeRemoteRouteRefreshError::GenerationExhausted) => {
                        report.refused_snapshots = report.refused_snapshots.saturating_add(1);
                        Some("native remote route generation is exhausted".to_owned())
                    }
                    Err(NativeRemoteRouteRefreshError::Publication(error)) => {
                        report.refused_snapshots = report.refused_snapshots.saturating_add(1);
                        Some(error.to_string())
                    }
                    Err(NativeRemoteRouteRefreshError::Stopped) => {
                        return self.stopped(NativeRemoteDiscoveryStop::Cancelled, report);
                    }
                },
                Err(error) => {
                    report.source_failures = report.source_failures.saturating_add(1);
                    Some(error.to_string())
                }
            };

            if cx.checkpoint().is_err() {
                report.final_route_generation = self.runtime.route_generation();
                return Ok(report);
            }

            let delay = if let Some(last_failure) = failure {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= self.config.max_consecutive_failures {
                    report.final_route_generation = self.runtime.route_generation();
                    return Err(NativeRemoteDiscoveryError::RetryExhausted {
                        destination: self.destination.clone(),
                        consecutive_failures,
                        last_failure,
                        report,
                    });
                }
                self.config.retry_backoff
            } else {
                self.config.poll_interval
            };

            if matches!(
                remote_client_race_cancellation(cx, crate::time::sleep(cx.now(), delay)).await,
                RemoteClientCancelRace::Cancelled
            ) {
                report.final_route_generation = self.runtime.route_generation();
                return Ok(report);
            }
        }
    }
}

/// Admission and graceful-drain policy for [`NativeRemoteRuntime`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeRemoteRuntimeConfig {
    max_in_flight: usize,
    drain_timeout: Duration,
    automatic_lease_renewal: bool,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteRuntimeConfig {
    /// Creates the production-oriented driver policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_in_flight: DEFAULT_NATIVE_REMOTE_MAX_IN_FLIGHT,
            drain_timeout: Duration::from_secs(30),
            automatic_lease_renewal: true,
        }
    }

    /// Sets the maximum number of live V3 session tasks.
    #[must_use]
    pub const fn with_max_in_flight(mut self, max_in_flight: usize) -> Self {
        self.max_in_flight = max_in_flight;
        self
    }

    /// Sets the graceful-cancel interval before force-closing transports.
    ///
    /// This also bounds each operation's Cancel write and terminal reply wait,
    /// so closing one handle never requires closing the entire native runtime.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    /// Enables or disables automatic renewal of live native operations.
    ///
    /// Enabled by default. Renewal is requested halfway through the confirmed
    /// lease and must be acknowledged before the previous lease expires.
    /// Cancellation stops renewal and retains the configured drain bound.
    /// Disable this when the caller deliberately manages leases through
    /// [`RemoteMessage::LeaseRenewal`] or wants an unrenewed execution window.
    #[must_use]
    pub const fn with_automatic_lease_renewal(mut self, enabled: bool) -> Self {
        self.automatic_lease_renewal = enabled;
        self
    }

    /// Maximum number of live V3 session tasks.
    #[must_use]
    pub const fn max_in_flight(self) -> usize {
        self.max_in_flight
    }

    /// Graceful-cancel interval before force-close.
    #[must_use]
    pub const fn drain_timeout(self) -> Duration {
        self.drain_timeout
    }

    /// Whether live operations automatically renew their confirmed leases.
    #[must_use]
    pub const fn automatic_lease_renewal(self) -> bool {
        self.automatic_lease_renewal
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Default for NativeRemoteRuntimeConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Configuration or live route-publication error for [`NativeRemoteRuntime`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeRemoteRuntimeBuildError {
    /// A zero operation cap cannot admit remote work.
    ZeroMaxInFlight,
    /// The route advertised a protocol other than V3 or V4.
    WrongProtocol {
        /// Destination whose route was invalid.
        destination: NodeId,
        /// Version advertised by the route.
        presented: RemoteProtocolVersion,
    },
    /// The route hello asserted a different origin identity.
    OriginIdentityMismatch {
        /// Destination whose route was invalid.
        destination: NodeId,
        /// Runtime-local origin identity.
        expected: NodeId,
        /// Identity asserted by the route hello.
        presented: NodeId,
    },
    /// Two routes selected the same logical destination.
    DuplicateDestination(NodeId),
    /// The live route generation counter cannot advance further.
    RouteGenerationExhausted,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for NativeRemoteRuntimeBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxInFlight => {
                f.write_str("native remote runtime max-in-flight must be nonzero")
            }
            Self::WrongProtocol {
                destination,
                presented,
            } => write!(
                f,
                "native remote route {destination} must advertise protocol V3 or V4, got {presented}"
            ),
            Self::OriginIdentityMismatch {
                destination,
                expected,
                presented,
            } => write!(
                f,
                "native remote route {destination} asserts origin {presented}, expected {expected}"
            ),
            Self::DuplicateDestination(destination) => {
                write!(f, "duplicate native remote route for {destination}")
            }
            Self::RouteGenerationExhausted => {
                f.write_str("native remote route generation is exhausted")
            }
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::error::Error for NativeRemoteRuntimeBuildError {}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteControl {
    pending_cancel: Mutex<Option<CancelReason>>,
    pending_renewal: Mutex<Option<Duration>>,
    wake: mpsc::Sender<()>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Debug for NativeRemoteControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeRemoteControl")
            .field("cancel_pending", &self.pending_cancel.lock().is_some())
            .field("renewal_pending", &self.pending_renewal.lock().is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteControl {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (wake, receiver) = mpsc::channel(1);
        (
            Arc::new(Self {
                pending_cancel: Mutex::new(None),
                pending_renewal: Mutex::new(None),
                wake,
            }),
            receiver,
        )
    }

    fn signal(&self) -> bool {
        match self.wake.try_send(()) {
            Ok(()) | Err(mpsc::SendError::Full(())) => true,
            Err(mpsc::SendError::Disconnected(()) | mpsc::SendError::Cancelled(())) => false,
        }
    }

    fn queue_cancel(&self, reason: CancelReason) {
        let mut pending = self.pending_cancel.lock();
        if let Some(existing) = pending.as_mut() {
            existing.strengthen(&reason);
        } else {
            *pending = Some(reason);
        }
    }

    fn request_cancel(&self, reason: CancelReason) -> bool {
        self.queue_cancel(reason);
        self.signal()
    }

    fn request_renewal(&self, lease: Duration) -> bool {
        *self.pending_renewal.lock() = Some(lease);
        self.signal()
    }

    fn take_cancel(&self) -> Option<CancelReason> {
        self.pending_cancel.lock().take()
    }

    fn cancel_reason(&self) -> Option<CancelReason> {
        self.pending_cancel.lock().clone()
    }

    fn take_renewal(&self) -> Option<Duration> {
        self.pending_renewal.lock().take()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteTaskEntry {
    result: Option<oneshot::Sender<Result<RemoteOutcome, RemoteError>>>,
    state: RemoteTaskState,
    control: Arc<NativeRemoteControl>,
    control_receiver: Option<mpsc::Receiver<()>>,
    driver_cx: Option<Cx>,
    control_in_flight: bool,
    /// The in-flight control exchange is a graceful Cancel. A later cancel
    /// request must not interrupt it (asupersync-bi2462.77).
    cancel_exchange_in_flight: bool,
    request_dispatch_started: bool,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteState {
    closed: bool,
    active: BTreeSet<RemoteTaskId>,
    tasks: BTreeMap<RemoteTaskId, NativeRemoteTaskEntry>,
    drain_waiters: Vec<oneshot::Sender<()>>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteState {
    fn new() -> Self {
        Self {
            closed: false,
            active: BTreeSet::new(),
            tasks: BTreeMap::new(),
            drain_waiters: Vec::new(),
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteShared {
    max_in_flight: usize,
    drain_timeout: Duration,
    automatic_lease_renewal: bool,
    state: Mutex<NativeRemoteState>,
    retirement_notify: Option<Arc<crate::sync::Notify>>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteShared {
    fn register(
        &self,
        task_id: RemoteTaskId,
        result: oneshot::Sender<Result<RemoteOutcome, RemoteError>>,
    ) {
        let (control, control_receiver) = NativeRemoteControl::new();
        let mut state = self.state.lock();
        if state.closed || state.tasks.contains_key(&task_id) {
            drop(state);
            let _ = result.send_blocking(Err(RemoteError::TransportError(
                "native remote runtime is closed or task registration collided".to_owned(),
            )));
            return;
        }
        state.tasks.insert(
            task_id,
            NativeRemoteTaskEntry {
                result: Some(result),
                state: RemoteTaskState::Pending,
                control,
                control_receiver: Some(control_receiver),
                driver_cx: None,
                control_in_flight: false,
                cancel_exchange_in_flight: false,
                request_dispatch_started: false,
            },
        );
    }

    fn admit(&self, task_id: RemoteTaskId) -> Result<mpsc::Receiver<()>, RemoteError> {
        let mut state = self.state.lock();
        if state.closed {
            return Err(RemoteError::TransportError(
                "native remote runtime admission is closed".to_owned(),
            ));
        }
        if state.active.len() >= self.max_in_flight {
            return Err(RemoteError::SpawnRejected(
                SpawnRejectReason::CapacityExceeded,
            ));
        }
        let entry = state.tasks.get_mut(&task_id).ok_or_else(|| {
            RemoteError::TransportError(format!(
                "native remote task {task_id} was not registered before send"
            ))
        })?;
        let receiver = entry.control_receiver.take().ok_or_else(|| {
            RemoteError::TransportError(format!(
                "native remote task {task_id} was already published"
            ))
        })?;
        state.active.insert(task_id);
        Ok(receiver)
    }

    fn attach_driver_cx(&self, task_id: RemoteTaskId, cx: Cx) {
        let (pending_cancel, retired_cx) = {
            let mut state = self.state.lock();
            state.tasks.get_mut(&task_id).map_or((None, None), |entry| {
                let retired_cx = entry.driver_cx.replace(cx.clone());
                let pending_cancel = (entry.state == RemoteTaskState::Pending)
                    .then(|| entry.control.cancel_reason())
                    .flatten();
                (pending_cancel, retired_cx)
            })
        };
        if let Some(reason) = pending_cancel {
            cx.set_cancel_reason(reason);
        }
        // Context capabilities may own user-defined destructors.
        drop(retired_cx);
    }

    // A handle was dropped without consuming its result and has released its
    // receiver. complete() keeps the entry when it delivered the result, so
    // once the task is terminal and its sender was taken, nobody can consume
    // that result: remove the entry (br-asupersync-96btkn). A live task stays
    // tracked; if its sender is still here, complete() cannot deliver into
    // the released receiver and removes the entry itself.
    fn release_dropped_handle(&self, task_id: RemoteTaskId) {
        let retired = {
            let mut state = self.state.lock();
            let settled = state.tasks.get(&task_id).is_some_and(|entry| {
                entry.result.is_none()
                    && !matches!(
                        entry.state,
                        RemoteTaskState::Pending | RemoteTaskState::Running
                    )
            });
            if settled {
                state.tasks.remove(&task_id)
            } else {
                None
            }
        };
        drop(retired);
    }

    fn set_running(&self, task_id: RemoteTaskId) {
        if let Some(entry) = self.state.lock().tasks.get_mut(&task_id) {
            entry.state = RemoteTaskState::Running;
        }
    }

    fn begin_request_dispatch(&self, task_id: RemoteTaskId) -> bool {
        let mut state = self.state.lock();
        let Some(entry) = state.tasks.get_mut(&task_id) else {
            return false;
        };
        // Serialize against request_cancel before any application bytes are
        // written. After this point a server may own work even while Accepted
        // is still in flight, so cancellation must drain through the session.
        if entry.control.cancel_reason().is_some() {
            return false;
        }
        entry.request_dispatch_started = true;
        true
    }

    fn set_control_in_flight(&self, task_id: RemoteTaskId, in_flight: bool) {
        if let Some(entry) = self.state.lock().tasks.get_mut(&task_id) {
            entry.control_in_flight = in_flight;
        }
    }

    /// Marks a control exchange in flight and takes the coalesced
    /// cancellation under the state lock, so `request_cancel` sees which kind
    /// of exchange it would interrupt. A cancellation that arrives during a
    /// renewal still wakes the driver Cx. One that arrives during a Cancel
    /// exchange leaves it to finish within its drain bound: interrupting it
    /// would turn a graceful drain into a local, delivery-ambiguous
    /// cancellation (asupersync-bi2462.77).
    fn begin_control_exchange(
        &self,
        task_id: RemoteTaskId,
        control: &NativeRemoteControl,
    ) -> Option<CancelReason> {
        let mut state = self.state.lock();
        let cancel = control.take_cancel();
        if let Some(entry) = state.tasks.get_mut(&task_id) {
            entry.control_in_flight = true;
            entry.cancel_exchange_in_flight = cancel.is_some();
        }
        cancel
    }

    fn roll_back_admission(&self, task_id: RemoteTaskId) {
        // Removing a result sender or control receiver can invoke an executor
        // waker. Retire them outside the state lock, and keep the operation
        // active until that retirement finishes, including during unwinding.
        let retirement = NativeRemoteDriverRetirement {
            shared: self,
            task_id,
        };
        let retired = self.state.lock().tasks.remove(&task_id);
        drop(retired);
        drop(retirement);
    }

    fn complete(
        &self,
        task_id: RemoteTaskId,
        result: Result<RemoteOutcome, RemoteError>,
        admission: Option<Arc<admission::NativeRemoteCredit>>,
    ) {
        // On both normal return and unwind, terminal bytes retire or transfer
        // before credit, and credit retires before close can observe inactivity.
        let retirement = NativeRemoteDriverRetirement {
            shared: self,
            task_id,
        };
        let driver_admission = admission;
        let terminal_result = result;
        let terminal_state = RemoteHandle::terminal_state_for_result(&terminal_result);
        let (sender, retired_cx) = {
            let mut state = self.state.lock();
            state.tasks.get_mut(&task_id).map_or((None, None), |entry| {
                entry.state = terminal_state;
                let retired_cx = entry.driver_cx.take();
                entry.control_in_flight = false;
                entry.cancel_exchange_in_flight = false;
                (entry.result.take(), retired_cx)
            })
        };
        drop(retired_cx);
        let delivered = sender.is_some_and(|sender| sender.send_blocking(terminal_result).is_ok());
        if !delivered {
            let retired = self.state.lock().tasks.remove(&task_id);
            drop(retired);
        }
        drop(driver_admission);
        drop(retirement);
    }

    fn retire_driver(&self, task_id: RemoteTaskId) {
        let waiters = {
            let mut state = self.state.lock();
            state.active.remove(&task_id);
            if state.active.is_empty() {
                std::mem::take(&mut state.drain_waiters)
            } else {
                Vec::new()
            }
        };
        // Oneshot isolates each receiver wake panic; Notify below completes
        // its whole fanout before propagating a callback panic.
        for waiter in waiters {
            let _ = waiter.send_blocking(());
        }
        if let Some(notify) = &self.retirement_notify {
            notify.notify_waiters();
        }
    }

    fn control(&self, task_id: RemoteTaskId) -> Result<Arc<NativeRemoteControl>, RemoteError> {
        self.state
            .lock()
            .tasks
            .get(&task_id)
            .map(|entry| Arc::clone(&entry.control))
            .ok_or_else(|| {
                RemoteError::TransportError(format!(
                    "native remote task {task_id} is not active or registered"
                ))
            })
    }

    fn request_cancel(
        &self,
        task_id: RemoteTaskId,
        reason: CancelReason,
    ) -> Result<(), RemoteError> {
        let (control, pending_driver) = {
            let state = self.state.lock();
            let entry = state.tasks.get(&task_id).ok_or_else(|| {
                RemoteError::TransportError(format!(
                    "native remote task {task_id} is not active or registered"
                ))
            })?;
            // Keep publication of the reason serialized with dispatch and
            // control-exchange admission. The channel signal runs only after
            // releasing state: it can invoke a reentrant executor waker.
            entry.control.queue_cancel(reason.clone());
            // A graceful Cancel exchange already carries this request to the
            // server; interrupting its driver would abandon the drain.
            let pending_driver = ((entry.state == RemoteTaskState::Pending
                && !entry.request_dispatch_started)
                || (entry.control_in_flight && !entry.cancel_exchange_in_flight))
                .then(|| entry.driver_cx.clone())
                .flatten();
            (Arc::clone(&entry.control), pending_driver)
        };
        let signaled = control.signal();
        if let Some(cx) = pending_driver {
            cx.set_cancel_reason(reason);
        }
        if signaled {
            Ok(())
        } else {
            Err(RemoteError::TransportError(format!(
                "native remote task {task_id} control lane is closed"
            )))
        }
    }

    fn begin_drain(
        &self,
        wait_for_quiescence: bool,
    ) -> (bool, Vec<RemoteTaskId>, Option<oneshot::Receiver<()>>) {
        let mut state = self.state.lock();
        let newly_closed = !state.closed;
        state.closed = true;
        let task_ids = state.active.iter().copied().collect();
        let receiver = if state.active.is_empty() || !wait_for_quiescence {
            None
        } else {
            let (sender, receiver) = oneshot::channel();
            state.drain_waiters.push(sender);
            Some(receiver)
        };
        (newly_closed, task_ids, receiver)
    }

    fn force_close(&self) {
        let (controls, contexts) = {
            let mut state = self.state.lock();
            state.closed = true;
            let controls = state
                .active
                .iter()
                .filter_map(|task_id| state.tasks.get(task_id))
                .map(|entry| Arc::clone(&entry.control))
                .collect::<Vec<_>>();
            let contexts = state
                .active
                .iter()
                .filter_map(|task_id| state.tasks.get(task_id))
                .filter_map(|entry| entry.driver_cx.clone())
                .collect::<Vec<_>>();
            (controls, contexts)
        };
        for control in controls {
            control.request_cancel(CancelReason::shutdown());
        }
        for cx in contexts {
            cx.set_cancel_reason(CancelReason::shutdown());
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteDriverGuard {
    shared: Arc<NativeRemoteShared>,
    task_id: RemoteTaskId,
    result: Option<Result<RemoteOutcome, RemoteError>>,
    admission: Option<Arc<admission::NativeRemoteCredit>>,
}

// Field order matters: the final guard publishes/destroys terminal bytes,
// releases admission credit and only then marks the driver retired. Earlier
// fields own all request/control buffers, including before the first task poll.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemotePublishedRequest {
    wire: RemoteServiceWireRequest,
    origin: Option<RemoteRequestOrigin>,
    client: RemoteComputationClient,
    control: Arc<NativeRemoteControl>,
    control_receiver: mpsc::Receiver<()>,
    guard: NativeRemoteDriverGuard,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteDriverRetirement<'a> {
    shared: &'a NativeRemoteShared,
    task_id: RemoteTaskId,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Drop for NativeRemoteDriverRetirement<'_> {
    fn drop(&mut self) {
        // Credit release and terminal delivery can invoke user wakers. Even
        // when one panics, retirement cannot strand a native close waiter.
        let was_panicking = std::thread::panicking();
        let retired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.shared.retire_driver(self.task_id);
        }));
        if let Err(payload) = retired {
            if was_panicking {
                // An arbitrary panic payload can itself panic on destruction.
                std::mem::forget(payload);
            } else {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteDriverGuard {
    fn new(
        shared: Arc<NativeRemoteShared>,
        task_id: RemoteTaskId,
        admission: Option<Arc<admission::NativeRemoteCredit>>,
    ) -> Self {
        Self {
            shared,
            task_id,
            result: None,
            admission,
        }
    }

    fn finish(&mut self, result: Result<RemoteOutcome, RemoteError>) {
        self.result = Some(result);
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Drop for NativeRemoteDriverGuard {
    fn drop(&mut self) {
        // The publication owner's earlier fields have already destroyed all
        // request/control buffers. Only now may native close observe retirement
        // and a receiving handle transfer its terminal buffer to the caller.
        let result = self.result.take().unwrap_or_else(|| {
            Err(RemoteError::TransportError(
                "native remote driver ended before terminal publication".to_owned(),
            ))
        });
        self.shared
            .complete(self.task_id, result, self.admission.take());
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum NativeRemoteSessionRace {
    Event(Result<RemoteServiceSessionEvent, RemoteServiceSessionError>),
    Control(Result<(), mpsc::RecvError>),
    RenewalDue,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn drive_native_remote_session(
    cx: &Cx,
    shared: &NativeRemoteShared,
    task_id: RemoteTaskId,
    client: &RemoteComputationClient,
    request: &RemoteServiceWireRequest,
    origin: Option<&RemoteRequestOrigin>,
    control: &NativeRemoteControl,
    control_receiver: &mut mpsc::Receiver<()>,
) -> Result<RemoteOutcome, RemoteError> {
    let dispatched_at = Mutex::new(None);
    let before_dispatch = || {
        if !shared.begin_request_dispatch(task_id) {
            return false;
        }
        *dispatched_at.lock() = Some(cx.now());
        true
    };
    let started = client
        .start_session_before_dispatch(cx, request, origin, Some(&before_dispatch))
        .await
        .map_err(|error| {
            origin
                .and_then(RemoteRequestOrigin::cancellation_reason)
                .map_or_else(
                    || map_native_remote_client_error(cx, error),
                    RemoteError::Cancelled,
                )
        })?;
    let mut session = match started {
        RemoteComputationSessionStart::Running(session) => {
            shared.set_running(task_id);
            session
        }
        RemoteComputationSessionStart::Terminal(response) => {
            return map_native_remote_terminal(origin, response);
        }
    };
    // V3 Accepted carries no lease field. Apply the same existing service cap
    // to the requested lease, starting before the request write rather than
    // extending origin liveness by a delayed acknowledgement. A dispatched
    // operation is never replayed when this conservative deadline expires.
    let mut lease = remote_service_clamp_lease(
        request
            .session_lease()
            .expect("a running V3 session validated its requested lease"),
    );
    let dispatched_at = dispatched_at
        .into_inner()
        .expect("a running native session passed the request dispatch boundary");
    let mut expires_at = dispatched_at + lease;
    let mut renewal_at = dispatched_at + (lease / 2).max(Duration::from_nanos(1));

    loop {
        if cx.now() >= expires_at {
            cx.trace(trace_events::LEASE_EXPIRED);
            return Err(RemoteError::LeaseExpired);
        }
        let wake_at = if shared.automatic_lease_renewal {
            renewal_at.min(expires_at)
        } else {
            expires_at
        };
        let race = crate::time::timeout_at(
            wake_at,
            futures_lite::future::race(
                async {
                    NativeRemoteSessionRace::Event(
                        session
                            .exchange_event::<RemoteServiceSessionCommand>(cx, None)
                            .await,
                    )
                },
                async { NativeRemoteSessionRace::Control(control_receiver.recv(cx).await) },
            ),
        )
        .await;
        let race = match race {
            Ok(race) => race,
            Err(_) if cx.now() >= expires_at => {
                cx.trace(trace_events::LEASE_EXPIRED);
                return Err(RemoteError::LeaseExpired);
            }
            Err(_) => NativeRemoteSessionRace::RenewalDue,
        };
        match race {
            NativeRemoteSessionRace::Event(Ok(RemoteServiceSessionEvent::Terminal {
                response,
            })) => return map_native_remote_terminal(origin, response),
            NativeRemoteSessionRace::Event(Ok(_)) => {
                return Err(RemoteError::TransportError(
                    "native remote session received an unsolicited non-terminal event".to_owned(),
                ));
            }
            NativeRemoteSessionRace::Event(Err(error)) => {
                return Err(map_native_remote_session_error(
                    cx,
                    control.cancel_reason(),
                    error,
                ));
            }
            NativeRemoteSessionRace::Control(Ok(())) | NativeRemoteSessionRace::RenewalDue => {
                // Mark the control exchange and inspect coalesced state in one
                // step. A cancellation that races a renewal can then wake the
                // driver Cx and fail closed by dropping the authenticated
                // stream instead of waiting behind a lost renewal reply.
                if let Some(reason) = shared.begin_control_exchange(task_id, control) {
                    // `take_cancel` cleared the pending reason; a failed
                    // Cancel exchange must still surface as this cancellation
                    // rather than as a transport error.
                    let response = crate::time::timeout(
                        cx.now(),
                        shared.drain_timeout,
                        session.cancel(cx, reason.clone()),
                    )
                    .await
                    .map_err(|_| {
                        // The authenticated stream is dropped with the timed
                        // out exchange. This is a local delivery-ambiguous
                        // cancellation, not proof of remote task quiescence.
                        cx.trace("remote::cancel_drain_expired_delivery_ambiguous");
                        RemoteError::Cancelled(reason.clone())
                    })?
                    .map_err(|error| {
                        map_native_remote_session_error(cx, Some(reason.clone()), error)
                    })?;
                    return map_native_remote_terminal(origin, response);
                }
                let requested_renewal = control.take_renewal().or_else(|| {
                    (shared.automatic_lease_renewal && cx.now() >= renewal_at).then_some(lease)
                });
                if let Some(requested_lease) = requested_renewal {
                    let renewal_sent_at = cx.now();
                    cx.trace(trace_events::LEASE_RENEWAL_SENT);
                    let event = crate::time::timeout_at(
                        expires_at,
                        session.renew_lease(cx, requested_lease),
                    )
                    .await
                    .map_err(|_| {
                        if let Some(reason) = control.cancel_reason().or_else(|| cx.cancel_reason())
                        {
                            return RemoteError::Cancelled(reason);
                        }
                        cx.trace(trace_events::LEASE_EXPIRED);
                        RemoteError::LeaseExpired
                    })?
                    .map_err(|error| {
                        map_native_remote_session_error(cx, control.cancel_reason(), error)
                    })?;
                    shared.set_control_in_flight(task_id, false);
                    match event {
                        RemoteServiceSessionEvent::LeaseRenewed {
                            lease_secs,
                            lease_subsec_nanos,
                            ..
                        } => {
                            // renew_lease validated the task, the sequence, and
                            // a granted lease no longer than requested. An
                            // unacknowledged write never extends the prior
                            // origin-side deadline. Timeout polls the exchange
                            // first, so a ready acknowledgement observed after
                            // a late scheduler poll must not resurrect an
                            // expired lease.
                            if cx.now() >= expires_at {
                                cx.trace(trace_events::LEASE_EXPIRED);
                                return Err(RemoteError::LeaseExpired);
                            }
                            // Schedule from what the server granted: it may cap
                            // the request (R27c), never extend it. Automatic
                            // renewals keep asking for the requested lease, so
                            // one short grant does not ratchet later requests.
                            lease = remote_service_clamp_lease(requested_lease);
                            let granted = Duration::new(lease_secs, lease_subsec_nanos).min(lease);
                            expires_at = renewal_sent_at + granted;
                            renewal_at =
                                renewal_sent_at + (granted / 2).max(Duration::from_nanos(1));
                            cx.trace(trace_events::LEASE_RENEWAL_RECEIVED);
                        }
                        RemoteServiceSessionEvent::Terminal { response } => {
                            return map_native_remote_terminal(origin, response);
                        }
                        RemoteServiceSessionEvent::CommandRejected { diagnostic, .. } => {
                            return Err(RemoteError::TransportError(format!(
                                "native remote lease renewal rejected: {diagnostic}"
                            )));
                        }
                        RemoteServiceSessionEvent::Accepted { .. } => {
                            return Err(RemoteError::TransportError(
                                "native remote renewal received an accepted event".to_owned(),
                            ));
                        }
                    }
                } else {
                    shared.set_control_in_flight(task_id, false);
                }
            }
            NativeRemoteSessionRace::Control(Err(error)) => {
                return Err(RemoteError::TransportError(format!(
                    "native remote control channel failed: {error}"
                )));
            }
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn map_native_remote_client_error(cx: &Cx, error: RemoteComputationClientError) -> RemoteError {
    if let Some(reason) = cx.cancel_reason() {
        return RemoteError::Cancelled(reason);
    }
    if matches!(
        error,
        RemoteComputationClientError::Cancelled { .. }
            | RemoteComputationClientError::CancelledDuringAttempt { .. }
    ) {
        return RemoteError::Cancelled(
            cx.cancel_reason()
                .unwrap_or_else(CancelReason::parent_cancelled),
        );
    }
    RemoteError::TransportError(error.to_string())
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
/// Maps a session failure to the caller's view. `pending_cancel` is the
/// cancellation the driver was carrying when the exchange failed: the
/// control's still-pending reason, or the reason `take_cancel` had already
/// removed for the Cancel exchange itself.
fn map_native_remote_session_error(
    cx: &Cx,
    pending_cancel: Option<CancelReason>,
    error: RemoteServiceSessionError,
) -> RemoteError {
    if let Some(reason) = pending_cancel.or_else(|| cx.cancel_reason()) {
        return RemoteError::Cancelled(reason);
    }
    if matches!(error, RemoteServiceSessionError::Cancelled) {
        return RemoteError::Cancelled(
            cx.cancel_reason()
                .unwrap_or_else(CancelReason::parent_cancelled),
        );
    }
    RemoteError::TransportError(error.to_string())
}

/// Maps the terminal answer of a session. The listener labels an expired lease
/// `Deadline`, and a request whose own deadline passed as well. Only a V4 origin
/// can tell the two apart: once its deadline has passed on its own clock, the
/// answer is about that, whichever side noticed it first.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn map_native_remote_terminal(
    origin: Option<&RemoteRequestOrigin>,
    response: RemoteServiceWireResponse,
) -> Result<RemoteOutcome, RemoteError> {
    match response {
        RemoteServiceWireResponse::Outcome {
            outcome: RemoteServiceWireOutcome::Cancelled(reason),
            ..
        } if origin.is_some_and(RemoteRequestOrigin::deadline_expired) => {
            Ok(RemoteOutcome::Cancelled(reason))
        }
        response => map_native_remote_response(response),
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn map_native_remote_response(
    response: RemoteServiceWireResponse,
) -> Result<RemoteOutcome, RemoteError> {
    match response {
        RemoteServiceWireResponse::Outcome { outcome, .. } => match outcome {
            RemoteServiceWireOutcome::Success(payload) => Ok(RemoteOutcome::Success(payload)),
            RemoteServiceWireOutcome::Failed(diagnostic) => Ok(RemoteOutcome::Failed(diagnostic)),
            RemoteServiceWireOutcome::Cancelled(reason) if reason.is_time_exceeded() => {
                Err(RemoteError::LeaseExpired)
            }
            RemoteServiceWireOutcome::Cancelled(reason) => Ok(RemoteOutcome::Cancelled(reason)),
            RemoteServiceWireOutcome::Panicked(diagnostic) => {
                Ok(RemoteOutcome::Panicked(diagnostic))
            }
        },
        RemoteServiceWireResponse::Rejected {
            code, diagnostic, ..
        } => match code {
            RemoteServiceRejectionCode::ComputationDenied
            | RemoteServiceRejectionCode::ExecutableRegistryDrift => Err(
                RemoteError::SpawnRejected(SpawnRejectReason::UnknownComputation),
            ),
            RemoteServiceRejectionCode::MalformedRequest => Err(RemoteError::SpawnRejected(
                SpawnRejectReason::InvalidInput(diagnostic),
            )),
            RemoteServiceRejectionCode::IdempotencyConflict => Err(RemoteError::SpawnRejected(
                SpawnRejectReason::IdempotencyConflict,
            )),
            RemoteServiceRejectionCode::IdempotencyCapacity => Err(RemoteError::SpawnRejected(
                SpawnRejectReason::CapacityExceeded,
            )),
            _ => Err(RemoteError::TransportError(format!(
                "native remote service rejected the request ({code:?}): {diagnostic}"
            ))),
        },
    }
}

/// Production [`RemoteRuntime`] adapter backed by runtime-owned V3 sessions.
///
/// `send_message` performs only bounded local validation and scheduler
/// publication; TCP, mTLS, and lifecycle I/O run in child tasks admitted by the
/// supplied [`RuntimeHandle`]. Per-task cancellation is coalesced out of band,
/// so a dropped [`RemoteHandle`] cannot lose its cancel request to mailbox
/// saturation. Live operations automatically renew halfway through each
/// confirmed lease, allowing computations to outlive their initial lease.
/// A silent peer or missing renewal acknowledgement remains bounded by the
/// previous confirmed lease (at most the service's 24-hour cap). Cancellation
/// stops renewal; each Cancel exchange is bounded by the configured drain
/// timeout. [`NativeRemoteRuntimeConfig::with_automatic_lease_renewal`] permits
/// explicit manual lease management instead.
/// Local lease expiry or cancellation after that timeout is delivery-ambiguous
/// and is never replayed or presented as proof of remote execution quiescence.
/// Call [`close`](Self::close) to stop admission and prove local driver quiescence
/// before releasing the surrounding runtime.
///
/// The adapter retains a strong [`RuntimeHandle`], and every live
/// [`RemoteHandle`] retains the adapter copied from its [`RemoteCap`]. Consuming
/// a terminal result releases that reference automatically, so a joined handle
/// does not pin the surrounding runtime.
///
/// The constructor's routes remain available through [`Self::route`] for API
/// compatibility. An operator or discovery control plane may atomically
/// publish validated replacements through [`Self::replace_routes`]; each new
/// spawn clones one route snapshot, while already-published operations retain
/// their prior authenticated client through terminal quiescence. Active polling
/// is explicit and caller-owned through [`NativeRemoteDiscoveryDriver`]; the
/// runtime does not start an ambient discovery task, provide durable idempotency
/// across service restart, or package a deployment daemon.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub struct NativeRemoteRuntime {
    runtime: RuntimeHandle,
    local_node: NodeId,
    routes: BTreeMap<NodeId, NativeRemoteRoute>,
    live_routes: RwLock<NativeRemoteRouteSnapshot>,
    config: NativeRemoteRuntimeConfig,
    shared: Arc<NativeRemoteShared>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
struct NativeRemoteRouteSnapshot {
    generation: u64,
    routes: BTreeMap<NodeId, NativeRemoteRoute>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub(crate) enum NativeRemoteRouteRefresh {
    Published(u64),
    Unchanged(u64),
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub(crate) enum NativeRemoteRouteRefreshError {
    DestinationRemoved,
    InvalidSnapshot(RemoteComputationClientError),
    GenerationExhausted,
    Publication(NativeRemoteRuntimeBuildError),
    Stopped,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteDiscoveryRoutes for NativeRemoteRuntime {
    fn route_generation(&self) -> u64 {
        NativeRemoteRuntime::route_generation(self)
    }

    fn refresh_discovered_route(
        &self,
        destination: &NodeId,
        endpoints: Vec<SocketAddr>,
    ) -> Result<NativeRemoteRouteRefresh, NativeRemoteRouteRefreshError> {
        NativeRemoteRuntime::refresh_discovered_route(self, destination, endpoints)
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Debug for NativeRemoteRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let live_routes = self.live_routes.read();
        f.debug_struct("NativeRemoteRuntime")
            .field("local_node", &self.local_node)
            .field("route_generation", &live_routes.generation)
            .field(
                "destinations",
                &live_routes.routes.keys().collect::<Vec<_>>(),
            )
            .field("active_operations", &self.active_operations())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl NativeRemoteRuntime {
    /// Creates an adapter with the default admission and drain policy.
    pub fn new<I>(
        runtime: RuntimeHandle,
        local_node: NodeId,
        routes: I,
    ) -> Result<Self, NativeRemoteRuntimeBuildError>
    where
        I: IntoIterator<Item = NativeRemoteRoute>,
    {
        Self::with_config(
            runtime,
            local_node,
            routes,
            NativeRemoteRuntimeConfig::new(),
        )
    }

    /// Creates an adapter with an explicit admission and drain policy.
    pub fn with_config<I>(
        runtime: RuntimeHandle,
        local_node: NodeId,
        routes: I,
        config: NativeRemoteRuntimeConfig,
    ) -> Result<Self, NativeRemoteRuntimeBuildError>
    where
        I: IntoIterator<Item = NativeRemoteRoute>,
    {
        if config.max_in_flight == 0 {
            return Err(NativeRemoteRuntimeBuildError::ZeroMaxInFlight);
        }
        let indexed = Self::index_routes(&local_node, routes)?;
        let live_routes = indexed.clone();
        Ok(Self {
            runtime,
            local_node,
            routes: indexed,
            live_routes: RwLock::new(NativeRemoteRouteSnapshot {
                generation: 0,
                routes: live_routes,
            }),
            config,
            shared: Arc::new(NativeRemoteShared {
                max_in_flight: config.max_in_flight,
                drain_timeout: config.drain_timeout,
                automatic_lease_renewal: config.automatic_lease_renewal,
                state: Mutex::new(NativeRemoteState::new()),
                retirement_notify: None,
            }),
        })
    }

    fn index_routes<I>(
        local_node: &NodeId,
        routes: I,
    ) -> Result<BTreeMap<NodeId, NativeRemoteRoute>, NativeRemoteRuntimeBuildError>
    where
        I: IntoIterator<Item = NativeRemoteRoute>,
    {
        let mut indexed = BTreeMap::new();
        for route in routes {
            if !route.hello.protocol_version().uses_session() {
                return Err(NativeRemoteRuntimeBuildError::WrongProtocol {
                    destination: route.destination,
                    presented: route.hello.protocol_version(),
                });
            }
            if route.hello.peer_node() != local_node {
                return Err(NativeRemoteRuntimeBuildError::OriginIdentityMismatch {
                    destination: route.destination,
                    expected: local_node.clone(),
                    presented: route.hello.peer_node().clone(),
                });
            }
            let destination = route.destination.clone();
            if indexed.insert(destination.clone(), route).is_some() {
                return Err(NativeRemoteRuntimeBuildError::DuplicateDestination(
                    destination,
                ));
            }
        }
        Ok(indexed)
    }

    /// Local identity every configured route must present.
    #[must_use]
    pub const fn local_node(&self) -> &NodeId {
        &self.local_node
    }

    /// Initial immutable route for a logical destination.
    ///
    /// This borrowed view intentionally preserves the original constructor API.
    /// Use [`Self::effective_route`] to observe live replacements.
    #[must_use]
    pub fn route(&self, destination: &NodeId) -> Option<&NativeRemoteRoute> {
        self.routes.get(destination)
    }

    /// Owned route currently eligible to admit new work for a destination.
    ///
    /// Opt-in membership bindings are checked against the controller's current
    /// authenticated state. Withdrawal takes effect even when discovery retains
    /// an older endpoint snapshot. This observation reserves no permission;
    /// actual native submission checks the binding again through this method.
    /// An opted-in SWIM detector supplies an additional liveness veto; it never
    /// substitutes for authenticated membership or the route's TLS identity.
    #[must_use]
    pub fn effective_route(&self, destination: &NodeId) -> Option<NativeRemoteRoute> {
        // Release the route lock before inspecting membership. Neither policy
        // validation nor dropping a controller clone needs nested runtime locks.
        let route = self.live_routes.read().routes.get(destination).cloned()?;
        if let Some((controller, incarnation)) = &route.membership
            && !controller.permits_native_route(destination, *incarnation)
        {
            return None;
        }
        if route
            .swim_liveness
            .as_ref()
            .is_some_and(|observer| !observer.has_live_contact(destination))
        {
            return None;
        }
        Some(route)
    }

    /// Generation of the validated route catalog.
    ///
    /// Authenticated membership and opt-in SWIM liveness may change eligibility
    /// without publishing another catalog or advancing this generation.
    #[must_use]
    pub fn route_generation(&self) -> u64 {
        self.live_routes.read().generation
    }

    /// Atomically replaces the complete route snapshot used for new spawns.
    ///
    /// Every candidate route is validated before the write lock is acquired, so
    /// an invalid update leaves the last-known-good snapshot untouched. Already
    /// published operations retain the client cloned from their admitted route;
    /// replacement and removal affect only later calls to [`spawn_remote`].
    pub fn replace_routes<I>(&self, routes: I) -> Result<u64, NativeRemoteRuntimeBuildError>
    where
        I: IntoIterator<Item = NativeRemoteRoute>,
    {
        let indexed = Self::index_routes(&self.local_node, routes)?;
        let mut live_routes = self.live_routes.write();
        let generation = live_routes
            .generation
            .checked_add(1)
            .ok_or(NativeRemoteRuntimeBuildError::RouteGenerationExhausted)?;
        live_routes.routes = indexed;
        live_routes.generation = generation;
        Ok(generation)
    }

    fn refresh_discovered_route(
        &self,
        destination: &NodeId,
        endpoints: Vec<SocketAddr>,
    ) -> Result<NativeRemoteRouteRefresh, NativeRemoteRouteRefreshError> {
        let mut live_routes = self.live_routes.write();
        let route = live_routes
            .routes
            .get(destination)
            .ok_or(NativeRemoteRouteRefreshError::DestinationRemoved)?;
        let replacement = route
            .with_bootstrap_endpoints(endpoints)
            .map_err(NativeRemoteRouteRefreshError::InvalidSnapshot)?;
        if replacement.client().bootstrap_endpoints() == route.client().bootstrap_endpoints() {
            return Ok(NativeRemoteRouteRefresh::Unchanged(live_routes.generation));
        }
        let generation = live_routes
            .generation
            .checked_add(1)
            .ok_or(NativeRemoteRouteRefreshError::GenerationExhausted)?;
        live_routes.routes.insert(destination.clone(), replacement);
        live_routes.generation = generation;
        Ok(NativeRemoteRouteRefresh::Published(generation))
    }

    /// Number of published driver tasks that have not reached terminal state.
    #[must_use]
    pub fn active_operations(&self) -> usize {
        self.shared.state.lock().active.len()
    }

    /// Stops new admission and requests graceful cancellation of every live task.
    ///
    /// Returns true only for the caller that first closed admission.
    #[must_use]
    pub fn begin_drain(&self) -> bool {
        let (newly_closed, task_ids, _) = self.shared.begin_drain(false);
        for task_id in task_ids {
            let _ = self
                .shared
                .request_cancel(task_id, CancelReason::shutdown());
        }
        newly_closed
    }

    /// Interrupts all live driver contexts, dropping their authenticated streams.
    pub fn force_close(&self) {
        self.shared.force_close();
    }

    /// Stops admission and waits for every driver to publish a terminal result.
    ///
    /// Graceful V3 cancellation is attempted first. If the configured drain
    /// timeout elapses, active driver contexts are cancelled so transport loss
    /// fences and drains the server-side child. The method then waits
    /// uninterruptibly for local terminal publication and returns false to
    /// report that force-close was required.
    pub async fn close(&self, cx: &Cx) -> bool {
        let (_, task_ids, mut receiver) = self.shared.begin_drain(true);
        for task_id in task_ids {
            let _ = self
                .shared
                .request_cancel(task_id, CancelReason::shutdown());
        }
        let Some(receiver) = receiver.as_mut() else {
            return true;
        };
        if crate::time::timeout(
            cx.now(),
            self.config.drain_timeout,
            receiver.recv_uninterruptible(),
        )
        .await
        .is_ok()
        {
            return true;
        }
        self.shared.force_close();
        let _ = receiver.recv_uninterruptible().await;
        false
    }

    fn validate_sender(&self, sender: &NodeId) -> Result<(), RemoteError> {
        if sender == &self.local_node {
            Ok(())
        } else {
            Err(RemoteError::TransportError(format!(
                "native remote envelope sender {sender} does not match local identity {}",
                self.local_node
            )))
        }
    }

    fn send_spawn(
        &self,
        destination: &NodeId,
        sender: &NodeId,
        request: SpawnRequest,
    ) -> Result<(), RemoteError> {
        self.send_spawn_with_admission(destination, sender, request, None, None)
    }

    fn send_spawn_with_admission(
        &self,
        destination: &NodeId,
        sender: &NodeId,
        request: SpawnRequest,
        origin_cx: Option<&Cx>,
        admission: Option<Arc<admission::NativeRemoteCredit>>,
    ) -> Result<(), RemoteError> {
        self.validate_sender(sender)?;
        if request.origin_node != self.local_node {
            return Err(RemoteError::TransportError(format!(
                "native remote spawn origin {} does not match local identity {}",
                request.origin_node, self.local_node
            )));
        }
        let route = self
            .effective_route(destination)
            .ok_or_else(|| RemoteError::NodeUnreachable(destination.as_str().to_owned()))?;
        let origin = origin_cx
            .filter(|_| route.hello.protocol_version().uses_relative_deadline())
            .map(|cx| RemoteRequestOrigin::new(cx, &request));
        let wire_request = match origin.as_ref() {
            Some(origin) => RemoteServiceWireRequest::from_spawn_request_at(
                route.hello.clone(),
                &request,
                origin.cx.now(),
            ),
            None => RemoteServiceWireRequest::from_spawn_request(route.hello.clone(), &request),
        }
        .map_err(|error| RemoteError::SerializationError(error.to_string()))?;
        let task_id = request.remote_task_id;
        let control_receiver = self.shared.admit(task_id)?;
        let shared = Arc::clone(&self.shared);
        // Establish terminal ownership before handing the factory to the
        // scheduler. A discarded factory/unpolled future must retire admission.
        let guard = NativeRemoteDriverGuard::new(Arc::clone(&shared), task_id, admission);
        let control = shared.control(task_id)?;
        let mut published = NativeRemotePublishedRequest {
            wire: wire_request,
            origin,
            client: route.client,
            control,
            control_receiver,
            guard,
        };
        let spawn = self.runtime.try_spawn_with_cx(move |cx| async move {
            published.guard.shared.attach_driver_cx(task_id, cx.clone());
            let driver = drive_native_remote_session(
                &cx,
                &published.guard.shared,
                task_id,
                &published.client,
                &published.wire,
                published.origin.as_ref(),
                &published.control,
                &mut published.control_receiver,
            );
            let result = match published.origin.as_ref() {
                Some(origin) => {
                    // Keep the original caller clock alive for the full
                    // operation. Cancellation enters the existing bounded
                    // drain lane; it never refreshes a remote deadline.
                    futures_lite::future::race(driver, async {
                        let reason = origin.cancellation().await;
                        let _ = published.guard.shared.request_cancel(task_id, reason);
                        std::future::pending().await
                    })
                    .await
                }
                None => driver.await,
            };
            published.guard.finish(result);
            // Keep the complete owner captured by the future, rather than a
            // disjoint capture of `wire` that could release credit too soon.
            drop(published);
        });
        if let Err(error) = spawn {
            self.shared.roll_back_admission(task_id);
            return Err(RemoteError::TransportError(format!(
                "native remote driver publication failed: {error}"
            )));
        }
        Ok(())
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Drop for NativeRemoteRuntime {
    fn drop(&mut self) {
        self.shared.force_close();
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteRuntime for NativeRemoteRuntime {
    fn send_message_with_cx(
        &self,
        cx: &Cx,
        destination: &NodeId,
        envelope: MessageEnvelope<RemoteMessage>,
    ) -> Result<(), RemoteError> {
        match envelope.payload {
            RemoteMessage::SpawnRequest(request) => self.send_spawn_with_admission(
                destination,
                &envelope.sender,
                request,
                Some(cx),
                None,
            ),
            payload => self.send_message(
                destination,
                MessageEnvelope {
                    payload,
                    ..envelope
                },
            ),
        }
    }

    fn send_message(
        &self,
        destination: &NodeId,
        envelope: MessageEnvelope<RemoteMessage>,
    ) -> Result<(), RemoteError> {
        match envelope.payload {
            RemoteMessage::SpawnRequest(request) => {
                self.send_spawn(destination, &envelope.sender, request)
            }
            RemoteMessage::CancelRequest(request) => {
                self.validate_sender(&envelope.sender)?;
                if request.origin_node != self.local_node {
                    return Err(RemoteError::TransportError(format!(
                        "native remote cancel origin {} does not match local identity {}",
                        request.origin_node, self.local_node
                    )));
                }
                self.shared
                    .request_cancel(request.remote_task_id, request.reason)
            }
            RemoteMessage::LeaseRenewal(renewal) => {
                self.validate_sender(&envelope.sender)?;
                if renewal.new_lease.is_zero() {
                    return Err(RemoteError::TransportError(
                        "native remote lease renewal must be nonzero".to_owned(),
                    ));
                }
                let control = self.shared.control(renewal.remote_task_id)?;
                if control.request_renewal(renewal.new_lease) {
                    Ok(())
                } else {
                    Err(RemoteError::TransportError(format!(
                        "native remote task {} control lane is closed",
                        renewal.remote_task_id
                    )))
                }
            }
            RemoteMessage::SpawnAck(_) | RemoteMessage::ResultDelivery(_) => {
                Err(RemoteError::TransportError(
                    "native origin runtime cannot send remote-to-origin messages".to_owned(),
                ))
            }
        }
    }

    fn register_task(
        &self,
        task_id: RemoteTaskId,
        tx: oneshot::Sender<Result<RemoteOutcome, RemoteError>>,
    ) {
        self.shared.register(task_id, tx);
    }

    fn observe_task_state(&self, task_id: RemoteTaskId) -> Option<RemoteTaskState> {
        self.shared
            .state
            .lock()
            .tasks
            .get(&task_id)
            .map(|entry| entry.state)
    }

    fn clear_task_state(&self, task_id: RemoteTaskId) {
        let retired = self.shared.state.lock().tasks.remove(&task_id);
        drop(retired);
    }

    fn unregister_task(&self, task_id: RemoteTaskId) {
        self.shared.roll_back_admission(task_id);
    }

    fn handle_dropped(&self, task_id: RemoteTaskId) {
        self.shared.release_dropped_handle(task_id);
    }
}

/// Strict file-schema version for the configured production remote service.
#[cfg(all(feature = "remote-service", unix))]
pub const REMOTE_SERVICE_CONFIG_SCHEMA_VERSION: u32 = 2;

/// Existing textual protocol label accepted by the configured service boundary.
#[cfg(all(feature = "remote-service", unix))]
pub const REMOTE_SERVICE_PROTOCOL_LABEL: &str = "3.0";

/// Opt-in protocol label for session deadlines relative to publication.
#[cfg(all(feature = "remote-service", unix))]
pub const REMOTE_SERVICE_RELATIVE_DEADLINE_PROTOCOL_LABEL: &str = "4.0";

#[cfg(all(feature = "remote-service", unix))]
fn configured_remote_protocol(label: &str) -> Option<RemoteProtocolVersion> {
    match label {
        REMOTE_SERVICE_PROTOCOL_LABEL => Some(RemoteProtocolVersion::V3),
        REMOTE_SERVICE_RELATIVE_DEADLINE_PROTOCOL_LABEL => Some(RemoteProtocolVersion::V4),
        _ => None,
    }
}

/// Explicit network-exposure policy for a configured remote service listener.
#[cfg(all(feature = "remote-service", unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RemoteComputationServiceListenScope {
    /// The configured listener must use a literal loopback address.
    LoopbackOnly,
    /// The configured listener must use a literal non-loopback address.
    Network,
}

#[cfg(all(feature = "remote-service", unix))]
impl RemoteComputationServiceListenScope {
    /// Stable configuration/readiness spelling for this exposure policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoopbackOnly => "loopback_only",
            Self::Network => "network",
        }
    }
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteComputationServiceFileConfig {
    schema_version: u32,
    protocol: String,
    listen: String,
    listen_scope: RemoteComputationServiceListenScope,
    server_certificate_chain: PathBuf,
    server_private_key: PathBuf,
    client_ca_bundle: PathBuf,
    max_frame_bytes: usize,
    max_connections: usize,
    #[serde(default)]
    max_connections_per_ip: Option<u32>,
    #[serde(default)]
    max_exchanges_per_peer: Option<usize>,
    #[serde(default)]
    max_sessions_per_tls_key: Option<usize>,
    #[serde(default)]
    write_progress_timeout_ms: Option<u64>,
    tls_handshake_timeout_ms: u64,
    initial_frame_timeout_ms: u64,
    drain_timeout_ms: u64,
    idempotency_retention_ms: u64,
    max_idempotency_records_per_peer: usize,
    peers: Vec<RemoteComputationServicePeerConfig>,
}

#[cfg(all(feature = "remote-service", unix))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteComputationServicePeerConfig {
    node_id: String,
    spki_sha256: Vec<String>,
    computations: Vec<String>,
}

/// Failure while preparing the strict configured remote-service boundary.
///
/// Preparation is deliberately synchronous: configuration, certificate, key,
/// trust-anchor, SPKI-pin, and computation-grant validation all finish before
/// [`RemoteComputationServiceBootstrap::bind`] can open a listening socket.
#[cfg(all(feature = "remote-service", unix))]
#[derive(Debug)]
#[non_exhaustive]
pub enum RemoteComputationServiceBootstrapError {
    /// The TOML configuration could not be read.
    Read {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Underlying filesystem failure.
        source: io::Error,
    },
    /// The strict TOML schema could not be decoded.
    Decode {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Strict TOML decoder failure.
        source: toml::de::Error,
    },
    /// A decoded configuration invariant was violated.
    Invalid {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Stable operator-facing refusal detail.
        diagnostic: String,
    },
    /// A configured certificate, key, trust anchor, or SPKI pin was invalid.
    Tls {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Operation that failed without exposing secret key material.
        diagnostic: String,
        /// Underlying TLS configuration failure.
        source: TlsError,
    },
    /// A peer grant named no executable handler in the supplied registry.
    UnknownComputation {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Logical peer whose grant was invalid.
        peer: NodeId,
        /// Missing configured computation name.
        computation: String,
    },
    /// The enforcing certificate-bound peer policy rejected a grant.
    PeerGrant {
        /// Configuration path supplied by the caller.
        path: PathBuf,
        /// Logical peer whose grant was invalid.
        peer: NodeId,
        /// Typed policy-construction failure.
        source: RemotePeerAdmissionError,
    },
}

#[cfg(all(feature = "remote-service", unix))]
impl RemoteComputationServiceBootstrapError {
    /// Configuration path associated with this preparation failure.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Read { path, .. }
            | Self::Decode { path, .. }
            | Self::Invalid { path, .. }
            | Self::Tls { path, .. }
            | Self::UnknownComputation { path, .. }
            | Self::PeerGrant { path, .. } => path,
        }
    }

    /// Path-free configuration detail suitable for an existing structured
    /// error envelope that already carries the configuration path separately.
    #[must_use]
    pub fn configuration_detail(&self) -> String {
        match self {
            Self::Read { source, .. } => source.to_string(),
            Self::Decode { source, .. } => format!("TOML decoding failed: {source}"),
            Self::Invalid { diagnostic, .. } => diagnostic.clone(),
            Self::Tls {
                diagnostic, source, ..
            } => format!("{diagnostic}: {source}"),
            Self::UnknownComputation {
                peer, computation, ..
            } => format!(
                "peer '{}' names unknown computation '{computation}'",
                peer.as_str()
            ),
            Self::PeerGrant { peer, source, .. } => {
                format!("peer '{}' grant is invalid: {source}", peer.as_str())
            }
        }
    }
}

#[cfg(all(feature = "remote-service", unix))]
impl fmt::Display for RemoteComputationServiceBootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(
                f,
                "failed to read remote service configuration '{}': {source}",
                path.display()
            ),
            Self::Decode { path, source } => write!(
                f,
                "remote service configuration '{}' failed strict TOML decoding: {source}",
                path.display()
            ),
            Self::Invalid { path, diagnostic } => write!(
                f,
                "remote service configuration '{}' is invalid: {diagnostic}",
                path.display()
            ),
            Self::Tls {
                path,
                diagnostic,
                source,
            } => write!(
                f,
                "remote service configuration '{}' {diagnostic}: {source}",
                path.display()
            ),
            Self::UnknownComputation {
                path,
                peer,
                computation,
            } => write!(
                f,
                "remote service configuration '{}' peer '{}' names unregistered computation '{computation}'",
                path.display(),
                peer.as_str()
            ),
            Self::PeerGrant { path, peer, source } => write!(
                f,
                "remote service configuration '{}' peer '{}' grant is invalid: {source}",
                path.display(),
                peer.as_str()
            ),
        }
    }
}

#[cfg(all(feature = "remote-service", unix))]
impl std::error::Error for RemoteComputationServiceBootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Decode { source, .. } => Some(source),
            Self::Tls { source, .. } => Some(source),
            Self::PeerGrant { source, .. } => Some(source),
            Self::Invalid { .. } | Self::UnknownComputation { .. } => None,
        }
    }
}

/// Deterministic identity of the executable registry prepared for one service.
///
/// The computation names cover the complete caller-supplied registry in sorted
/// order, including registered handlers that no configured peer can invoke.
/// The identity does not claim that an embedding application published or
/// flushed a readiness record.
#[cfg(all(feature = "remote-service", unix))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteComputationServiceIdentity {
    protocol_version: RemoteProtocolVersion,
    listen_scope: RemoteComputationServiceListenScope,
    registry_fingerprint: ComputationRegistryFingerprint,
    authorized_peers: usize,
    computations: Vec<String>,
}

#[cfg(all(feature = "remote-service", unix))]
impl RemoteComputationServiceIdentity {
    /// Strict configuration schema represented by this identity.
    #[must_use]
    pub const fn config_schema_version(&self) -> u32 {
        REMOTE_SERVICE_CONFIG_SCHEMA_VERSION
    }

    /// Exact remote-service protocol version enforced at admission.
    #[must_use]
    pub const fn protocol_version(&self) -> RemoteProtocolVersion {
        self.protocol_version
    }

    /// Explicit configured listener exposure policy.
    #[must_use]
    pub const fn listen_scope(&self) -> RemoteComputationServiceListenScope {
        self.listen_scope
    }

    /// Fingerprint of the complete executable computation registry.
    #[must_use]
    pub const fn registry_fingerprint(&self) -> ComputationRegistryFingerprint {
        self.registry_fingerprint
    }

    /// Number of configured certificate-bound logical peers.
    #[must_use]
    pub const fn authorized_peers(&self) -> usize {
        self.authorized_peers
    }

    /// Complete registered computation names in deterministic sorted order.
    #[must_use]
    pub fn computations(&self) -> &[String] {
        &self.computations
    }

    /// Scope of the current listener's retained idempotency state.
    #[must_use]
    pub const fn idempotency_scope(&self) -> &'static str {
        "authenticated_peer_process_local"
    }
}

/// Opaque, fully validated configured-service bootstrap.
///
/// Construction consumes the executable registry so the TLS peer policy,
/// registry fingerprint, advertised names, and handler dispatch surface cannot
/// drift between validation and bind. It performs no network bind; callers can
/// inspect [`Self::identity`] before choosing when to open the listener.
#[cfg(all(feature = "remote-service", unix))]
pub struct RemoteComputationServiceBootstrap {
    listen: SocketAddr,
    tls_acceptor: TlsAcceptor,
    policy: RemotePeerAdmissionPolicy,
    computations: RemoteComputationRegistry,
    service_config: RemoteComputationServiceConfig,
    identity: RemoteComputationServiceIdentity,
}

#[cfg(all(feature = "remote-service", unix))]
impl fmt::Debug for RemoteComputationServiceBootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationServiceBootstrap")
            .field("listen", &self.listen)
            .field("identity", &self.identity)
            .field("service_config", &self.service_config)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "remote-service", unix))]
impl RemoteComputationServiceBootstrap {
    /// Loads and prepares a strict configured service around `computations`.
    ///
    /// Relative certificate/key/CA paths are resolved against the TOML file's
    /// directory. Every peer computation is checked against the consumed
    /// executable registry before certificate loading and before any socket is
    /// bound. Client certificates are always required and bound to explicit
    /// SPKI pins plus per-computation grants.
    pub fn from_toml_file(
        path: impl AsRef<Path>,
        computations: RemoteComputationRegistry,
    ) -> Result<Self, RemoteComputationServiceBootstrapError> {
        let path = path.as_ref().to_path_buf();
        let raw = std::fs::read_to_string(&path).map_err(|source| {
            RemoteComputationServiceBootstrapError::Read {
                path: path.clone(),
                source,
            }
        })?;
        let mut config: RemoteComputationServiceFileConfig =
            toml::from_str(&raw).map_err(|source| {
                RemoteComputationServiceBootstrapError::Decode {
                    path: path.clone(),
                    source,
                }
            })?;
        validate_remote_computation_service_file_config(&path, &config)?;

        for peer in &config.peers {
            for computation in &peer.computations {
                if !computations.schema_registry().contains(computation) {
                    return Err(RemoteComputationServiceBootstrapError::UnknownComputation {
                        path,
                        peer: NodeId::new(peer.node_id.clone()),
                        computation: computation.clone(),
                    });
                }
            }
        }

        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.server_certificate_chain =
            resolve_remote_computation_service_path(base, config.server_certificate_chain);
        config.server_private_key =
            resolve_remote_computation_service_path(base, config.server_private_key);
        config.client_ca_bundle =
            resolve_remote_computation_service_path(base, config.client_ca_bundle);

        let listen = config.listen.parse::<SocketAddr>().map_err(|error| {
            remote_computation_service_config_invalid(
                &path,
                format!(
                    "listen must be a literal socket address, got '{}': {error}",
                    config.listen
                ),
            )
        })?;
        let certificate_chain = CertificateChain::from_pem_file(&config.server_certificate_chain)
            .map_err(|source| RemoteComputationServiceBootstrapError::Tls {
            path: path.clone(),
            diagnostic: format!(
                "failed to load server certificate chain '{}'",
                config.server_certificate_chain.display()
            ),
            source,
        })?;
        let private_key =
            PrivateKey::from_pem_file(&config.server_private_key).map_err(|source| {
                RemoteComputationServiceBootstrapError::Tls {
                    path: path.clone(),
                    diagnostic: format!(
                        "failed to load server private key '{}'",
                        config.server_private_key.display()
                    ),
                    source,
                }
            })?;
        let client_ca_certificates =
            Certificate::from_pem_file(&config.client_ca_bundle).map_err(|source| {
                RemoteComputationServiceBootstrapError::Tls {
                    path: path.clone(),
                    diagnostic: format!(
                        "failed to load client CA bundle '{}'",
                        config.client_ca_bundle.display()
                    ),
                    source,
                }
            })?;
        let mut client_roots = RootCertStore::empty();
        for certificate in &client_ca_certificates {
            client_roots.add(certificate).map_err(|source| {
                RemoteComputationServiceBootstrapError::Tls {
                    path: path.clone(),
                    diagnostic: format!(
                        "client CA bundle '{}' contains an invalid trust anchor",
                        config.client_ca_bundle.display()
                    ),
                    source,
                }
            })?;
        }
        if client_roots.is_empty() {
            return Err(remote_computation_service_config_invalid(
                &path,
                "client CA bundle contains no usable trust anchors",
            ));
        }
        let tls_acceptor = TlsAcceptorBuilder::new(certificate_chain, private_key)
            .client_auth(ClientAuth::Required(client_roots))
            .handshake_timeout(Duration::from_millis(config.tls_handshake_timeout_ms))
            .build()
            .map_err(|source| RemoteComputationServiceBootstrapError::Tls {
                path: path.clone(),
                diagnostic: "failed to build the mutual-TLS acceptor".to_owned(),
                source,
            })?;

        let registry_fingerprint = computations.schema_registry().fingerprint();
        let computation_names = computations
            .schema_registry()
            .iter()
            .map(|entry| entry.name().to_owned())
            .collect();
        let protocol_version = configured_remote_protocol(&config.protocol)
            .expect("validated configuration has an exact supported protocol");
        let mut policy = RemotePeerAdmissionPolicy::new(
            protocol_version,
            computations.schema_registry().clone(),
        );
        for peer in &config.peers {
            let peer_node = NodeId::new(peer.node_id.clone());
            let mut pins = CertificatePinSet::new();
            for pin in &peer.spki_sha256 {
                pins.add_spki_sha256_base64(pin).map_err(|source| {
                    RemoteComputationServiceBootstrapError::Tls {
                        path: path.clone(),
                        diagnostic: format!(
                            "peer '{}' has an invalid SPKI pin",
                            peer_node.as_str()
                        ),
                        source,
                    }
                })?;
            }
            policy
                .grant_tls_peer(
                    peer_node.clone(),
                    pins,
                    peer.computations.iter().map(String::as_str),
                )
                .map_err(|source| RemoteComputationServiceBootstrapError::PeerGrant {
                    path: path.clone(),
                    peer: peer_node,
                    source,
                })?;
        }

        let mut service_config = RemoteComputationServiceConfig::new()
            .with_wire_limits(RemoteServiceWireLimits::new(config.max_frame_bytes))
            .with_max_connections(Some(config.max_connections))
            .with_write_progress_timeout(
                config.write_progress_timeout_ms.map(Duration::from_millis),
            )
            .with_initial_frame_timeout(Duration::from_millis(config.initial_frame_timeout_ms))
            .with_drain_timeout(Duration::from_millis(config.drain_timeout_ms))
            .with_idempotency_retention(Duration::from_millis(config.idempotency_retention_ms))
            .with_max_idempotency_records_per_peer(config.max_idempotency_records_per_peer);
        if let Some(per_ip) = config.max_connections_per_ip {
            service_config = service_config.with_max_connections_per_ip(Some(per_ip));
        }
        if let Some(per_peer) = config.max_exchanges_per_peer {
            service_config = service_config.with_max_exchanges_per_peer(Some(per_peer));
        }
        if let Some(per_key) = config.max_sessions_per_tls_key {
            service_config = service_config.with_max_sessions_per_tls_key(Some(per_key));
        }
        let identity = RemoteComputationServiceIdentity {
            protocol_version,
            listen_scope: config.listen_scope,
            registry_fingerprint,
            authorized_peers: config.peers.len(),
            computations: computation_names,
        };
        Ok(Self {
            listen,
            tls_acceptor,
            policy,
            computations,
            service_config,
            identity,
        })
    }

    /// Deterministic identity of the consumed executable registry and grants.
    #[must_use]
    pub const fn identity(&self) -> &RemoteComputationServiceIdentity {
        &self.identity
    }

    /// Literal address that will be passed to the listener bind.
    #[must_use]
    pub const fn configured_listen(&self) -> SocketAddr {
        self.listen
    }

    /// Opens the configured listener after all synchronous validation succeeds.
    pub async fn bind(
        self,
    ) -> Result<
        (RemoteComputationService, RemoteComputationServiceIdentity),
        RemoteComputationListenerError,
    > {
        let service = RemoteComputationService::bind(
            self.listen,
            self.tls_acceptor,
            self.policy,
            self.computations,
            self.service_config,
        )
        .await?;
        Ok((service, self.identity))
    }
}

#[cfg(all(feature = "remote-service", unix))]
fn validate_remote_computation_service_file_config(
    path: &Path,
    config: &RemoteComputationServiceFileConfig,
) -> Result<(), RemoteComputationServiceBootstrapError> {
    if config.schema_version != REMOTE_SERVICE_CONFIG_SCHEMA_VERSION {
        return Err(remote_computation_service_config_invalid(
            path,
            format!(
                "unsupported schema_version {}; expected {}",
                config.schema_version, REMOTE_SERVICE_CONFIG_SCHEMA_VERSION
            ),
        ));
    }
    if configured_remote_protocol(&config.protocol).is_none() {
        return Err(remote_computation_service_config_invalid(
            path,
            format!(
                "unsupported protocol '{}'; expected '{REMOTE_SERVICE_PROTOCOL_LABEL}' or '{REMOTE_SERVICE_RELATIVE_DEADLINE_PROTOCOL_LABEL}'",
                config.protocol
            ),
        ));
    }
    if config.listen.trim().is_empty() {
        return Err(remote_computation_service_config_invalid(
            path,
            "listen must not be empty",
        ));
    }
    let listen = config.listen.parse::<SocketAddr>().map_err(|error| {
        remote_computation_service_config_invalid(
            path,
            format!(
                "listen must be a literal socket address, got '{}': {error}",
                config.listen
            ),
        )
    })?;
    match config.listen_scope {
        RemoteComputationServiceListenScope::LoopbackOnly if !listen.ip().is_loopback() => {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("listen_scope loopback_only refuses non-loopback address {listen}"),
            ));
        }
        RemoteComputationServiceListenScope::Network if listen.ip().is_loopback() => {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("listen_scope network refuses loopback address {listen}"),
            ));
        }
        RemoteComputationServiceListenScope::LoopbackOnly
        | RemoteComputationServiceListenScope::Network => {}
    }
    for (name, value) in [
        ("max_frame_bytes", config.max_frame_bytes),
        ("max_connections", config.max_connections),
        (
            "max_idempotency_records_per_peer",
            config.max_idempotency_records_per_peer,
        ),
    ] {
        if value == 0 {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("{name} must be nonzero"),
            ));
        }
    }
    for (name, value) in [
        ("tls_handshake_timeout_ms", config.tls_handshake_timeout_ms),
        ("initial_frame_timeout_ms", config.initial_frame_timeout_ms),
        ("drain_timeout_ms", config.drain_timeout_ms),
        ("idempotency_retention_ms", config.idempotency_retention_ms),
    ] {
        if value == 0 {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("{name} must be nonzero"),
            ));
        }
    }
    if config.peers.is_empty() {
        return Err(remote_computation_service_config_invalid(
            path,
            "peers must contain at least one certificate-bound grant",
        ));
    }
    let mut node_ids = BTreeSet::new();
    for peer in &config.peers {
        if peer.node_id.is_empty() || peer.node_id.trim() != peer.node_id {
            return Err(remote_computation_service_config_invalid(
                path,
                "peer node_id must be nonempty and contain no surrounding whitespace",
            ));
        }
        if !node_ids.insert(peer.node_id.as_str()) {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("duplicate peer node_id '{}'", peer.node_id),
            ));
        }
        if peer.spki_sha256.is_empty() {
            return Err(remote_computation_service_config_invalid(
                path,
                format!("peer '{}' must have at least one SPKI pin", peer.node_id),
            ));
        }
        if peer.computations.is_empty() {
            return Err(remote_computation_service_config_invalid(
                path,
                format!(
                    "peer '{}' must authorize at least one computation",
                    peer.node_id
                ),
            ));
        }
        let mut computation_names = BTreeSet::new();
        for computation in &peer.computations {
            if computation.is_empty() || computation.trim() != computation {
                return Err(remote_computation_service_config_invalid(
                    path,
                    format!(
                        "peer '{}' computation names must be nonempty and contain no surrounding whitespace",
                        peer.node_id
                    ),
                ));
            }
            if !computation_names.insert(computation.as_str()) {
                return Err(remote_computation_service_config_invalid(
                    path,
                    format!(
                        "peer '{}' repeats computation '{computation}'",
                        peer.node_id
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(all(feature = "remote-service", unix))]
fn remote_computation_service_config_invalid(
    path: &Path,
    diagnostic: impl Into<String>,
) -> RemoteComputationServiceBootstrapError {
    RemoteComputationServiceBootstrapError::Invalid {
        path: path.to_path_buf(),
        diagnostic: diagnostic.into(),
    }
}

#[cfg(all(feature = "remote-service", unix))]
fn resolve_remote_computation_service_path(base: &Path, value: PathBuf) -> PathBuf {
    if value.is_absolute() {
        value
    } else {
        base.join(value)
    }
}

/// Fatal listener lifecycle failure for [`RemoteComputationService`].
///
/// Connection-scoped TLS, framing, and handler failures are retained in the
/// terminal [`RemoteComputationServiceReport`] instead of terminating the
/// listener.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug)]
pub enum RemoteComputationListenerError {
    /// A zero-byte frame limit cannot admit any encoded request.
    InvalidFrameLimit,
    /// A zero initial-frame timeout would reject every authenticated peer.
    InvalidInitialFrameTimeout,
    /// A zero retention window would permit immediate duplicate execution.
    InvalidIdempotencyRetention,
    /// A zero record cap cannot admit any V2/V3 operation.
    InvalidIdempotencyCapacity,
    /// The listening socket failed to bind or accept.
    Transport(io::Error),
    /// Runtime refused a structured connection-task spawn.
    Spawn(SpawnError),
    /// Service child-region creation or quiescent close failed.
    ChildRegion(ChildRegionError),
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for RemoteComputationListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLimit => write!(f, "remote listener frame limit must be nonzero"),
            Self::InvalidInitialFrameTimeout => {
                write!(f, "remote listener initial-frame timeout must be nonzero")
            }
            Self::InvalidIdempotencyRetention => {
                write!(f, "remote listener idempotency retention must be nonzero")
            }
            Self::InvalidIdempotencyCapacity => {
                write!(f, "remote listener idempotency record cap must be nonzero")
            }
            Self::Transport(error) => write!(f, "remote listener transport error: {error}"),
            Self::Spawn(error) => write!(f, "remote listener connection spawn failed: {error}"),
            Self::ChildRegion(error) => write!(f, "remote listener child region failed: {error}"),
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl std::error::Error for RemoteComputationListenerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Spawn(error) => Some(error),
            Self::ChildRegion(error) => Some(error),
            Self::InvalidFrameLimit
            | Self::InvalidInitialFrameTimeout
            | Self::InvalidIdempotencyRetention
            | Self::InvalidIdempotencyCapacity => None,
        }
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Debug)]
enum RemoteComputationConnectionError {
    Tls(TlsError),
    Service(RemoteComputationServiceError),
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Display for RemoteComputationConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "remote service TLS error: {error}"),
            Self::Service(error) => error.fmt(f),
        }
    }
}

/// Runtime-owned listener configuration for authenticated remote computations.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteComputationServiceConfig {
    wire_limits: RemoteServiceWireLimits,
    max_connections: Option<usize>,
    max_connections_per_ip: Option<u32>,
    max_exchanges_per_peer: Option<usize>,
    max_sessions_per_tls_key: Option<usize>,
    write_progress_timeout: Option<Duration>,
    initial_frame_timeout: Duration,
    drain_timeout: Duration,
    idempotency_retention: Duration,
    max_idempotency_records_per_peer: usize,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationServiceConfig {
    /// Creates a production-oriented listener configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wire_limits: RemoteServiceWireLimits::new(DEFAULT_REMOTE_SERVICE_MAX_FRAME_BYTES),
            max_connections: Some(256),
            max_connections_per_ip: None,
            max_exchanges_per_peer: None,
            max_sessions_per_tls_key: None,
            write_progress_timeout: None,
            initial_frame_timeout: DEFAULT_REMOTE_SERVICE_INITIAL_FRAME_TIMEOUT,
            drain_timeout: Duration::from_secs(30),
            idempotency_retention: DEFAULT_REMOTE_SERVICE_IDEMPOTENCY_RETENTION,
            max_idempotency_records_per_peer:
                DEFAULT_REMOTE_SERVICE_MAX_IDEMPOTENCY_RECORDS_PER_PEER,
        }
    }

    /// Sets the maximum encoded request and response frame size.
    #[must_use]
    pub const fn with_wire_limits(mut self, wire_limits: RemoteServiceWireLimits) -> Self {
        self.wire_limits = wire_limits;
        self
    }

    /// Sets the listener-wide connection cap; `None` means unbounded.
    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: Option<usize>) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// Sets the simultaneous connection cap for each source IP address.
    ///
    /// Admission happens before TLS, so unauthenticated connections stalled in
    /// the handshake count against this cap. The slot is retained through the
    /// connection task's cleanup and returned when its connection guard drops.
    /// This is independent of authenticated peer and computation quotas.
    ///
    /// `None` (the default) imposes no per-IP cap; `Some(0)` refuses every
    /// connection. The listener-wide cap still applies. Choose a limit that
    /// accommodates clients sharing a NAT or proxy address.
    #[must_use]
    pub const fn with_max_connections_per_ip(mut self, max_connections: Option<u32>) -> Self {
        self.max_connections_per_ip = max_connections;
        self
    }

    /// Caps active exchanges for each certificate-authenticated logical peer.
    ///
    /// Admission happens after the bounded first frame and certificate grant
    /// are verified, before any computation or child region is created. The
    /// slot remains held through response flush and every admitted descendant
    /// and finalizer, including cleanup after transport cancellation or loss.
    /// V3 cancel and lease-renewal commands use their session's existing slot.
    /// Cached replies count as exchanges while their response is being flushed.
    ///
    /// `None` (the default) preserves unbounded per-peer exchanges; `Some(0)`
    /// refuses every authenticated exchange. Quotas use the granted hello
    /// identity, never the request's asserted origin or source IP. Separately
    /// granted aliases have separate quotas even if they share a certificate.
    /// Pre-authentication connections and first-frame buffers remain governed
    /// by the connection, IP, framing and timeout limits, not this cap.
    #[must_use]
    pub const fn with_max_exchanges_per_peer(mut self, max_exchanges: Option<usize>) -> Self {
        self.max_exchanges_per_peer = max_exchanges;
        self
    }

    /// Caps sessions per verified TLS public key before request framing.
    ///
    /// After mTLS, the certificate must match an enforcing configured grant.
    /// Its SPKI SHA-256 identity acquires a slot BEFORE the length-delimited
    /// reader is constructed or any application request is decoded. Logical
    /// aliases and renewed certificates with the same key share this quota.
    /// No wire-provided identity can choose the accounting key. Full hello,
    /// registry, computation and logical-peer admission still follows normally.
    ///
    /// The slot covers first-frame waiting, all protocol versions, response
    /// publication and admitted descendants/finalizers, even after disconnect.
    /// V3/V4 cancellation and renewal reuse it without a second acquisition.
    /// Saturation closes the connection before reading its correlation ID;
    /// there is no queue or application-level rejection frame at this stage.
    ///
    /// `None` preserves the existing default; `Some(0)` refuses every session.
    /// Handshake work remains governed by global/IP connection limits and TLS
    /// timeouts. This bounds session cardinality per key, not aggregate bytes,
    /// TLS/OS memory, application allocations or process RSS. Independent keys
    /// have independent quotas, including keys deliberately rotated by policy.
    #[must_use]
    pub const fn with_max_sessions_per_tls_key(mut self, max_sessions: Option<usize>) -> Self {
        self.max_sessions_per_tls_key = max_sessions;
        self
    }

    /// Bounds how long an accepted connection may make no transport write progress.
    ///
    /// The budget starts when a transport write, flush, or shutdown first parks,
    /// and successful nonempty writes renew it. It runs underneath TLS, covering
    /// handshake, control, and response bytes actually written to the socket.
    /// Incoming traffic does not renew it, and time spent computing a result or
    /// waiting only for input does not consume it.
    ///
    /// `None` (the default) preserves the existing unbounded write policy.
    /// `Some(Duration::ZERO)` allows immediate progress but refuses the first
    /// stalled write. Expiry closes only that connection through the service's
    /// existing cleanup path. A V2/V3 result committed before its response stalls
    /// remains replayable under the configured idempotency retention policy.
    #[must_use]
    pub const fn with_write_progress_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.write_progress_timeout = timeout;
        self
    }

    /// Sets the deadline for an authenticated peer to send its first complete frame.
    #[must_use]
    pub const fn with_initial_frame_timeout(mut self, timeout: Duration) -> Self {
        self.initial_frame_timeout = timeout;
        self
    }

    /// Sets the graceful-drain interval before active connections are interrupted.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    /// Sets how long V2/V3 terminal outcomes remain replayable.
    #[must_use]
    pub const fn with_idempotency_retention(mut self, retention: Duration) -> Self {
        self.idempotency_retention = retention;
        self
    }

    /// Sets the V2/V3 retained/in-flight key cap for each authenticated peer.
    #[must_use]
    pub const fn with_max_idempotency_records_per_peer(mut self, max_records: usize) -> Self {
        self.max_idempotency_records_per_peer = max_records;
        self
    }

    /// Encoded-frame policy used by every accepted connection.
    #[must_use]
    pub const fn wire_limits(self) -> RemoteServiceWireLimits {
        self.wire_limits
    }

    /// Listener-wide connection cap.
    #[must_use]
    pub const fn max_connections(self) -> Option<usize> {
        self.max_connections
    }

    /// Simultaneous source-IP connection cap, including TLS handshakes.
    #[must_use]
    pub const fn max_connections_per_ip(self) -> Option<u32> {
        self.max_connections_per_ip
    }

    /// Active-exchange limit for each authenticated logical peer.
    #[must_use]
    pub const fn max_exchanges_per_peer(self) -> Option<usize> {
        self.max_exchanges_per_peer
    }

    /// Session cap per verified TLS public key, acquired before first framing.
    #[must_use]
    pub const fn max_sessions_per_tls_key(self) -> Option<usize> {
        self.max_sessions_per_tls_key
    }

    /// Maximum continuous transport write stall, including encrypted TLS bytes.
    #[must_use]
    pub const fn write_progress_timeout(self) -> Option<Duration> {
        self.write_progress_timeout
    }

    /// Deadline for an authenticated peer to send its first complete frame.
    #[must_use]
    pub const fn initial_frame_timeout(self) -> Duration {
        self.initial_frame_timeout
    }

    /// Graceful-drain interval before force-close.
    #[must_use]
    pub const fn drain_timeout(self) -> Duration {
        self.drain_timeout
    }

    /// V2/V3 terminal-outcome replay retention.
    #[must_use]
    pub const fn idempotency_retention(self) -> Duration {
        self.idempotency_retention
    }

    /// V2/V3 retained/in-flight key cap per authenticated peer.
    #[must_use]
    pub const fn max_idempotency_records_per_peer(self) -> usize {
        self.max_idempotency_records_per_peer
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl Default for RemoteComputationServiceConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Cloneable control plane for a running [`RemoteComputationService`].
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone)]
pub struct RemoteComputationServiceHandle {
    shutdown_signal: ShutdownSignal,
    connections: ConnectionManager,
    drain_timeout: Duration,
    peer_admission: Option<Arc<RemoteServicePeerAdmission>>,
    tls_admission: Option<Arc<RemoteServiceTlsAdmission>>,
    idempotency: std::sync::Weak<RemoteServiceIdempotency>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Debug for RemoteComputationServiceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationServiceHandle")
            .field("shutdown_phase", &self.shutdown_signal.phase())
            .field("active_connections", &self.connections.active_count())
            .field("drain_timeout", &self.drain_timeout)
            .finish()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationServiceHandle {
    /// Stops admission and begins graceful connection drain.
    #[must_use]
    pub fn begin_drain(&self) -> bool {
        self.connections.begin_drain(self.drain_timeout)
    }

    /// Stops admission and immediately interrupts active connection work.
    pub fn force_close(&self) {
        self.connections.force_close();
    }

    /// Shared phase signal for operator observation.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown_signal.clone()
    }

    /// Number of accepted connections whose structured tasks are still live.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.connections.active_count()
    }

    /// Exchanges still retained by transport publication or owned cleanup.
    ///
    /// Returns `None` when per-peer exchange admission is disabled or the peer
    /// is not in this listener's fixed grant set. `Some(0)` means that every
    /// exchange charged to that configured identity has finished publication
    /// and region finalization. This is an instantaneous observation.
    #[must_use]
    pub fn active_exchanges_for_peer(&self, peer: &NodeId) -> Option<usize> {
        self.peer_admission
            .as_ref()
            .and_then(|admission| admission.active(peer))
    }

    /// Sessions retained by first-frame waiting, transport, or owned cleanup.
    ///
    /// `key` is the verified certificate's SPKI SHA-256 digest. `None` means
    /// predecode TLS-key admission is disabled; `Some(0)` means no live session
    /// is charged to this key. An absent key creates no accounting entry and
    /// this observation grants no authority or reservation. The value can
    /// change immediately after it is read.
    #[must_use]
    pub fn active_sessions_for_tls_key(&self, key: &[u8; 32]) -> Option<usize> {
        self.tls_admission.as_ref().map(|admission| admission.active(key))
    }
}

/// Terminal accounting for one structured remote-computation listener run.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Debug)]
pub struct RemoteComputationServiceReport {
    accepted_connections: u64,
    capacity_rejections: u64,
    completed_connections: u64,
    interrupted_connections: u64,
    failed_connections: u64,
    panicked_connections: u64,
    first_connection_failure: Option<String>,
    shutdown: ShutdownStats,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationServiceReport {
    /// Connections accepted from the operating-system listener.
    #[must_use]
    pub const fn accepted_connections(&self) -> u64 {
        self.accepted_connections
    }

    /// Accepted sockets refused by the listener-wide, source-IP, or drain gate.
    #[must_use]
    pub const fn capacity_rejections(&self) -> u64 {
        self.capacity_rejections
    }

    /// Connections that completed one fully flushed service exchange.
    #[must_use]
    pub const fn completed_connections(&self) -> u64 {
        self.completed_connections
    }

    /// Connections interrupted by cancellation or force-close.
    #[must_use]
    pub const fn interrupted_connections(&self) -> u64 {
        self.interrupted_connections
    }

    /// Connections that terminated with a transport, TLS, or protocol error.
    #[must_use]
    pub const fn failed_connections(&self) -> u64 {
        self.failed_connections
    }

    /// Connection tasks that crossed a panic boundary.
    #[must_use]
    pub const fn panicked_connections(&self) -> u64 {
        self.panicked_connections
    }

    /// First connection-scoped failure retained for bounded diagnostics.
    #[must_use]
    pub fn first_connection_failure(&self) -> Option<&str> {
        self.first_connection_failure.as_deref()
    }

    /// Connection-level graceful-drain accounting.
    #[must_use]
    pub const fn shutdown(&self) -> &ShutdownStats {
        &self.shutdown
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteConnectionCompletion {
    Completed,
    Interrupted,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[derive(Default)]
struct RemoteConnectionOutcomeCounts {
    completed: u64,
    interrupted: u64,
    failed: u64,
    panicked: u64,
    first_failure: Option<String>,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteConnectionOutcomeCounts {
    fn record(
        &mut self,
        outcome: Outcome<RemoteConnectionCompletion, RemoteComputationConnectionError>,
    ) {
        match outcome {
            Outcome::Ok(RemoteConnectionCompletion::Completed) => {
                self.completed = self.completed.saturating_add(1);
            }
            Outcome::Ok(RemoteConnectionCompletion::Interrupted) | Outcome::Cancelled(_) => {
                self.interrupted = self.interrupted.saturating_add(1);
            }
            Outcome::Err(error) => {
                self.failed = self.failed.saturating_add(1);
                if self.first_failure.is_none() {
                    self.first_failure = Some(error.to_string());
                }
            }
            Outcome::Panicked(_) => {
                self.panicked = self.panicked.saturating_add(1);
                if self.first_failure.is_none() {
                    self.first_failure =
                        Some("remote computation connection task panicked".to_owned());
                }
            }
        }
    }
}

/// TCP+mTLS listener that owns every connection through a child region.
///
/// `run` opens one child region, admits every connection through a region-owned
/// [`JoinSet`], stops acceptance before drain, races handshake/request/flush
/// against force-close and task cancellation, joins every connection outcome,
/// and closes the child region only after quiescence. V1/V2 connections perform
/// exactly one request. A V3 connection admits one request and then owns its
/// cancel/renew lifecycle until a terminal event. V2/V3 requests share this
/// listener's authenticated-peer-scoped idempotency state; durable restart
/// recovery and a production `RemoteRuntime` driver remain separate layers.
/// Retained terminal outcomes expire on the service clock even when no new
/// connections arrive; in-flight reservations remain until execution completes.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
pub struct RemoteComputationService {
    tcp_listener: TcpListener,
    tls_acceptor: Arc<TlsAcceptor>,
    policy: Arc<RemotePeerAdmissionPolicy>,
    computations: Arc<RemoteComputationRegistry>,
    idempotency: Arc<RemoteServiceIdempotency>,
    peer_admission: Option<Arc<RemoteServicePeerAdmission>>,
    tls_admission: Option<Arc<RemoteServiceTlsAdmission>>,
    config: RemoteComputationServiceConfig,
    shutdown_signal: ShutdownSignal,
    connections: ConnectionManager,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl fmt::Debug for RemoteComputationService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteComputationService")
            .field("local_addr", &self.tcp_listener.local_addr().ok())
            .field("config", &self.config)
            .field("shutdown_phase", &self.shutdown_signal.phase())
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
impl RemoteComputationService {
    /// Binds a structured authenticated computation listener.
    pub async fn bind<A>(
        addr: A,
        tls_acceptor: TlsAcceptor,
        policy: RemotePeerAdmissionPolicy,
        computations: RemoteComputationRegistry,
        config: RemoteComputationServiceConfig,
    ) -> Result<Self, RemoteComputationListenerError>
    where
        A: ToSocketAddrs + Send + 'static,
    {
        if config.wire_limits.max_frame_bytes() == 0 {
            return Err(RemoteComputationListenerError::InvalidFrameLimit);
        }
        if config.initial_frame_timeout.is_zero() {
            return Err(RemoteComputationListenerError::InvalidInitialFrameTimeout);
        }
        if config.idempotency_retention.is_zero() {
            return Err(RemoteComputationListenerError::InvalidIdempotencyRetention);
        }
        if config.max_idempotency_records_per_peer == 0 {
            return Err(RemoteComputationListenerError::InvalidIdempotencyCapacity);
        }
        let tcp_listener = TcpListener::bind(addr)
            .await
            .map_err(RemoteComputationListenerError::Transport)?;
        Self::from_listener(tcp_listener, tls_acceptor, policy, computations, config)
    }

    /// Constructs the service around an already-bound listener.
    pub fn from_listener(
        tcp_listener: TcpListener,
        tls_acceptor: TlsAcceptor,
        policy: RemotePeerAdmissionPolicy,
        computations: RemoteComputationRegistry,
        config: RemoteComputationServiceConfig,
    ) -> Result<Self, RemoteComputationListenerError> {
        if config.wire_limits.max_frame_bytes() == 0 {
            return Err(RemoteComputationListenerError::InvalidFrameLimit);
        }
        if config.initial_frame_timeout.is_zero() {
            return Err(RemoteComputationListenerError::InvalidInitialFrameTimeout);
        }
        if config.idempotency_retention.is_zero() {
            return Err(RemoteComputationListenerError::InvalidIdempotencyRetention);
        }
        if config.max_idempotency_records_per_peer == 0 {
            return Err(RemoteComputationListenerError::InvalidIdempotencyCapacity);
        }
        let shutdown_signal = ShutdownSignal::new();
        let connections = ConnectionManager::new(config.max_connections, shutdown_signal.clone())
            .with_per_ip_max(config.max_connections_per_ip);
        let idempotency = Arc::new(RemoteServiceIdempotency::new(
            config.idempotency_retention,
            config.max_idempotency_records_per_peer,
        ));
        let peer_admission = config
            .max_exchanges_per_peer
            .map(|limit| Arc::new(RemoteServicePeerAdmission::new(&policy, limit)));
        let tls_admission = config
            .max_sessions_per_tls_key
            .map(|limit| Arc::new(RemoteServiceTlsAdmission::new(limit)));
        Ok(Self {
            tcp_listener,
            tls_acceptor: Arc::new(tls_acceptor),
            policy: Arc::new(policy),
            computations: Arc::new(computations),
            idempotency,
            peer_admission,
            tls_admission,
            config,
            shutdown_signal,
            connections,
        })
    }

    /// Cloneable drain/force-close handle for operator ownership.
    #[must_use]
    pub fn handle(&self) -> RemoteComputationServiceHandle {
        RemoteComputationServiceHandle {
            shutdown_signal: self.shutdown_signal.clone(),
            connections: self.connections.clone(),
            drain_timeout: self.config.drain_timeout,
            peer_admission: self.peer_admission.clone(),
            tls_admission: self.tls_admission.clone(),
            idempotency: Arc::downgrade(&self.idempotency),
        }
    }

    /// Local address selected by the bound listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp_listener.local_addr()
    }

    /// Runs until drain, parent cancellation, or a fatal listener error.
    ///
    /// Connection-scoped TLS/protocol failures are counted in the returned
    /// report and never kill the accept loop. Fatal listener/spawn failures
    /// first drain all admitted connection tasks and close their child region,
    /// then return the typed error.
    pub async fn run(
        self,
        cx: &Cx,
    ) -> Result<RemoteComputationServiceReport, RemoteComputationListenerError> {
        let child_region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .map_err(RemoteComputationListenerError::ChildRegion)?;
        let service_cx = child_region.cx().clone();
        let mut connection_tasks = JoinSet::in_cx(&service_cx);
        let mut shutdown_rx = self.shutdown_signal.subscribe();
        // Keep the same maintenance future across accepts: traffic must not
        // discard its timer or postpone an idle peer's terminal expiry.
        let mut idempotency_expiry = Box::pin(self.idempotency.maintain_expiry(&service_cx));
        let mut accepted_connections = 0_u64;
        let mut capacity_rejections = 0_u64;
        let mut connection_outcomes = RemoteConnectionOutcomeCounts::default();
        let mut fatal_error = None;
        let mut accept_resource_error_streak = 0_u32;

        loop {
            if self.shutdown_signal.is_shutting_down() || cx.checkpoint().is_err() {
                break;
            }
            while let Some(outcome) = connection_tasks.try_join_next() {
                connection_outcomes.record(outcome);
            }

            let accepted = remote_service_accept_or_shutdown(
                cx,
                &self.tcp_listener,
                &self.shutdown_signal,
                &mut shutdown_rx,
                idempotency_expiry.as_mut(),
            )
            .await;
            let accepted = match accepted {
                RemoteServiceAccept::Shutdown => break,
                RemoteServiceAccept::Accepted(result) => result,
            };
            let (stream, peer_addr) = match accepted {
                Ok(connection) => {
                    accept_resource_error_streak = 0;
                    connection
                }
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        && (cx.is_cancel_requested()
                            || self.shutdown_signal.is_shutting_down()) =>
                {
                    break;
                }
                Err(error) if remote_service_transient_accept_error(&error) => {
                    if crate::net::tcp::listener::is_accept_resource_exhaustion(&error) {
                        accept_resource_error_streak =
                            accept_resource_error_streak.saturating_add(1);
                        if !remote_service_accept_backoff(
                            cx,
                            &self.shutdown_signal,
                            accept_resource_error_streak,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    continue;
                }
                Err(error) => {
                    fatal_error = Some(RemoteComputationListenerError::Transport(error));
                    break;
                }
            };
            accepted_connections = accepted_connections.saturating_add(1);

            let Some(guard) = self.connections.register(peer_addr) else {
                capacity_rejections = capacity_rejections.saturating_add(1);
                drop(stream);
                continue;
            };

            let tls_acceptor = Arc::clone(&self.tls_acceptor);
            let policy = Arc::clone(&self.policy);
            let computations = Arc::clone(&self.computations);
            let idempotency = Arc::clone(&self.idempotency);
            let peer_admission = self.peer_admission.clone();
            let tls_admission = self.tls_admission.clone();
            let shutdown_signal = self.shutdown_signal.clone();
            let wire_limits = self.config.wire_limits;
            let initial_frame_timeout = self.config.initial_frame_timeout;
            let write_progress_timeout = self.config.write_progress_timeout;
            if let Err(error) =
                connection_tasks.spawn(&service_cx, move |connection_cx| async move {
                    let _guard = guard;
                    let exchange = async {
                        // The connection slot is held from registration on, so
                        // an unauthenticated peer must not be able to sit in
                        // the TLS handshake indefinitely: an acceptor built
                        // without its own handshake timeout would otherwise let
                        // idle TCP connects pin the listener at capacity. The
                        // first-frame budget bounds the handshake as well.
                        let stream = write_progress::RemoteWriteProgress::new(
                            stream,
                            write_progress_timeout,
                            connection_cx.timer_driver(),
                        );
                        let handshake = tls_acceptor.accept(stream);
                        let mut stream = if tls_acceptor.handshake_timeout().is_some() {
                            handshake.await
                        } else {
                            match crate::time::timeout(
                                connection_cx.now(),
                                initial_frame_timeout,
                                handshake,
                            )
                            .await
                            {
                                Ok(result) => result,
                                Err(_) => Err(TlsError::Timeout(initial_frame_timeout)),
                            }
                        }
                        .map_err(RemoteComputationConnectionError::Tls)?;
                        serve_tls_computation_once_with_idempotency(
                            &connection_cx,
                            &mut stream,
                            &policy,
                            &computations,
                            wire_limits,
                            Some(&idempotency),
                            RemoteServiceExecutionMode::LeaseBound,
                            Some(initial_frame_timeout),
                            peer_admission.as_deref(),
                            tls_admission.as_ref(),
                        )
                        .await
                        .map_err(RemoteComputationConnectionError::Service)?;
                        Ok::<_, RemoteComputationConnectionError>(
                            RemoteConnectionCompletion::Completed,
                        )
                    };
                    Ok(
                        match race_remote_service_termination(
                            &connection_cx,
                            &shutdown_signal,
                            exchange,
                        )
                        .await
                        {
                            Some(result) => return result,
                            None => RemoteConnectionCompletion::Interrupted,
                        },
                    )
                })
            {
                fatal_error = Some(RemoteComputationListenerError::Spawn(error));
                break;
            }
        }

        // Retire the expiry timer and notification registration before drain.
        drop(idempotency_expiry);
        // Close the admission surface before waiting for existing connection
        // tasks. Otherwise new peers can complete the TCP handshake into the
        // kernel backlog after the service has committed to drain.
        drop(self.tcp_listener);

        if self.shutdown_signal.phase() == ShutdownPhase::Running {
            let _ = self.connections.begin_drain(self.config.drain_timeout);
        }
        let mut shutdown = self.connections.drain_with_stats().await;
        let was_force_closing = self.shutdown_signal.phase() == ShutdownPhase::ForceClosing;
        let outcomes = connection_tasks.join_all(&service_cx).await;

        for outcome in outcomes {
            connection_outcomes.record(outcome);
        }

        let close_result = child_region
            .close()
            .await
            .map_err(RemoteComputationListenerError::ChildRegion);
        if self.connections.is_empty() {
            self.shutdown_signal.mark_stopped();
            if was_force_closing {
                let drain_report = shutdown.drain_report.take();
                shutdown = self
                    .shutdown_signal
                    .collect_stats(shutdown.drained, shutdown.force_closed);
                shutdown.drain_report = drain_report;
            }
        }

        let report = RemoteComputationServiceReport {
            accepted_connections,
            capacity_rejections,
            completed_connections: connection_outcomes.completed,
            interrupted_connections: connection_outcomes.interrupted,
            failed_connections: connection_outcomes.failed,
            panicked_connections: connection_outcomes.panicked,
            first_connection_failure: connection_outcomes.first_failure,
            shutdown,
        };

        if let Some(error) = fatal_error {
            return Err(error);
        }
        close_result?;
        Ok(report)
    }
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn remote_service_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) || crate::net::tcp::listener::is_accept_resource_exhaustion(error)
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_accept_backoff(
    cx: &Cx,
    shutdown_signal: &ShutdownSignal,
    streak: u32,
) -> bool {
    // Match the HTTP listeners' 2ms base and 64ms cap. Only resource
    // shortages take this delay; existing connection-level retries stay eager.
    // Force-close/cancellation interrupts the wait. Graceful drain is checked
    // at the next accept-loop turn, at most one capped delay later.
    let exponent = (streak.saturating_sub(1) / 16).min(5);
    let delay = Duration::from_millis(2_u64 << exponent);
    race_remote_service_termination(cx, shutdown_signal, crate::time::sleep(cx.now(), delay))
        .await
        .is_some()
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
enum RemoteServiceAccept {
    Accepted(io::Result<(crate::net::TcpStream, SocketAddr)>),
    Shutdown,
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn remote_service_accept_or_shutdown(
    cx: &Cx,
    listener: &TcpListener,
    shutdown_signal: &ShutdownSignal,
    shutdown_rx: &mut crate::signal::ShutdownReceiver,
    mut idempotency_expiry: Pin<&mut impl Future<Output = ()>>,
) -> RemoteServiceAccept {
    let mut accept = core::pin::pin!(listener.accept());
    let mut shutdown = core::pin::pin!(shutdown_rx.wait());
    let mut cancelled = core::pin::pin!(cx.cancelled());
    std::future::poll_fn(|task_cx| {
        if cx.checkpoint().is_err() || shutdown_signal.is_shutting_down() {
            return std::task::Poll::Ready(RemoteServiceAccept::Shutdown);
        }
        // Accept and shutdown-signal waits do not subscribe to Cx cancellation.
        // Register separately so an idle listener is repolled on parent cancel;
        // checkpoint still decides whether cancellation is masked.
        if cancelled.as_mut().poll(task_cx).is_ready() && cx.checkpoint().is_err() {
            return std::task::Poll::Ready(RemoteServiceAccept::Shutdown);
        }
        if shutdown.as_mut().poll(task_cx).is_ready() {
            return std::task::Poll::Ready(RemoteServiceAccept::Shutdown);
        }
        // This listener-owned future never completes; it only sweeps due
        // cache entries and registers its next timer/notification wake.
        let _ = idempotency_expiry.as_mut().poll(task_cx);
        accept
            .as_mut()
            .poll(task_cx)
            .map(RemoteServiceAccept::Accepted)
    })
    .await
}

#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
async fn race_remote_service_termination<F>(
    cx: &Cx,
    shutdown_signal: &ShutdownSignal,
    future: F,
) -> Option<F::Output>
where
    F: Future,
{
    let mut future = core::pin::pin!(future);
    let mut force_close =
        core::pin::pin!(shutdown_signal.wait_for_phase(ShutdownPhase::ForceClosing));
    let mut cancelled = core::pin::pin!(cx.cancelled());
    std::future::poll_fn(|task_cx| {
        if cx.checkpoint().is_err()
            || shutdown_signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
        {
            return std::task::Poll::Ready(None);
        }
        if cancelled.as_mut().poll(task_cx).is_ready() && cx.checkpoint().is_err() {
            return std::task::Poll::Ready(None);
        }
        if force_close.as_mut().poll(task_cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        future.as_mut().poll(task_cx).map(Some)
    })
    .await
}

/// Envelope for protocol messages with logical time metadata.
///
/// The `sender_time` field carries the sender's logical clock snapshot,
/// enabling causal ordering across nodes without relying on wall clocks.
#[derive(Clone, Debug)]
pub struct MessageEnvelope<T> {
    /// Logical identity of the sender.
    pub sender: NodeId,
    /// Logical time at send.
    pub sender_time: LogicalTime,
    /// The wrapped protocol message.
    pub payload: T,
}

impl<T> MessageEnvelope<T> {
    /// Creates a new message envelope.
    #[must_use]
    pub fn new(sender: NodeId, sender_time: LogicalTime, payload: T) -> Self {
        Self {
            sender,
            sender_time,
            payload,
        }
    }
}

/// Transport hook for Phase 1+ remote protocol integration.
///
/// Implementations are responsible for framing, handshake, and delivery of
/// `RemoteMessage` envelopes between nodes. The runtime remains transport-agnostic.
pub trait RemoteTransport {
    /// Send a protocol message to a target node.
    ///
    /// Implementations should perform version checks and framing at the
    /// transport layer.
    fn send(
        &mut self,
        to: &NodeId,
        envelope: MessageEnvelope<RemoteMessage>,
    ) -> Result<(), RemoteError>;

    /// Try to receive the next inbound protocol message.
    ///
    /// Returns `None` if no message is available.
    fn try_recv(&mut self) -> Option<MessageEnvelope<RemoteMessage>>;
}

/// A message in the remote structured concurrency protocol.
///
/// All protocol messages are tagged with the enum variant for dispatch.
/// Each message carries the `RemoteTaskId` for correlation.
#[derive(Clone, Debug)]
pub enum RemoteMessage {
    /// Request to spawn a named computation on a remote node.
    SpawnRequest(SpawnRequest),
    /// Acknowledgement of a spawn request (accepted or rejected).
    SpawnAck(SpawnAck),
    /// Request to cancel a running remote task.
    CancelRequest(CancelRequest),
    /// Delivery of a remote task's terminal result.
    ResultDelivery(ResultDelivery),
    /// Lease renewal / heartbeat for an active remote task.
    LeaseRenewal(LeaseRenewal),
}

impl RemoteMessage {
    /// Returns the remote task ID associated with this message.
    #[must_use]
    pub fn remote_task_id(&self) -> RemoteTaskId {
        match self {
            Self::SpawnRequest(m) => m.remote_task_id,
            Self::SpawnAck(m) => m.remote_task_id,
            Self::CancelRequest(m) => m.remote_task_id,
            Self::ResultDelivery(m) => m.remote_task_id,
            Self::LeaseRenewal(m) => m.remote_task_id,
        }
    }
}

// ---------------------------------------------------------------------------
// SpawnRequest
// ---------------------------------------------------------------------------

/// Request to spawn a named computation on a remote node.
///
/// Contains all information needed to start a remote task:
/// - What to run (computation name + serialized inputs)
/// - Who is asking (origin node, region, task)
/// - How long to keep it alive (lease)
/// - Deduplication key (idempotency)
///
/// # Idempotency
///
/// While its idempotency record is retained, a duplicate `SpawnRequest` with
/// the same key receives an accepted acknowledgement correlated to its current
/// delivery attempt and attaches to the canonical execution without
/// re-executing. The guarantee is scoped to the remote store lifetime and its
/// configured post-terminal retention window.
#[derive(Clone, Debug)]
pub struct SpawnRequest {
    /// Unique identifier for this remote task.
    pub remote_task_id: RemoteTaskId,
    /// Name of the computation to execute.
    pub computation: ComputationName,
    /// Serialized input data.
    pub input: RemoteInput,
    /// Requested lease duration.
    pub lease: Duration,
    /// Idempotency key for deduplication.
    pub idempotency_key: IdempotencyKey,
    /// Budget constraints for the remote task (optional).
    pub budget: Option<Budget>,
    /// Node that originated the request.
    pub origin_node: NodeId,
    /// Region that owns the remote task on the originator.
    pub origin_region: RegionId,
    /// Task that spawned the remote task on the originator.
    pub origin_task: TaskId,
}

// ---------------------------------------------------------------------------
// SpawnAck
// ---------------------------------------------------------------------------

/// Acknowledgement of a spawn request.
///
/// Sent by the remote node back to the originator to confirm or reject
/// the spawn request.
#[derive(Clone, Debug)]
pub struct SpawnAck {
    /// The remote task ID from the original request.
    pub remote_task_id: RemoteTaskId,
    /// Whether the spawn was accepted or rejected.
    pub status: SpawnAckStatus,
    /// The node that will execute the task (may differ from target if redirected).
    pub assigned_node: NodeId,
}

/// Status of a spawn acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnAckStatus {
    /// The remote node accepted the spawn request; task is running.
    Accepted,
    /// The remote node rejected the spawn request.
    Rejected(SpawnRejectReason),
}

/// Reason for rejecting a spawn request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnRejectReason {
    /// The computation name is not registered on the remote node.
    UnknownComputation,
    /// The remote node is at capacity and cannot accept more tasks.
    CapacityExceeded,
    /// The remote node is shutting down.
    NodeShuttingDown,
    /// The input data is invalid for this computation.
    InvalidInput(String),
    /// The idempotency key was already used with different parameters.
    IdempotencyConflict,
}

impl fmt::Display for SpawnRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownComputation => write!(f, "unknown computation"),
            Self::CapacityExceeded => write!(f, "capacity exceeded"),
            Self::NodeShuttingDown => write!(f, "node shutting down"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::IdempotencyConflict => write!(f, "idempotency conflict"),
        }
    }
}

// ---------------------------------------------------------------------------
// CancelRequest
// ---------------------------------------------------------------------------

/// Request to cancel a running remote task.
///
/// Sent by the originator to request cancellation, or by the remote node
/// to propagate a lease-expiry cancellation back.
#[derive(Clone, Debug)]
pub struct CancelRequest {
    /// The remote task ID to cancel.
    pub remote_task_id: RemoteTaskId,
    /// The cancellation reason.
    pub reason: CancelReason,
    /// The node sending the cancel request.
    pub origin_node: NodeId,
}

// ---------------------------------------------------------------------------
// ResultDelivery
// ---------------------------------------------------------------------------

/// Delivery of a remote task's terminal result.
///
/// Sent by the remote node to the originator when the task completes
/// (success, failure, cancellation, or panic).
#[derive(Clone, Debug)]
pub struct ResultDelivery {
    /// The remote task ID.
    pub remote_task_id: RemoteTaskId,
    /// The terminal outcome.
    pub outcome: RemoteOutcome,
    /// Wall-clock execution time on the remote node.
    pub execution_time: Duration,
}

/// Terminal outcome of a remote task execution.
///
/// This mirrors the local [`Outcome`] lattice but
/// carries serialized data instead of typed values.
#[derive(Clone, Debug)]
pub enum RemoteOutcome {
    /// The computation completed successfully. Payload is serialized output.
    Success(Vec<u8>),
    /// The computation failed with an application error.
    Failed(String),
    /// The computation was cancelled.
    Cancelled(CancelReason),
    /// The computation panicked.
    Panicked(String),
}

impl RemoteOutcome {
    /// Returns the severity level of this outcome.
    #[must_use]
    pub fn severity(&self) -> crate::types::Severity {
        match self {
            Self::Success(_) => crate::types::Severity::Ok,
            Self::Failed(_) => crate::types::Severity::Err,
            Self::Cancelled(_) => crate::types::Severity::Cancelled,
            Self::Panicked(_) => crate::types::Severity::Panicked,
        }
    }

    /// Returns true if this outcome represents success.
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }
}

impl fmt::Display for RemoteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success(_) => write!(f, "Success"),
            Self::Failed(msg) => write!(f, "Failed: {msg}"),
            Self::Cancelled(reason) => write!(f, "Cancelled: {reason}"),
            Self::Panicked(msg) => write!(f, "Panicked: {msg}"),
        }
    }
}

// ---------------------------------------------------------------------------
// LeaseRenewal
// ---------------------------------------------------------------------------

/// Lease renewal / heartbeat for an active remote task.
///
/// Sent periodically by the remote node to the originator (or vice versa)
/// to confirm the task is still alive and extend the lease.
///
/// If no renewal is received within the lease window, the originator
/// transitions the handle to [`RemoteTaskState::LeaseExpired`] and may
/// escalate (cancel, retry, or fail the region).
#[derive(Clone, Debug)]
pub struct LeaseRenewal {
    /// The remote task ID.
    pub remote_task_id: RemoteTaskId,
    /// Requested new lease duration (from now).
    pub new_lease: Duration,
    /// Current state of the remote task.
    pub current_state: RemoteTaskState,
    /// Node sending the renewal.
    pub node: NodeId,
}

// ---------------------------------------------------------------------------
// Session-typed protocol states
// ---------------------------------------------------------------------------

/// Errors surfaced by the session-typed remote protocol state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteProtocolError {
    /// Message correlated to a different remote task id than this session.
    RemoteTaskIdMismatch {
        /// Expected task id.
        expected: RemoteTaskId,
        /// Actual task id from the message.
        got: RemoteTaskId,
    },
    /// Spawn acknowledgement status did not match the expected transition.
    UnexpectedAckStatus {
        /// Expected status label.
        expected: &'static str,
        /// Actual status.
        got: SpawnAckStatus,
    },
}

impl fmt::Display for RemoteProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteTaskIdMismatch { expected, got } => {
                write!(f, "remote task id mismatch: expected {expected}, got {got}")
            }
            Self::UnexpectedAckStatus { expected, got } => write!(
                f,
                "unexpected spawn ack status: expected {expected}, got {got:?}"
            ),
        }
    }
}

impl std::error::Error for RemoteProtocolError {}

/// Origin-side session state: prior to sending a spawn request.
#[derive(Debug)]
pub struct OriginInit;
/// Origin-side session state: spawn request sent, awaiting ack.
#[derive(Debug)]
pub struct OriginSpawned;
/// Origin-side session state: remote task running.
#[derive(Debug)]
pub struct OriginRunning;
/// Origin-side session state: cancellation request sent.
#[derive(Debug)]
pub struct OriginCancelSent;
/// Origin-side session state: lease expired without renewal.
#[derive(Debug)]
pub struct OriginLeaseExpired;
/// Origin-side session state: terminal result received.
#[derive(Debug)]
pub struct OriginCompleted;
/// Origin-side session state: spawn rejected by remote.
#[derive(Debug)]
pub struct OriginRejected;

/// Remote-side session state: prior to receiving a spawn request.
#[derive(Debug)]
pub struct RemoteInit;
/// Remote-side session state: spawn request received, awaiting ack response.
#[derive(Debug)]
pub struct RemoteSpawnReceived;
/// Remote-side session state: cancel received before ack was sent.
#[derive(Debug)]
pub struct RemoteCancelPending;
/// Remote-side session state: remote task running.
#[derive(Debug)]
pub struct RemoteRunning;
/// Remote-side session state: cancel received while running.
#[derive(Debug)]
pub struct RemoteCancelReceived;
/// Remote-side session state: terminal result sent.
#[derive(Debug)]
pub struct RemoteCompleted;
/// Remote-side session state: spawn rejected.
#[derive(Debug)]
pub struct RemoteRejected;

/// Session-typed protocol state machine for the originator.
#[must_use = "OriginSession must be advanced to completion or rejected"]
#[derive(Debug)]
pub struct OriginSession<S> {
    remote_task_id: RemoteTaskId,
    _state: PhantomData<S>,
}

impl OriginSession<OriginInit> {
    /// Creates a new origin-side session for a given remote task id.
    pub fn new(remote_task_id: RemoteTaskId) -> Self {
        Self {
            remote_task_id,
            _state: PhantomData,
        }
    }

    /// Send a spawn request, transitioning into `OriginSpawned`.
    pub fn send_spawn(
        self,
        req: &SpawnRequest,
    ) -> Result<OriginSession<OriginSpawned>, RemoteProtocolError> {
        self.ensure_id(req.remote_task_id)?;
        Ok(self.transition())
    }
}

impl<S> OriginSession<S> {
    /// Returns the correlated remote task id.
    #[must_use]
    pub fn remote_task_id(&self) -> RemoteTaskId {
        self.remote_task_id
    }

    fn ensure_id(&self, got: RemoteTaskId) -> Result<(), RemoteProtocolError> {
        if self.remote_task_id == got {
            Ok(())
        } else {
            Err(RemoteProtocolError::RemoteTaskIdMismatch {
                expected: self.remote_task_id,
                got,
            })
        }
    }

    fn transition<T>(self) -> OriginSession<T> {
        OriginSession {
            remote_task_id: self.remote_task_id,
            _state: PhantomData,
        }
    }
}

/// Outcome of a spawn acknowledgement on the origin side.
pub enum OriginAckOutcome {
    /// Spawn accepted; session is running.
    Accepted(OriginSession<OriginRunning>),
    /// Spawn rejected; session ends.
    Rejected(OriginSession<OriginRejected>),
}

/// Outcome of a late spawn acknowledgement after the origin already sent cancel.
pub enum OriginCancelAckOutcome {
    /// Spawn was accepted before the cancel arrived; keep waiting for the
    /// terminal result under the existing cancel-sent state.
    Accepted(OriginSession<OriginCancelSent>),
    /// Spawn was rejected; the session terminates immediately.
    Rejected(OriginSession<OriginRejected>),
}

impl OriginSession<OriginSpawned> {
    /// Receive the spawn acknowledgement and transition to running or rejected.
    pub fn recv_spawn_ack(self, ack: &SpawnAck) -> Result<OriginAckOutcome, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Accepted => Ok(OriginAckOutcome::Accepted(self.transition())),
            SpawnAckStatus::Rejected(_) => Ok(OriginAckOutcome::Rejected(self.transition())),
        }
    }

    /// Send a cancellation before receiving the spawn ack.
    pub fn send_cancel(
        self,
        cancel: &CancelRequest,
    ) -> Result<OriginSession<OriginCancelSent>, RemoteProtocolError> {
        self.ensure_id(cancel.remote_task_id)?;
        Ok(self.transition())
    }
}

impl OriginSession<OriginRunning> {
    /// Receive a lease renewal while running.
    pub fn recv_lease_renewal(self, renewal: &LeaseRenewal) -> Result<Self, RemoteProtocolError> {
        self.ensure_id(renewal.remote_task_id)?;
        Ok(self)
    }

    /// Send a cancellation request while running.
    pub fn send_cancel(
        self,
        cancel: &CancelRequest,
    ) -> Result<OriginSession<OriginCancelSent>, RemoteProtocolError> {
        self.ensure_id(cancel.remote_task_id)?;
        Ok(self.transition())
    }

    /// Receive the terminal result.
    pub fn recv_result(
        self,
        result: &ResultDelivery,
    ) -> Result<OriginSession<OriginCompleted>, RemoteProtocolError> {
        self.ensure_id(result.remote_task_id)?;
        Ok(self.transition())
    }

    /// Mark the lease as expired without renewal.
    pub fn lease_expired(self) -> OriginSession<OriginLeaseExpired> {
        self.transition()
    }
}

impl OriginSession<OriginCancelSent> {
    /// Receive a late spawn acknowledgement after sending cancel before ack.
    pub fn recv_spawn_ack(
        self,
        ack: &SpawnAck,
    ) -> Result<OriginCancelAckOutcome, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Accepted => Ok(OriginCancelAckOutcome::Accepted(self)),
            SpawnAckStatus::Rejected(_) => Ok(OriginCancelAckOutcome::Rejected(self.transition())),
        }
    }

    /// Receive the terminal result after cancellation.
    pub fn recv_result(
        self,
        result: &ResultDelivery,
    ) -> Result<OriginSession<OriginCompleted>, RemoteProtocolError> {
        self.ensure_id(result.remote_task_id)?;
        Ok(self.transition())
    }

    /// Accept a lease renewal while waiting for completion.
    pub fn recv_lease_renewal(self, renewal: &LeaseRenewal) -> Result<Self, RemoteProtocolError> {
        self.ensure_id(renewal.remote_task_id)?;
        Ok(self)
    }
}

impl OriginSession<OriginLeaseExpired> {
    /// Send a cancellation request after lease expiry.
    pub fn send_cancel(
        self,
        cancel: &CancelRequest,
    ) -> Result<OriginSession<OriginCancelSent>, RemoteProtocolError> {
        self.ensure_id(cancel.remote_task_id)?;
        Ok(self.transition())
    }

    /// Receive a late terminal result after lease expiry.
    pub fn recv_result(
        self,
        result: &ResultDelivery,
    ) -> Result<OriginSession<OriginCompleted>, RemoteProtocolError> {
        self.ensure_id(result.remote_task_id)?;
        Ok(self.transition())
    }
}

/// Session-typed protocol state machine for the remote node.
#[must_use = "RemoteSession must be advanced to completion or rejected"]
#[derive(Debug)]
pub struct RemoteSession<S> {
    remote_task_id: RemoteTaskId,
    _state: PhantomData<S>,
}

impl RemoteSession<RemoteInit> {
    /// Creates a new remote-side session for a given remote task id.
    pub fn new(remote_task_id: RemoteTaskId) -> Self {
        Self {
            remote_task_id,
            _state: PhantomData,
        }
    }

    /// Receive a spawn request.
    pub fn recv_spawn(
        self,
        req: &SpawnRequest,
    ) -> Result<RemoteSession<RemoteSpawnReceived>, RemoteProtocolError> {
        self.ensure_id(req.remote_task_id)?;
        Ok(self.transition())
    }
}

impl<S> RemoteSession<S> {
    /// Returns the correlated remote task id.
    #[must_use]
    pub fn remote_task_id(&self) -> RemoteTaskId {
        self.remote_task_id
    }

    fn ensure_id(&self, got: RemoteTaskId) -> Result<(), RemoteProtocolError> {
        if self.remote_task_id == got {
            Ok(())
        } else {
            Err(RemoteProtocolError::RemoteTaskIdMismatch {
                expected: self.remote_task_id,
                got,
            })
        }
    }

    fn transition<T>(self) -> RemoteSession<T> {
        RemoteSession {
            remote_task_id: self.remote_task_id,
            _state: PhantomData,
        }
    }
}

impl RemoteSession<RemoteSpawnReceived> {
    /// Send an accepted spawn acknowledgement.
    pub fn send_ack_accepted(
        self,
        ack: &SpawnAck,
    ) -> Result<RemoteSession<RemoteRunning>, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Accepted => Ok(self.transition()),
            SpawnAckStatus::Rejected(_) => Err(RemoteProtocolError::UnexpectedAckStatus {
                expected: "Accepted",
                got: ack.status.clone(),
            }),
        }
    }

    /// Send a rejected spawn acknowledgement.
    pub fn send_ack_rejected(
        self,
        ack: &SpawnAck,
    ) -> Result<RemoteSession<RemoteRejected>, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Rejected(_) => Ok(self.transition()),
            SpawnAckStatus::Accepted => Err(RemoteProtocolError::UnexpectedAckStatus {
                expected: "Rejected",
                got: ack.status.clone(),
            }),
        }
    }

    /// Receive a cancellation before the spawn ack is sent.
    pub fn recv_cancel(
        self,
        cancel: &CancelRequest,
    ) -> Result<RemoteSession<RemoteCancelPending>, RemoteProtocolError> {
        self.ensure_id(cancel.remote_task_id)?;
        Ok(self.transition())
    }
}

impl RemoteSession<RemoteCancelPending> {
    /// Send an accepted spawn acknowledgement while a cancel is pending.
    pub fn send_ack_accepted(
        self,
        ack: &SpawnAck,
    ) -> Result<RemoteSession<RemoteCancelReceived>, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Accepted => Ok(self.transition()),
            SpawnAckStatus::Rejected(_) => Err(RemoteProtocolError::UnexpectedAckStatus {
                expected: "Accepted",
                got: ack.status.clone(),
            }),
        }
    }

    /// Send a rejected spawn acknowledgement while a cancel is pending.
    pub fn send_ack_rejected(
        self,
        ack: &SpawnAck,
    ) -> Result<RemoteSession<RemoteRejected>, RemoteProtocolError> {
        self.ensure_id(ack.remote_task_id)?;
        match ack.status {
            SpawnAckStatus::Rejected(_) => Ok(self.transition()),
            SpawnAckStatus::Accepted => Err(RemoteProtocolError::UnexpectedAckStatus {
                expected: "Rejected",
                got: ack.status.clone(),
            }),
        }
    }
}

impl RemoteSession<RemoteRunning> {
    /// Receive a cancellation while running.
    pub fn recv_cancel(
        self,
        cancel: &CancelRequest,
    ) -> Result<RemoteSession<RemoteCancelReceived>, RemoteProtocolError> {
        self.ensure_id(cancel.remote_task_id)?;
        Ok(self.transition())
    }

    /// Send a lease renewal heartbeat.
    pub fn send_lease_renewal(self, renewal: &LeaseRenewal) -> Result<Self, RemoteProtocolError> {
        self.ensure_id(renewal.remote_task_id)?;
        Ok(self)
    }

    /// Send the terminal result.
    pub fn send_result(
        self,
        result: &ResultDelivery,
    ) -> Result<RemoteSession<RemoteCompleted>, RemoteProtocolError> {
        self.ensure_id(result.remote_task_id)?;
        Ok(self.transition())
    }
}

impl RemoteSession<RemoteCancelReceived> {
    /// Send a lease renewal heartbeat while cancellation is draining.
    pub fn send_lease_renewal(self, renewal: &LeaseRenewal) -> Result<Self, RemoteProtocolError> {
        self.ensure_id(renewal.remote_task_id)?;
        Ok(self)
    }

    /// Send the terminal result after cancellation.
    pub fn send_result(
        self,
        result: &ResultDelivery,
    ) -> Result<RemoteSession<RemoteCompleted>, RemoteProtocolError> {
        self.ensure_id(result.remote_task_id)?;
        Ok(self.transition())
    }
}

// ---------------------------------------------------------------------------
// Trace events for protocol messages
// ---------------------------------------------------------------------------

/// Trace event names for remote protocol messages.
///
/// These are used with `cx.trace()` to emit structured trace events
/// that represent the remote message flow. They enable deterministic
/// replay and debugging of distributed scenarios in the lab runtime.
pub mod trace_events {
    /// Emitted when a spawn request is created.
    pub const SPAWN_REQUEST_CREATED: &str = "remote::spawn_request_created";
    /// Emitted when a spawn request is sent to the transport.
    pub const SPAWN_REQUEST_SENT: &str = "remote::spawn_request_sent";
    /// Emitted when a spawn ack is received.
    pub const SPAWN_ACK_RECEIVED: &str = "remote::spawn_ack_received";
    /// Emitted when a spawn request is rejected.
    pub const SPAWN_REJECTED: &str = "remote::spawn_rejected";
    /// Emitted when a cancel request is sent.
    pub const CANCEL_SENT: &str = "remote::cancel_sent";
    /// Emitted when a cancel request is received on the remote side.
    pub const CANCEL_RECEIVED: &str = "remote::cancel_received";
    /// Emitted when a result is delivered.
    pub const RESULT_DELIVERED: &str = "remote::result_delivered";
    /// Emitted when a lease renewal is sent.
    pub const LEASE_RENEWAL_SENT: &str = "remote::lease_renewal_sent";
    /// Emitted when a lease renewal is received.
    pub const LEASE_RENEWAL_RECEIVED: &str = "remote::lease_renewal_received";
    /// Emitted when a lease expires without renewal.
    pub const LEASE_EXPIRED: &str = "remote::lease_expired";
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "remote_inline_tests.rs"]
mod tests;
