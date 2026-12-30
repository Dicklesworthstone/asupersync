//! Native production transport using the existing bounded mTLS computation client.

use super::service::{SYMBOL_SERVICE_COMPUTATION, fetch_request, put_request, validate_receipt};
use super::{
    SymbolBatchKey, SymbolBatchLimits, SymbolStoreError, decode_symbol_batch, encode_symbol_batch,
};
use crate::cx::Cx;
use crate::distributed::distribution::{DistributorTransport, ReplicaAck, ReplicaFailure};
use crate::error::ErrorKind;
use crate::remote::{
    ComputationName, IdempotencyKey, RemoteComputationClient, RemoteComputationClientError,
    RemoteInput, RemotePeerHello, RemoteProtocolVersion, RemoteServiceWireOutcome,
    RemoteServiceWireRequest, RemoteServiceWireResponse, RemoteTaskId, SpawnRequest,
};
use crate::security::{AuthKey, AuthenticatedSymbol};
use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::Poll;

mod admission;
use admission::Admission;
mod chunked;
pub use chunked::SymbolUploadIdentity;

/// Transport refusal. Untrusted remote diagnostics/payloads are not echoed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RemoteSymbolError {
    /// Invalid route or unsupported service protocol configuration.
    #[error("invalid symbol transport configuration")]
    Configuration,
    /// The requested replica has no explicitly configured authenticated client.
    #[error("symbol replica route is not configured")]
    UnknownReplica,
    /// Batch structure, authentication, or receipt identity failed.
    #[error(transparent)]
    Batch(#[from] SymbolStoreError),
    /// Existing mTLS client failed or refused an ambiguous delivery.
    #[error("symbol transport remote call failed")]
    Client(#[source] RemoteComputationClientError),
    /// Authenticated service refused the request or returned a non-success outcome.
    #[error("remote symbol service refused the request")]
    Refused,
    /// The caller's context observed cancellation before dispatch.
    #[error("symbol transport context is cancelled")]
    Cancelled,
    /// Clone-shared operation or waiter capacity is exhausted; no request was dispatched.
    #[error("symbol transport admission limit reached")]
    Admission,
    /// The owning context's deadline elapsed while queued or during a multi-frame transfer.
    #[error("symbol transfer owner deadline elapsed")]
    Deadline,
}

/// Explicit native replica routes plus the owner context and symbol-verification key.
///
/// Implements the existing `DistributorTransport`: no custom raw TCP protocol,
/// unverified acknowledgement, detached task, ambient resolver or automatic retry
/// is added. Each client retains its configured TLS trust/name/pins, client cert,
/// finite deadlines and pre-delivery-only retry policy. Configure each logical
/// replica's client for that replica's authenticated server identity.
///
/// This adapter deliberately uses protocol V1 one-shot calls: storage is inline,
/// immutable and independently idempotent. V2/V3 retained lifecycle replies must
/// not acknowledge a store that has since restarted, so those modes are refused
/// here rather than silently claiming durable deduplication. The compatibility
/// constructors require whole batches to fit both binary and JSON frame limits.
/// `new_chunked_bounded` uses a separately granted computation to transfer bounded
/// pieces while retaining the complete batch's authenticated identity.
///
/// Construct with the same owning Cx used by the distributor. Clones share that
/// context and routes. Local timeout/drop closes the connection, but cannot roll
/// back a batch already retained by a remote store. Fetch returns authenticated
/// symbols for the existing recovery pipeline, not reconstructed task futures.
#[derive(Clone)]
pub struct RemoteSymbolTransport {
    cx: Cx,
    hello: RemotePeerHello,
    routes: Arc<BTreeMap<String, RemoteComputationClient>>,
    auth_key: Arc<AuthKey>,
    limits: SymbolBatchLimits,
    admission: Arc<Admission>,
    chunk_bytes: Option<usize>,
}

impl fmt::Debug for RemoteSymbolTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSymbolTransport")
            .field("routes", &self.routes.len())
            .field("in_flight", &self.in_flight())
            .field("max_in_flight", &self.max_in_flight())
            .finish_non_exhaustive()
    }
}

impl RemoteSymbolTransport {
    // Only the structured node adapter may replace the owner: it has already
    // admitted a checked membership lease and a real child task. Routes,
    // credentials, codec limits and clone-shared admission remain unchanged.
    pub(crate) fn for_owner(&self, cx: Cx) -> Self {
        Self { cx, ..self.clone() }
    }

    /// The node that this transport speaks for.
    pub(crate) fn node(&self) -> &crate::remote::NodeId {
        self.hello.peer_node()
    }

    /// Bind explicitly authorized replica clients and a V1 registry hello to an owner.
    /// Route labels must be unique, nonempty, and at most 255 bytes; no I/O occurs.
    pub fn new(
        cx: Cx,
        hello: RemotePeerHello,
        routes: impl IntoIterator<Item = (String, RemoteComputationClient)>,
        auth_key: Arc<AuthKey>,
        limits: SymbolBatchLimits,
    ) -> Result<Self, RemoteSymbolError> {
        if hello.protocol_version() != RemoteProtocolVersion::V1
            || !super::valid_identity(hello.peer_node().as_str())
        {
            return Err(RemoteSymbolError::Configuration);
        }
        let mut map = BTreeMap::new();
        for (replica, client) in routes {
            if !super::valid_identity(&replica) || map.contains_key(&replica) {
                return Err(RemoteSymbolError::Configuration);
            }
            map.insert(replica, client);
        }
        if map.is_empty() {
            return Err(RemoteSymbolError::Configuration);
        }
        Ok(Self {
            cx,
            hello,
            routes: Arc::new(map),
            auth_key,
            limits,
            admission: Arc::new(Admission::new(usize::MAX)),
            chunk_bytes: None,
        })
    }

    /// Bind routes with one explicit send/fetch ceiling shared by every clone.
    ///
    /// Admission occurs on first poll, BEFORE request allocation, sorting, hashing,
    /// task-ID allocation or network dispatch. Saturation refuses without queuing;
    /// zero is a deny-all configuration. The credit spans response verification
    /// and destruction of the inner future, including timeout, drop and unwind.
    /// Caller-owned inputs, returned symbols and the service's retained storage
    /// are outside this in-flight bound. Per-frame/decode/client limits still apply.
    /// `new` retains its existing effectively-unbounded admission behavior.
    pub fn new_bounded(
        cx: Cx,
        hello: RemotePeerHello,
        routes: impl IntoIterator<Item = (String, RemoteComputationClient)>,
        auth_key: Arc<AuthKey>,
        limits: SymbolBatchLimits,
        max_in_flight: usize,
    ) -> Result<Self, RemoteSymbolError> {
        let mut transport = Self::new(cx, hello, routes, auth_key, limits)?;
        transport.admission = Arc::new(Admission::new(max_in_flight));
        Ok(transport)
    }

    /// Queue up to `max_waiters` operations when the shared active limit is full.
    ///
    /// This opt-in applies to sends, fetches and explicit upload aborts, including
    /// every subsequent clone. Configure it before cloning: a shared admission
    /// domain returns `Configuration` instead of silently creating another quota.
    /// Existing constructors continue to refuse immediately unless this is called.
    /// Zero waiters preserves immediate refusal; zero active capacity denies all
    /// operations without parking. Registered waiters acquire in FIFO order.
    ///
    /// A wait observes this transport's owner cancellation and deadline; a parked
    /// deadline requires the owner's timer driver. Dropping the future removes
    /// its waiter. No task, encoder, payload copy or network operation starts
    /// before a grant, and the grant lasts through inner-future destruction.
    /// Each admitted operation holds a checked semaphore obligation under its
    /// owner. Failure to admit that obligation refuses before dispatch.
    ///
    /// Queued sends must fit the batch's symbol, payload and logical decoded
    /// storage limits before registration. The waiter count bounds retained
    /// queue metadata; at most `max_waiters` such input batches wait. Caller
    /// allocation capacities, backing-buffer aliases and allocator overhead are
    /// outside these logical limits, as are caller-owned unpolled futures.
    pub fn with_queued_admission(mut self, max_waiters: usize) -> Result<Self, RemoteSymbolError> {
        Arc::get_mut(&mut self.admission)
            .ok_or(RemoteSymbolError::Configuration)?
            .enable_queue(max_waiters);
        Ok(self)
    }

    /// Admitted send, fetch and explicit abort operations across this transport and its clones.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.admission.active()
    }

    /// Shared admission ceiling (`usize::MAX` for the compatibility constructor).
    #[must_use]
    pub fn max_in_flight(&self) -> usize {
        self.admission.limit()
    }

    /// Reserved waiter slots, including registration and retirement in progress.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.admission.waiting()
    }

    /// Clone-shared waiter ceiling, or zero for immediate-refusal constructors.
    #[must_use]
    pub fn max_waiters(&self) -> usize {
        self.admission.max_waiters()
    }

    fn check_queued_symbols(
        &self,
        symbols: &[AuthenticatedSymbol],
    ) -> Result<(), RemoteSymbolError> {
        if !self.admission.is_queued() {
            return Ok(());
        }
        if symbols.is_empty() {
            return Err(SymbolStoreError::Empty.into());
        }
        if symbols.len() > self.limits.max_symbols {
            return Err(SymbolStoreError::Limit("symbols").into());
        }
        let mut payload = 0usize;
        for symbol in symbols {
            payload = payload
                .checked_add(symbol.symbol().data().len())
                .ok_or(SymbolStoreError::Overflow)?;
            if payload > self.limits.max_payload_bytes {
                return Err(SymbolStoreError::Limit("payload bytes").into());
            }
        }
        let storage = symbols
            .len()
            .checked_mul(std::mem::size_of::<AuthenticatedSymbol>())
            .and_then(|metadata| metadata.checked_add(payload))
            .ok_or(SymbolStoreError::Overflow)?;
        if storage > self.limits.max_decoded_bytes {
            return Err(SymbolStoreError::Limit("decoded bytes").into());
        }
        Ok(())
    }

    // Reconciliation must use the same authenticated origin for metadata and
    // ordinary symbol reads, with a configured source and bounded batch codec.
    pub(crate) fn repair_binding(
        &self,
        origin: &crate::remote::NodeId,
        replica: &str,
        maximum: usize,
    ) -> Option<SymbolBatchLimits> {
        (self.hello.peer_node() == origin
            && self.routes.contains_key(replica)
            && self.limits.max_encoded_bytes <= maximum
            && self.max_in_flight() > 0)
            .then_some(self.limits)
    }

    // A cursor can be resumed by a new task, but borrowing a transport must not
    // transfer or revive that transport's original cancellation authority. Both
    // owners govern this one read; its ordinary clone-shared credit remains held
    // until the complete inner fetch future is retired.
    pub(crate) async fn fetch_symbols_for_repair(
        &self,
        cx: &Cx,
        replica: &str,
        key: SymbolBatchKey,
    ) -> Result<Vec<AuthenticatedSymbol>, RemoteSymbolError> {
        let timer = if let Some(deadline) = cx.budget().deadline {
            let clock = cx.timer_driver().ok_or(RemoteSymbolError::Configuration)?;
            Some(crate::time::Sleep::with_timer_driver(deadline, clock))
        } else {
            None
        };
        let mut timer = std::pin::pin!(timer);
        let mut cancelled = std::pin::pin!(cx.cancelled());
        let mut transport_cancelled = std::pin::pin!(self.cx.cancelled());
        let mut operation =
            std::pin::pin!(self.with_owner_deadline(self.fetch_symbols(replica, key)));
        let mut refusal = |task: &mut std::task::Context<'_>| {
            if cancelled.as_mut().poll(task).is_ready() {
                let _ = cx.checkpoint();
                return Some(RemoteSymbolError::Cancelled);
            }
            if transport_cancelled.as_mut().poll(task).is_ready() {
                let _ = self.cx.checkpoint();
                return Some(RemoteSymbolError::Cancelled);
            }
            if timer
                .as_mut()
                .as_pin_mut()
                .is_some_and(|timer| timer.poll_deadline(task).is_ready())
            {
                return Some(RemoteSymbolError::Deadline);
            }
            None
        };
        poll_fn(|task| {
            if let Some(error) = refusal(task) {
                return Poll::Ready(Err(error));
            }
            let result = operation.as_mut().poll(task);
            if result.is_ready() {
                if let Some(error) = refusal(task) {
                    return Poll::Ready(Err(error));
                }
            }
            result
        })
        .await
    }

    async fn call(&self, replica: &str, input: Vec<u8>) -> Result<Vec<u8>, RemoteSymbolError> {
        self.call_named(replica, SYMBOL_SERVICE_COMPUTATION, input)
            .await
    }

    async fn call_named(
        &self,
        replica: &str,
        computation: &str,
        input: Vec<u8>,
    ) -> Result<Vec<u8>, RemoteSymbolError> {
        if self.cx.is_cancel_requested() {
            return Err(RemoteSymbolError::Cancelled);
        }
        let client = self
            .routes
            .get(replica)
            .ok_or(RemoteSymbolError::UnknownReplica)?;
        let task = RemoteTaskId::next();
        let request = SpawnRequest {
            remote_task_id: task,
            computation: ComputationName::new(computation),
            input: RemoteInput::new(input),
            lease: client.config().attempt_timeout(), // V1 does not establish a renewable lease.
            idempotency_key: IdempotencyKey::from_raw(u128::from(task.raw())),
            budget: None,
            origin_node: self.hello.peer_node().clone(),
            origin_region: self.cx.region_id(),
            origin_task: self.cx.task_id(),
        };
        let wire = RemoteServiceWireRequest::from_spawn_request(self.hello.clone(), &request)
            .map_err(|_| RemoteSymbolError::Configuration)?;
        drop(request);
        match crate::util::erase_send(client.call(&self.cx, &wire))
            .await
            .map_err(RemoteSymbolError::Client)?
        {
            RemoteServiceWireResponse::Outcome {
                outcome: RemoteServiceWireOutcome::Success(bytes),
                ..
            } => Ok(bytes),
            _ => Err(RemoteSymbolError::Refused),
        }
    }

    /// Retrieve only the requested origin/object/digest and reverify all symbol tags.
    /// No different version of an object, partial result, or live fallback is accepted.
    pub async fn fetch_symbols(
        &self,
        replica: &str,
        key: SymbolBatchKey,
    ) -> Result<Vec<AuthenticatedSymbol>, RemoteSymbolError> {
        if self.cx.is_cancel_requested() {
            return Err(RemoteSymbolError::Cancelled);
        }
        if !self.routes.contains_key(replica) {
            return Err(RemoteSymbolError::UnknownReplica);
        }
        self.admission
            .run_with(&self.cx, || async {
                if let Some(maximum) = self.chunk_bytes {
                    return self
                        .with_owner_deadline(self.fetch_chunked(replica, key, maximum))
                        .await;
                }
                let bytes = self.call(replica, fetch_request(replica, key)?).await?;
                let symbols = decode_symbol_batch(&bytes, &self.auth_key, self.limits)?;
                let actual = super::batch::key(symbols[0].symbol().id().object_id(), &bytes);
                if actual != key {
                    return Err(SymbolStoreError::Identity.into());
                }
                Ok(symbols)
            })
            .await
    }

    pub(crate) async fn send(
        &self,
        replica: &str,
        symbols: Vec<AuthenticatedSymbol>,
    ) -> Result<ReplicaAck, RemoteSymbolError> {
        // Check authority/cancellation before sorting, hashing, or making an input copy.
        if self.cx.is_cancel_requested() {
            return Err(RemoteSymbolError::Cancelled);
        }
        if !self.routes.contains_key(replica) {
            return Err(RemoteSymbolError::UnknownReplica);
        }
        self.check_queued_symbols(&symbols)?;
        self.admission
            .run_with(&self.cx, || async move {
                if let Some(maximum) = self.chunk_bytes {
                    return self
                        .with_owner_deadline(self.send_chunked(replica, symbols, maximum))
                        .await;
                }
                let encoded = encode_symbol_batch(&symbols, self.limits)?;
                drop(symbols);
                let response = self
                    .call(replica, put_request(replica, encoded.as_ref())?)
                    .await?;
                Ok(validate_receipt(
                    &response,
                    replica,
                    encoded.key(),
                    encoded.symbol_count(),
                )?)
            })
            .await
    }
}

impl DistributorTransport for RemoteSymbolTransport {
    async fn send_symbols(
        &self,
        replica_id: &str,
        symbols: Vec<AuthenticatedSymbol>,
    ) -> Result<ReplicaAck, ReplicaFailure> {
        self.send(replica_id, symbols).await.map_err(|error| {
            let error_kind = match &error {
                RemoteSymbolError::Configuration => ErrorKind::ConfigError,
                RemoteSymbolError::UnknownReplica => ErrorKind::NodeUnavailable,
                RemoteSymbolError::Cancelled => ErrorKind::Cancelled,
                RemoteSymbolError::Deadline => ErrorKind::DeadlineExceeded,
                RemoteSymbolError::Batch(_) => ErrorKind::ProtocolError,
                RemoteSymbolError::Client(_) => ErrorKind::ConnectionLost,
                RemoteSymbolError::Refused | RemoteSymbolError::Admission => {
                    ErrorKind::AdmissionDenied
                }
            };
            ReplicaFailure {
                replica_id: replica_id.to_owned(),
                error: error.to_string(),
                error_kind,
            }
        })
    }
}

/// Bounded replica collection and authenticated snapshot reconstruction.
pub mod recovery;

/// Authenticated publisher metadata and restartable recovery instructions.
pub mod checkpoint;
