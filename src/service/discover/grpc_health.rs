//! Native gRPC Health/Check readiness with caller-owned transport and timing.

use super::async_health::RefreshOwner;
use super::{AsyncHealthProbe, HealthProbeFuture, HealthProbeKind, ProbeOutcome};
use crate::bytes::Bytes;
use crate::cx::Cx;
use crate::grpc::health_rpc::{
    CHECK_PATH, MAX_HEALTH_RPC_REQUEST_BYTES, MAX_HEALTH_RPC_RESPONSE_BYTES,
    decode_check_response, encode_check_request,
};
use crate::grpc::{
    BalancedChannel, BalancedGrpcClient, ChannelBuilder, Metadata, MetadataValue, Request, Status,
};
use std::convert::Infallible;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

const MAX_METADATA_FIELDS: usize = 32;
const MAX_METADATA_BYTES: usize = 8192;

/// A native gRPC Health Checking Protocol readiness probe.
///
/// An endpoint is healthy only after `/grpc.health.v1.Health/Check` returns a
/// bounded, valid protobuf `SERVING` response and successful terminal gRPC
/// status. Unknown services, other health states, invalid responses and RPC
/// failures are unhealthy. An empty service name checks the server's aggregate
/// status. Only [`HealthProbeKind::Grpc`] is supported.
///
/// The factory maps one discovery key to an explicit [`ChannelBuilder`]. It
/// runs once per check, outside discovery locks, after owner cancellation and
/// deadlines are checked. Use the builder's `dial_addr` to probe a discovered
/// socket while retaining the logical URI authority and TLS server identity;
/// configure trusted roots, authentication and proxy policy explicitly. The
/// factory must finish promptly and must not detach work. Its returned builder
/// creates a fresh health channel, so checks do not compete for application
/// channel admission or retain idle application connections. In-process
/// `http://loopback` channels are rejected; real TCP loopback addresses work.
///
/// Request and response protobuf payloads are capped at 4096 bytes, overriding
/// builder message limits. The request service name is capped at 256 UTF-8
/// bytes. Transport framing, metadata validation, TLS, deadlines and final
/// status reuse the native unary client. No task, periodic loop, alternate
/// endpoint retry or automatic authentication authority is created.
///
/// Use this with [`super::AsyncHealthDiscovery`] for bounded concurrency,
/// per-probe timeouts, backoff and routing withdrawal. Its refresh owns the
/// probes, and cancellation/drop closes in-flight transport without publishing
/// cancellation as a health failure. When polled directly, a cancelled or
/// deadline-expired probe returns [`ProbeOutcome::Unhealthy`].
///
/// ```
/// use asupersync::grpc::Channel;
/// use asupersync::service::GrpcHealthProbe;
/// use std::net::SocketAddr;
///
/// let probe = GrpcHealthProbe::new("catalog.Catalog", |address: SocketAddr| {
///     Channel::builder("http://catalog.internal:50051").dial_addr(address)
/// })?;
/// # Ok::<(), asupersync::grpc::Status>(())
/// ```
#[derive(Clone)]
pub struct GrpcHealthProbe<P> {
    factory: P,
    service: String,
    request: Bytes,
    metadata: Metadata,
}

impl<P> GrpcHealthProbe<P> {
    /// Configure a named service (or empty aggregate service) and endpoint
    /// channel factory. Construction validates and encodes the bounded request;
    /// it does not call the factory or open a connection.
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` for a service name longer than 256 bytes.
    pub fn new(service: impl Into<String>, factory: P) -> Result<Self, Status> {
        let service = service.into();
        let request = encode_check_request(&service)?;
        Ok(Self {
            factory,
            service,
            request,
            metadata: Metadata::new(),
        })
    }

    /// Supply bounded application metadata, including deployment-owned
    /// authentication. Values are omitted from the probe's debug output.
    ///
    /// At most 32 fields and 8192 decoded header-list bytes are accepted. The
    /// byte budget includes names, binary values' base64 expansion and HTTP/2's
    /// 32-byte per-field allowance. Reserved transport and `grpc-*` fields are
    /// rejected so metadata cannot replace protocol or timeout policy.
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` for reserved fields, or `RESOURCE_EXHAUSTED`
    /// when the field count or byte budget is exceeded.
    pub fn with_metadata(mut self, metadata: Metadata) -> Result<Self, Status> {
        if metadata.len() > MAX_METADATA_FIELDS {
            return Err(Status::resource_exhausted(
                "health request metadata exceeds its field limit",
            ));
        }
        let mut bytes = 0_usize;
        for (name, value) in metadata.iter() {
            if name.starts_with("grpc-")
                || matches!(
                    name,
                    "content-type" | "content-length" | "te" | "host" | "connection"
                        | "transfer-encoding" | "keep-alive" | "upgrade" | "proxy-connection"
                )
            {
                return Err(Status::invalid_argument(
                    "health metadata cannot replace reserved transport fields",
                ));
            }
            let value_bytes = match value {
                MetadataValue::Ascii(value) => value.len(),
                MetadataValue::Binary(value) => value.len().div_ceil(3).saturating_mul(4),
            };
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(value_bytes)
                .saturating_add(32);
            if bytes > MAX_METADATA_BYTES {
                return Err(Status::resource_exhausted(
                    "health request metadata exceeds its byte limit",
                ));
            }
        }
        self.metadata = metadata;
        Ok(self)
    }

    /// The configured health service name; empty means aggregate health.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl<P> fmt::Debug for GrpcHealthProbe<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcHealthProbe")
            .field("service", &self.service)
            .field("metadata_fields", &self.metadata.len())
            .finish_non_exhaustive()
    }
}

impl<K, P> AsyncHealthProbe<K> for GrpcHealthProbe<P>
where
    K: Send + 'static,
    P: Fn(K) -> ChannelBuilder + Send + Sync,
{
    fn supports_kind(&self, kind: &HealthProbeKind) -> bool {
        matches!(kind, HealthProbeKind::Grpc)
    }

    fn probe(&self, cx: Cx, endpoint: K, kind: HealthProbeKind) -> HealthProbeFuture<'_> {
        let mut owner = RefreshOwner::new(&cx);
        Box::pin(async move {
            if !matches!(kind, HealthProbeKind::Grpc) || cx.io_driver_handle().is_none() {
                return ProbeOutcome::Unhealthy;
            }
            let result = async {
                // This immediate phase has its own owner check after invoking
                // application code. A cancelling factory cannot open a socket.
                let builder = owned(&cx, &mut owner, async { (self.factory)(endpoint) }).await?;
                let channel = owned(
                    &cx,
                    &mut owner,
                    builder
                        .max_send_message_size(MAX_HEALTH_RPC_REQUEST_BYTES)
                        .max_recv_message_size(MAX_HEALTH_RPC_RESPONSE_BYTES)
                        .connect(),
                )
                .await?
                .ok()?;
                let channel = BalancedChannel::new(vec![channel]).ok()?;
                let client = BalancedGrpcClient::new(channel);
                let response = owned(
                    &cx,
                    &mut owner,
                    client.unary(
                        &cx,
                        CHECK_PATH,
                        Request::with_metadata(self.request.clone(), self.metadata.clone()),
                    ),
                )
                .await?
                .ok()?;
                let response = owned(&cx, &mut owner, async {
                    decode_check_response(response.get_ref())
                })
                .await?
                .ok()?;
                Some(response.status.is_healthy())
            }
            .await;
            if result == Some(true) {
                ProbeOutcome::Healthy
            } else {
                ProbeOutcome::Unhealthy
            }
        })
    }
}

// Checks run with the actual polling context visible; only the inner operation
// is restricted. No context guard survives a Pending return. Owner checks also
// run after Ready because a factory, timer or I/O callback may cancel an owner
// or consume its deadline in the same poll.
async fn owned<T>(
    cx: &Cx,
    owner: &mut RefreshOwner,
    future: impl Future<Output = T>,
) -> Option<T> {
    let mut future = pin!(future);
    poll_fn(|task| {
        if owner.check::<Infallible>(task).is_err() {
            return Poll::Ready(None);
        }
        let result = {
            let _current = cx.clone().set_current_restricted();
            future.as_mut().poll(task)
        };
        if owner.check::<Infallible>(task).is_err() {
            return Poll::Ready(None);
        }
        result.map(Some)
    })
    .await
}

#[cfg(test)]
#[path = "grpc_health_tests.rs"]
mod tests;
