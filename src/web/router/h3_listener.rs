//! Owned, authenticated HTTP/3 service over the native managed UDP endpoint.

use crate::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::net::SocketAddr;
use std::num::NonZeroUsize;

// This split implementation shares its parent router's private H3 dispatch
// machinery as one cohesive unit (as remote/admission.rs does).
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::bytes::BytesCursor;
use crate::channel::oneshot;
use crate::cx::{ChildRegion, ChildRegionError, ChildRegionOpening, ChildRegionSpec};
use crate::http::body::{Frame, HeaderMap, HeaderName, HeaderValue};
use crate::http::h1::stream::{
    FramedIncomingRequestBodyWriter, IncomingBodyAdmissionError, IncomingBodyError,
    IncomingRequestBody,
};
use crate::http::h3::NativeH3SessionError;
use crate::net::quic_core::{ConnectionId, TransportParameters};
use crate::net::quic_native::managed_endpoint::StatelessResetKey;
use crate::net::quic_native::{
    ConnectionRouterError, ManagedEndpointConfig, ManagedEndpointError, ManagedQuicEndpoint,
};
use crate::runtime::TaskHandle;
use crate::types::{CancelReason, Outcome};
use crate::web::request_region::ServerRequestDeadline;

/// Resource and lifetime limits for [`NativeH3Listener`].
///
/// Incomplete request bodies are bounded by `router` on each connection;
/// `max_concurrent_requests` additionally bounds scheduler-owned request work
/// across every peer. A request retains that global slot through region close.
/// These body budgets exclude QUIC reassembly and H3 parser storage, which are
/// separately bounded by negotiated stream counts, receive windows and the
/// native session's frame-size limit.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NativeH3ListenerConfig {
    /// Managed UDP/QUIC limits. `bind` always selects the server role.
    pub endpoint: ManagedEndpointConfig,
    /// Key with which a restarted listener tells the clients of its earlier
    /// life that their connections are gone. They learn it within one round
    /// trip instead of waiting for their idle timeout. `None`, the default,
    /// does not tell them.
    ///
    /// Load the same random secret at every start; see
    /// [`ManagedQuicEndpoint::set_stateless_reset_key`] for its limits.
    pub stateless_reset_key: Option<StatelessResetKey>,
    /// Per-connection request assembly and dispatch limits.
    pub router: NativeH3RouterConfig,
    /// Optional uncompressed size limit for each incoming HTTP/3 field section.
    ///
    /// Advertised as SETTINGS_MAX_FIELD_SECTION_SIZE on every connection and
    /// enforced by its session before publishing request HEADERS or trailers.
    /// Count name and value bytes plus 32 bytes per field occurrence, including
    /// duplicates and pseudo-headers. The limit is inclusive and each section
    /// has its own allowance; request bodies use the separate body budgets.
    /// Excess sections reset only their stream with H3_EXCESSIVE_LOAD, without
    /// waiting for FIN. An initial refusal admits no handler or request region;
    /// a refused streaming trailer cancels the already-owned request normally.
    ///
    /// `None` preserves the existing unlimited setting in static mode. The
    /// dynamic receive profile caps this advertised limit at 1 MiB and checks
    /// it before expanding dynamic-table references. `Some(0)` rejects all
    /// nonempty sections, including every valid initial request. Values above
    /// the QUIC variable-integer maximum are rejected before binding a socket.
    /// This is application admission, not a total decoder-memory or RSS bound:
    /// QPACK plans, encoded frames and QUIC reassembly allocate independently.
    /// Static mode applies the limit after field expansion.
    pub max_request_field_section_size: Option<u64>,
    /// Opt in to dynamic QPACK decoding with this table capacity per connection.
    ///
    /// Values up to [`crate::http::h3::NATIVE_H3_MAX_QPACK_DECODER_CAPACITY`]
    /// (64 KiB) are accepted. The listener advertises this capacity and
    /// `qpack_decoder_blocked_streams`. With the default blocked-stream limit
    /// of zero, peers can compress requests and trailers using entries whose
    /// insertion the session has acknowledged. Decoder feedback
    /// is retained across transport flow-control stalls. Response compression
    /// is controlled independently by `qpack_encoder_table_capacity`.
    /// Session parsing yields one event at
    /// a time; buffered Router dispatch still waits for the complete request.
    ///
    /// `None` preserves static-only decoding. This table limit is independent
    /// of request-body admission. Dynamic field sections have a separate
    /// 1 MiB expansion ceiling; a smaller `max_request_field_section_size`
    /// further reduces the advertised and enforced allowance.
    pub qpack_decoder_table_capacity: Option<NonZeroUsize>,
    /// Maximum request streams per connection waiting for QPACK insertions.
    ///
    /// Defaults to zero. A positive value requires
    /// `qpack_decoder_table_capacity` and may not exceed
    /// [`crate::http::h3::NATIVE_H3_MAX_QPACK_BLOCKED_STREAMS`] (sixteen).
    /// The session retains compressed HEADERS until the peer encoder stream
    /// supplies their referenced entries, while unrelated requests progress.
    /// Buffered DATA and FIN remain behind those HEADERS. Request reset and
    /// cancellation release the retained section and its decoder references.
    ///
    /// Blocked encoded sections share a separate 1 MiB budget per connection;
    /// the parser and scheduler each retain one copy. A section that exceeds
    /// the remaining local budget resets only its request with H3_EXCESSIVE_LOAD.
    /// Parser lookahead, QUIC reassembly, and request-body limits remain
    /// independent. Invalid configurations are rejected before socket binding.
    pub qpack_decoder_blocked_streams: u64,
    /// Opt in to bounded dynamic QPACK encoding for response headers.
    ///
    /// Values up to [`crate::http::h3::NATIVE_H3_MAX_QPACK_ENCODER_CAPACITY`]
    /// (64 KiB) are accepted. The active table also respects each peer's
    /// advertised capacity. Only acknowledged entries can be referenced, so
    /// this profile works with a peer blocked-stream limit of zero. Reusable
    /// metadata fields are selected by the session's conservative policy;
    /// credentials, cookies, and arbitrary application fields are not cached.
    /// Encoder instructions remain owned across stream-admission and
    /// flow-control stalls. Table or queue pressure uses literal headers.
    ///
    /// `None` preserves static encoding. This option does not enable dynamic
    /// request decoding or change the listener's advertised QPACK SETTINGS.
    /// Trailers retain static encoding. Invalid capacity is rejected before
    /// binding a socket.
    pub qpack_encoder_table_capacity: Option<NonZeroUsize>,
    /// Maximum admitted request regions across all connections.
    pub max_concurrent_requests: usize,
    /// Optional listener-wide budget for request-body capacity reservations.
    ///
    /// Each newly observed request reserves its whole buffered-body allowance
    /// (the smaller of the router's individual and connection body limits),
    /// or, in streaming mode, its queue plus one pending chunk. Admission is
    /// before HEADERS decoding, so partial heads and incomplete uploads count.
    /// Untrusted Content-Length never reduces this reservation. Even an empty
    /// request reserves the configured allowance; choose body limits together
    /// with this budget. No body allocation is made by the reservation itself.
    ///
    /// All connections draw from one pool. A request keeps its reservation
    /// through assembly, dispatch, response and region cleanup. Exhaustion
    /// resets only the new request via the existing body-budget refusal path;
    /// it does not wait while retaining a partially admitted body. `None`
    /// preserves the existing per-connection-only admission. `Some(0)` admits
    /// only zero-capacity buffered requests, not streaming request queues.
    ///
    /// This bounds admitted payload capacity, not process memory. QUIC
    /// reassembly, H3 parser lookahead/headers, allocation growth and metadata,
    /// extractor copies and application-retained aliases are separate. Await
    /// the serve future for a cleanup receipt; dropping it stops admission but
    /// does not synchronously drain runtime-owned work.
    pub max_total_request_body_reservation_bytes: Option<usize>,
    /// Concurrent TLS handshakes, further capped by `endpoint.max_connections`.
    pub max_pending_handshakes: usize,
    /// Finite request-stream lifetime per connection (at most 4096). The
    /// advertised bidirectional stream count is clamped to this ceiling.
    /// Reaching it sends GOAWAY and retires the connection after its work drains.
    /// Within it, the peer is granted `router`'s pending-request cap of open
    /// request streams, and MAX_STREAMS raises the grant as requests finish.
    pub max_requests_per_connection: u64,
    /// Sliding receive window for each observed peer stream. Previously
    /// advertised initial credit cannot be retracted; this controls growth.
    pub receive_window_bytes: u64,
    /// Maximum ingress and produced-response events per connection per poll.
    /// Every connection and admitted request receives a turn before repolling.
    pub application_batch_size: usize,
    /// Deadline from the first request-stream bytes through response completion,
    /// including partial HEADERS, body assembly, handlers and produced bodies.
    pub request_timeout: Duration,
    /// Cancellation grace for request work and its region finalizers.
    pub request_drain_timeout: Duration,
    /// Optional idle lifetime after authenticated H3 initialization and after
    /// the last request region closes. `None` preserves an unlimited
    /// application idle lifetime; a configured duration must be nonzero.
    ///
    /// Request assembly, handlers, response producers and region cleanup
    /// suspend this timer and retain their existing request/cleanup deadlines.
    /// QUIC PINGs, acknowledgements and H3 control traffic do not extend it.
    /// Expiry sends GOAWAY, then closes this peer with H3_NO_ERROR after its
    /// output drains. `request_drain_timeout` bounds that final output drain.
    pub application_idle_timeout: Option<Duration>,
    /// Maximum time to drain requests after the shutdown future completes.
    pub drain_timeout: Duration,
    /// Maximum buffered response body retained after a handler returns.
    /// Larger responses should use [`crate::web::Http3StreamResponder`].
    pub max_buffered_response_bytes: usize,
    /// Aggregate buffered response retention across all peers, including
    /// prepared responses waiting for the connection pump. Defaults to 64 MiB.
    ///
    /// Admission occurs after the handler creates its response and before
    /// publication. Over-budget responses are dropped and reset without
    /// waiting for credit. Each response is charged for the whole retained
    /// `Bytes` backing capacity, even when its body is a small slice. Credit
    /// remains owned until that body is dropped after transport submission,
    /// cancellation, or failure. Application-owned aliases, headers, allocator
    /// metadata, and separately encoded QUIC retransmission data are excluded.
    /// Use produced responses when a buffered body exceeds this boundary.
    pub max_total_buffered_response_bytes: usize,
    /// Optional aggregate buffered-response ceiling for each connection.
    ///
    /// `None` preserves shared-pool-only admission. `Some(bytes)` additionally
    /// limits one peer's retained response backings, across all of its request
    /// tasks and queued publications. Set this below the listener-wide limit
    /// to prevent one flow-blocked peer from retaining that entire pool.
    /// `Some(0)` permits only bodies with no retained backing allocation.
    ///
    /// This is a ceiling, not a reservation or a fairness guarantee. Multiple
    /// connections can still fill the shared pool; the limit is per connection,
    /// not per IP address or authenticated identity. Both charges are retained
    /// until the original body is dropped. Produced-response queues, protocol
    /// headers, retransmission storage and application-owned allocations have
    /// their existing, separate bounds. Over-budget responses are cancelled
    /// using the existing response-admission failure path, without waiting.
    pub max_buffered_response_bytes_per_connection: Option<usize>,
    /// Opt in to live request bodies dispatched after validated HEADERS.
    ///
    /// This bounds queued body bytes per request. The listener also retains
    /// at most one pending DATA chunk or trailer map of `min(bytes, 16 KiB)`;
    /// their sum is reserved against `router`'s aggregate body budget before
    /// admission. Trailer accounting includes each name, value, and four
    /// bytes of internal per-field accounting. One trailer map is supported.
    /// The per-request body-size limit and matched Router policy still apply
    /// to the entire upload, independently of this queue size.
    ///
    /// Handlers consume [`crate::web::StreamingRawBody`]. Buffered body
    /// extractors fail closed in this mode. `None` preserves complete-body
    /// dispatch and the existing buffered extractor behavior.
    pub streaming_request_body_buffer_bytes: Option<NonZeroUsize>,
}

impl Default for NativeH3ListenerConfig {
    fn default() -> Self {
        Self {
            endpoint: ManagedEndpointConfig {
                is_server: true,
                max_connections: 64,
                ..ManagedEndpointConfig::default()
            },
            stateless_reset_key: None,
            router: NativeH3RouterConfig::default()
                .max_pending_requests(16)
                .max_in_flight_dispatches(16),
            max_request_field_section_size: None,
            qpack_decoder_table_capacity: None,
            qpack_decoder_blocked_streams: 0,
            qpack_encoder_table_capacity: None,
            max_concurrent_requests: 128,
            max_total_request_body_reservation_bytes: None,
            max_pending_handshakes: 16,
            max_requests_per_connection: 128,
            receive_window_bytes: 64 * 1024,
            application_batch_size: 8,
            request_timeout: Duration::from_secs(30),
            request_drain_timeout: Duration::from_millis(100),
            application_idle_timeout: None,
            drain_timeout: Duration::from_secs(5),
            max_buffered_response_bytes: 16 * 1024 * 1024,
            max_total_buffered_response_bytes: 64 * 1024 * 1024,
            max_buffered_response_bytes_per_connection: None,
            streaming_request_body_buffer_bytes: None,
        }
    }
}

impl NativeH3ListenerConfig {
    fn local_h3_settings(&self) -> crate::http::h3::H3Settings {
        crate::http::h3::H3Settings {
            max_field_section_size: self.max_request_field_section_size,
            qpack_max_table_capacity: self
                .qpack_decoder_table_capacity
                .map(|capacity| capacity.get() as u64),
            qpack_blocked_streams: self
                .qpack_decoder_table_capacity
                .map(|_| self.qpack_decoder_blocked_streams),
            ..crate::http::h3::H3Settings::default()
        }
    }

    fn session_config(&self) -> crate::http::h3::H3ConnectionConfig {
        let config = crate::http::h3::H3ConnectionConfig {
            endpoint_role: crate::http::h3::H3EndpointRole::Server,
            ..crate::http::h3::H3ConnectionConfig::default()
        };
        if self.qpack_decoder_table_capacity.is_some() {
            config.with_dynamic_qpack()
        } else {
            config
        }
    }

    fn request_body_reservation_bytes(&self) -> Option<usize> {
        match self.streaming_request_body_buffer_bytes {
            Some(queue) => queue.get().checked_add(streaming_chunk_bytes(queue)),
            None => Some(
                self.router
                    .max_buffered_body_bytes
                    .min(self.router.max_total_buffered_body_bytes),
            ),
        }
    }
}

/// Final accounting after every admitted request region has closed.
///
/// Completed responses have left QUIC stream packet assembly. Successful
/// graceful shutdown also empties the endpoint's UDP staging queue; neither
/// condition is an acknowledgement that the peer application consumed data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NativeH3ListenerReport {
    /// Authenticated peers for which an H3 session was initialized.
    pub accepted_connections: u64,
    /// Failed admissions or connection-local protocol/transport failures.
    /// A peer that closes its connection without an error, or that goes
    /// silent with no request open, has not failed.
    pub failed_connections: u64,
    /// Connections retired by the configured application idle timeout.
    /// These clean retirements do not count as failed connections or a
    /// listener-wide drain timeout, even if their final output drain expires.
    pub idle_connection_timeouts: u64,
    /// Responses drained and request regions successfully closed.
    pub completed_requests: u64,
    /// Requests refused before scheduler admission.
    pub refused_requests: u64,
    /// Subset refused by the optional listener-wide request-body reservation
    /// budget, before any handler or request region was admitted.
    pub rejected_request_body_reservations: u64,
    /// Largest sum of live request-body capacity reservations. This is not a
    /// measurement of allocated or received bytes. Zero when not configured.
    pub peak_reserved_request_body_bytes: usize,
    /// Admitted requests cancelled, failed, or reset before completion.
    pub cancelled_requests: u64,
    /// Closed request regions whose finalizers failed or exhausted cleanup.
    /// These requests also count as cancelled; other peers continue serving.
    pub failed_request_cleanups: u64,
    /// Admitted requests whose buffered responses exceeded an individual,
    /// connection or global limit before publication. Also counted as cancelled.
    pub rejected_buffered_responses: u64,
    /// Subset of rejected buffered responses refused by a connection ceiling.
    /// Individual response-size and global-pool refusals are excluded.
    pub rejected_connection_buffered_responses: u64,
    /// Largest aggregate buffered response backing capacity retained at once.
    pub peak_buffered_response_bytes: usize,
    /// The graceful deadline forced cancellation of remaining work.
    pub drain_timed_out: bool,
}

/// Failure to configure, drive, or close the owned H3 service.
#[derive(Debug)]
#[non_exhaustive]
pub enum NativeH3ListenerError {
    /// UDP, QUIC, TLS admission, or listener configuration failure.
    Endpoint(ManagedEndpointError),
    /// The runtime could not close an admitted request region.
    Ownership(ChildRegionError),
    /// A region finalizer failed or exhausted its shutdown budget.
    ///
    /// The listener contains this error after the request region closes and
    /// records it in [`NativeH3ListenerReport::failed_request_cleanups`].
    CleanupFailed,
}

impl std::fmt::Display for NativeH3ListenerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Endpoint(error) => write!(formatter, "HTTP/3 listener: {error}"),
            Self::Ownership(error) => write!(formatter, "HTTP/3 request ownership: {error}"),
            Self::CleanupFailed => formatter.write_str("HTTP/3 request region cleanup failed"),
        }
    }
}

impl std::error::Error for NativeH3ListenerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Endpoint(error) => Some(error),
            Self::Ownership(error) => Some(error),
            Self::CleanupFailed => None,
        }
    }
}

impl From<ManagedEndpointError> for NativeH3ListenerError {
    fn from(error: ManagedEndpointError) -> Self {
        Self::Endpoint(error)
    }
}

/// A bound native UDP listener that authenticates peers and serves a [`Router`].
///
/// This surface requires `http3` and `tls`. It owns the TLS/H3 session pump,
/// concurrent request tasks, buffered and produced responses, cancellation,
/// and bounded graceful shutdown. Every handler and body producer receives an
/// actual scheduler-admitted request [`Cx`], with its spawn gateway intact.
/// There are no background tasks detached from the caller's region.
///
/// Request bodies are assembled within explicit limits by default. Enabling
/// [`NativeH3ListenerConfig::streaming_request_body_buffer_bytes`] dispatches
/// validated HEADERS before FIN and passes live bounded input to
/// [`crate::web::StreamingRawBody`]. Streaming request trailers are delivered
/// as one bounded ordinary header map; successful input EOF still requires
/// FIN. CONNECT and buffered-mode request trailers retain the bridge's
/// explicit refusal behavior. Response producers may send DATA and response
/// trailers. Buffered response limits are applied before listener retention
/// and encoding, after application code creates them.
pub struct NativeH3Listener {
    endpoint: ManagedQuicEndpoint,
    router: Arc<Router>,
    config: NativeH3ListenerConfig,
    max_peer_uni_streams: u64,
}

impl NativeH3Listener {
    /// Bind a socket and configure autonomous, certificate-authenticated H3.
    ///
    /// TLS must advertise `h3`. Transport parameters use the native QUIC wire
    /// representation and are validated by the authenticated endpoint. The
    /// context must carry both runtime spawning and timer capabilities.
    pub async fn bind(
        cx: &Cx,
        address: SocketAddr,
        router: Router,
        tls: Arc<rustls::ServerConfig>,
        transport_parameters: Vec<u8>,
        mut config: NativeH3ListenerConfig,
    ) -> Result<Self, NativeH3ListenerError> {
        if config.max_concurrent_requests == 0
            || config.max_pending_handshakes == 0
            || !(1..=4096).contains(&config.max_requests_per_connection)
            || config.receive_window_bytes == 0
            || config.receive_window_bytes > (1_u64 << 62) - 1
            || config.application_batch_size == 0
            || config.endpoint.max_connections == 0
            || config.request_timeout.is_zero()
            || config.request_drain_timeout.is_zero()
            || config
                .application_idle_timeout
                .is_some_and(|timeout| timeout.is_zero())
            || config.drain_timeout.is_zero()
            || config
                .streaming_request_body_buffer_bytes
                .is_some_and(|bytes| {
                    bytes
                        .get()
                        .checked_add(streaming_chunk_bytes(bytes))
                        .is_none()
                })
        {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 listener counts and lifetime limits must be nonzero".to_string(),
            )
            .into());
        }
        if config
            .max_request_field_section_size
            .is_some_and(|limit| limit > crate::net::quic_core::QUIC_VARINT_MAX)
        {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 request field-section limit exceeds the QUIC varint range".to_string(),
            )
            .into());
        }
        if config.qpack_decoder_table_capacity.is_some_and(|capacity| {
            capacity.get() > crate::http::h3::NATIVE_H3_MAX_QPACK_DECODER_CAPACITY
        }) {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 QPACK decoder table capacity exceeds 64 KiB".to_string(),
            )
            .into());
        }
        if config.qpack_encoder_table_capacity.is_some_and(|capacity| {
            capacity.get() > crate::http::h3::NATIVE_H3_MAX_QPACK_ENCODER_CAPACITY
        }) {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 QPACK encoder table capacity exceeds 64 KiB".to_string(),
            )
            .into());
        }
        if config.qpack_decoder_blocked_streams
            > crate::http::h3::NATIVE_H3_MAX_QPACK_BLOCKED_STREAMS
        {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 QPACK blocked stream limit exceeds sixteen".to_string(),
            )
            .into());
        }
        if config.qpack_decoder_blocked_streams != 0
            && config.qpack_decoder_table_capacity.is_none()
        {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 QPACK blocked streams require a decoder table capacity".to_string(),
            )
            .into());
        }
        if cx.spawn_gateway_handle().is_none() || cx.timer_driver().is_none() {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 listener requires a runtime-owned Cx with spawning and timers".to_string(),
            )
            .into());
        }
        let mut parameters =
            TransportParameters::decode(&transport_parameters).map_err(|error| {
                ManagedEndpointError::InvalidConfig(format!("HTTP/3 transport parameters: {error}"))
            })?;
        let max_peer_uni_streams = parameters.initial_max_streams_uni.unwrap_or(0);
        config.max_requests_per_connection = config
            .max_requests_per_connection
            .min(parameters.initial_max_streams_bidi.unwrap_or(0));
        if config.max_requests_per_connection == 0
            || !(3..=128).contains(&max_peer_uni_streams)
            || parameters.initial_max_data.unwrap_or(0) == 0
            || parameters.initial_max_stream_data_bidi_remote.unwrap_or(0) == 0
            || parameters.initial_max_stream_data_uni.unwrap_or(0) == 0
        {
            return Err(ManagedEndpointError::InvalidConfig(
                "HTTP/3 requires positive request/data credit and 3..=128 peer unidirectional streams".to_string(),
            ).into());
        }
        // Clamp the authenticated wire contract as well as the application
        // cap, so high stream IDs cannot allocate states beyond this profile.
        // The initial grant is the pending-request cap; MAX_STREAMS extends it
        // as requests finish (br-asupersync-nbixp2 M3).
        parameters.initial_max_streams_bidi = Some(request_stream_credit(&config, 0));
        let mut transport_parameters = Vec::new();
        parameters
            .encode(&mut transport_parameters)
            .map_err(|error| {
                ManagedEndpointError::InvalidConfig(format!("HTTP/3 transport parameters: {error}"))
            })?;
        config.endpoint.is_server = true;
        let mut endpoint = ManagedQuicEndpoint::bind(cx, address, config.endpoint.clone()).await?;
        endpoint.set_authenticated_accept_limit(
            config
                .max_pending_handshakes
                .min(config.endpoint.max_connections),
        )?;
        endpoint.set_stateless_reset_key(config.stateless_reset_key.take());
        endpoint.configure_authenticated_server(cx, tls, transport_parameters, b"h3")?;
        Ok(Self {
            endpoint,
            router: Arc::new(router),
            config,
            max_peer_uni_streams,
        })
    }

    /// The bound UDP address, including its assigned ephemeral port.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    /// Serve until the owning context is cancelled.
    pub async fn serve(self, cx: &Cx) -> Result<NativeH3ListenerReport, NativeH3ListenerError> {
        self.serve_with_shutdown(cx, std::future::pending()).await
    }

    /// Serve concurrent authenticated peers until shutdown or cancellation.
    ///
    /// A completed shutdown future stops admissions, sends GOAWAY, and lets
    /// existing handlers/producers drain. The graceful deadline then requests
    /// cancellation. Request regions and their finalizers are always joined
    /// before this method returns, including on endpoint errors. Dropping the
    /// serve future requests close for opened regions; pending admissions
    /// remain owned by the caller's parent region. Await this method to obtain
    /// a receipt covering both pending admissions and opened request regions.
    pub async fn serve_with_shutdown<F>(
        mut self,
        cx: &Cx,
        shutdown: F,
    ) -> Result<NativeH3ListenerReport, NativeH3ListenerError>
    where
        F: Future<Output = ()>,
    {
        let mut shutdown = std::pin::pin!(shutdown);
        let mut state = ListenerState::new(self.router, self.config, self.max_peer_uni_streams);
        let driver_result = self
            .endpoint
            .run_event_loop_with_application(cx, |cx, endpoint, task_cx| {
                if !state.draining && shutdown.as_mut().poll(task_cx).is_ready() {
                    state.start_draining(cx, endpoint);
                }
                state.poll(cx, endpoint, task_cx)
            })
            .await;

        // The transport future may exit directly on owner cancellation. Keep
        // polling owned task/region completion independently of cancelled I/O.
        self.endpoint.stop_authenticated_accepts();
        state.cancel_all(cx);
        std::future::poll_fn(|task_cx| state.poll_cleanup(cx, task_cx)).await;
        state.report.rejected_buffered_responses =
            state.response_budget.rejected.load(Ordering::Acquire);
        state.report.rejected_connection_buffered_responses = state
            .response_budget
            .connection_rejected
            .load(Ordering::Acquire);
        state.report.peak_buffered_response_bytes =
            state.response_budget.peak.load(Ordering::Acquire);
        if let Some(budget) = &state.request_body_budget {
            state.report.rejected_request_body_reservations =
                budget.rejected.load(Ordering::Acquire);
            state.report.peak_reserved_request_body_bytes = budget.peak.load(Ordering::Acquire);
        }
        let shutdown_result = self.endpoint.shutdown(cx).await;
        if let Some(error) = state.failure {
            return Err(error);
        }
        driver_result?;
        shutdown_result?;
        Ok(state.report)
    }
}

enum RequestReply {
    Buffered {
        head: H3ResponseHead,
        body: RetainedResponseBody,
    },
    Produced {
        cx: Cx,
        prepared: NativeH3RouterPreparedProducedResponse,
    },
}

struct ResponseBudget {
    limit: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
    rejected: AtomicU64,
    connection_rejected: AtomicU64,
    // A connection points to the one listener budget. The listener has no
    // parent; it never retains its connection budgets, so there is no cycle.
    parent: Option<Arc<Self>>,
}

impl ResponseBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            rejected: AtomicU64::new(0),
            connection_rejected: AtomicU64::new(0),
            parent: None,
        }
    }

    fn for_connection(self: &Arc<Self>, limit: Option<usize>) -> Arc<Self> {
        let Some(limit) = limit else {
            return Arc::clone(self);
        };
        debug_assert!(
            self.parent.is_none(),
            "connection budgets have one listener parent"
        );
        Arc::new(Self {
            parent: Some(Arc::clone(self)),
            ..Self::new(limit)
        })
    }

    fn reserve(&self, bytes: usize) -> Option<usize> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.limit)
            })
            .ok()
    }

    fn reject(&self, connection_limited: bool) {
        let aggregate = self.parent.as_deref().unwrap_or(self);
        aggregate.rejected.fetch_add(1, Ordering::Relaxed);
        if connection_limited {
            aggregate
                .connection_rejected
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn try_retain(
        self: &Arc<Self>,
        body: Bytes,
        response_limit: usize,
    ) -> Option<RetainedResponseBody> {
        let bytes = body.retained_capacity().max(body.len());
        if body.len() > response_limit {
            self.reject(false);
            return None;
        }
        let Some(previous) = self.reserve(bytes) else {
            self.reject(self.parent.is_some());
            return None;
        };
        if let Some(aggregate) = &self.parent {
            let Some(aggregate_previous) = aggregate.reserve(bytes) else {
                // No await, callback or publication occurs between the two
                // reservations. Refund the first if the global ceiling loses
                // a race with another connection; never retain a half-grant.
                drop(body);
                self.used.fetch_sub(bytes, Ordering::Release);
                self.reject(false);
                return None;
            };
            aggregate
                .peak
                .fetch_max(aggregate_previous + bytes, Ordering::Relaxed);
        }
        self.peak.fetch_max(previous + bytes, Ordering::Relaxed);
        Some(RetainedResponseBody {
            bytes: body,
            _credit: ResponseCredit {
                budget: Arc::clone(self),
                bytes,
            },
        })
    }
}

// Fields drop in declaration order: the original body allocation is released
// before another request can observe its refunded admission credit.
struct RetainedResponseBody {
    bytes: Bytes,
    _credit: ResponseCredit,
}

struct ResponseCredit {
    budget: Arc<ResponseBudget>,
    bytes: usize,
}

impl Drop for ResponseCredit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Release);
        if let Some(aggregate) = &self.budget.parent {
            aggregate.used.fetch_sub(self.bytes, Ordering::Release);
        }
    }
}

/// One private pool per listener; reservations never outlive the admission
/// owner as a reusable source of authority. No fixed per-peer partition.
struct RequestBodyBudget {
    limit: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
    rejected: AtomicU64,
}

impl RequestBodyBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            rejected: AtomicU64::new(0),
        }
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<RequestBodyReservation> {
        let Ok(previous) = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.limit)
            })
        else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.peak.fetch_max(previous + bytes, Ordering::Relaxed);
        Some(RequestBodyReservation {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

struct RequestBodyReservation {
    budget: Arc<RequestBodyBudget>,
    bytes: usize,
}

impl Drop for RequestBodyReservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Release);
    }
}

/// Stream IDs are connection-local. Keep separate ledgers over the same pool
/// so equal IDs on distinct peers neither alias nor refund each other's work.
struct RequestBodyReservations {
    budget: Option<Arc<RequestBodyBudget>>,
    held: BTreeMap<StreamId, RequestBodyReservation>,
}

impl RequestBodyReservations {
    fn new(budget: Option<Arc<RequestBodyBudget>>) -> Self {
        Self {
            budget,
            held: BTreeMap::new(),
        }
    }

    fn admit(&mut self, stream_id: StreamId, bytes: usize) -> bool {
        let Some(budget) = &self.budget else {
            return true;
        };
        if self.held.contains_key(&stream_id) {
            return true;
        }
        let Some(reservation) = budget.try_reserve(bytes) else {
            return false;
        };
        self.held.insert(stream_id, reservation);
        true
    }

    fn retain(&mut self, mut keep: impl FnMut(&StreamId) -> bool) {
        self.held.retain(|id, _| keep(id));
    }
}

type RegionClose = Pin<Box<dyn Future<Output = Result<bool, ChildRegionError>> + Send>>;
type RequestBodySource = (Cx, FramedIncomingRequestBodyWriter);
type RequestBodyPublication = Result<RequestBodySource, IncomingBodyAdmissionError>;

const STREAMING_REQUEST_FRAME_CAPACITY: usize = 8;
const MAX_STREAMING_REQUEST_CHUNK_BYTES: usize = 16 * 1024;
const H3_NO_ERROR: u64 = 0x100;
const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
const H3_INTERNAL_ERROR: u64 = 0x102;
const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
const H3_FRAME_ERROR: u64 = 0x106;
const H3_SETTINGS_ERROR: u64 = 0x109;
const H3_REQUEST_CANCELLED: u64 = 0x10c;
const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
const H3_MESSAGE_ERROR: u64 = 0x10e;

/// RFC 9114 section 8.1 code for a session error that ends the connection.
/// The protocol error variants are coarse, so only unambiguous ones get a
/// specific code; the rest use H3_GENERAL_PROTOCOL_ERROR, which section 8.1
/// allows whenever an endpoint declines a more specific one. Transport and
/// local state failures are this side's, so they are an internal error.
fn h3_connection_error_code(error: &NativeH3SessionError) -> u64 {
    match error {
        NativeH3SessionError::CriticalStreamClosed { .. } => H3_CLOSED_CRITICAL_STREAM,
        // A clean FIN inside an HTTP/3 frame.
        NativeH3SessionError::TruncatedStream { .. } => H3_FRAME_ERROR,
        NativeH3SessionError::Protocol(
            H3Error::DuplicateSetting(_) | H3Error::InvalidSettingValue(_),
        ) => H3_SETTINGS_ERROR,
        NativeH3SessionError::Protocol(_) => H3_GENERAL_PROTOCOL_ERROR,
        NativeH3SessionError::Transport(_) | NativeH3SessionError::InvalidState(_) => {
            H3_INTERNAL_ERROR
        }
    }
}

/// Whether the peer ended this connection itself and reported no error. After
/// a stateless reset the peer had lost the connection.
fn peer_left_cleanly(connection: &QuicConnection) -> bool {
    connection.close_was_peer_initiated()
        && !connection.was_stateless_reset()
        && matches!(
            connection.inner().transport().close_code(),
            Some(0 | H3_NO_ERROR)
        )
}

/// Close a connection that the listener gives up, and tell the peer why. It
/// would otherwise wait for its idle timeout (br-asupersync-nbixp2 L1, L2).
/// The endpoint keeps the authenticated route, sends the protected close and
/// removes the route after the drain period. A route that cannot be closed
/// this way is removed at once, and the result is false.
fn close_connection(
    cx: &Cx,
    endpoint: &mut ManagedQuicEndpoint,
    id: ConnectionId,
    code: u64,
) -> bool {
    let closing = endpoint.request_authenticated_close(cx, id, code, true) == Ok(true);
    if !closing {
        let _ = endpoint.remove_connection(cx, id);
    }
    closing
}

fn streaming_chunk_bytes(queue_bytes: NonZeroUsize) -> usize {
    queue_bytes.get().min(MAX_STREAMING_REQUEST_CHUNK_BYTES)
}

/// Bidirectional stream credit for a peer that has `finished` request streams.
/// The peer may have the pending-request cap open at once, within the request
/// lifetime. A compliant client is then held back by flow control instead of
/// having requests past the cap refused (br-asupersync-nbixp2 M3).
fn request_stream_credit(config: &NativeH3ListenerConfig, finished: u64) -> u64 {
    let concurrent = u64::try_from(config.router.max_pending_requests)
        .unwrap_or(u64::MAX)
        .max(1);
    finished
        .saturating_add(concurrent)
        .min(config.max_requests_per_connection)
}

/// The request task creates this source with its actual admitted Cx. Until
/// publication, the session keeps this stream paused at HEADERS. Afterwards
/// the framed writer owns at most one pending DATA or trailer frame while its
/// queue is full, and its capacity waiter wakes the UDP callback directly.
struct RequestBodyWork {
    publication: Option<oneshot::Receiver<RequestBodyPublication>>,
    source: Option<RequestBodySource>,
    admission_error_code: Option<u64>,
    paused: bool,
    finished: bool,
    stopped: bool,
    clean_receive_stop: bool,
    /// The response completed while the body was unread, so `complete`
    /// stopped input and failed the body with `ParentCancelled`.
    stopped_by_response: bool,
}

impl RequestBodyWork {
    fn new(publication: oneshot::Receiver<RequestBodyPublication>) -> Self {
        Self {
            publication: Some(publication),
            source: None,
            admission_error_code: None,
            paused: true,
            finished: false,
            stopped: false,
            clean_receive_stop: false,
            stopped_by_response: false,
        }
    }

    fn fail(&mut self, error: IncomingBodyError) {
        self.publication.take();
        if let Some((_, writer)) = &mut self.source {
            writer.fail(error);
        }
        self.stopped = true;
    }

    /// Also observed at task completion, before cancellation drops publication.
    /// A fast checked-admission refusal must keep its internal-error code even
    /// when the task retires before the connection pump gets another turn.
    fn poll_publication(
        &mut self,
        task_cx: &mut TaskContext<'_>,
    ) -> Result<bool, IncomingBodyError> {
        if let Some(publication) = &mut self.publication {
            match publication.poll_recv_uninterruptible(task_cx) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(_)) => {
                    self.publication = None;
                    return Err(IncomingBodyError::SourceDisconnected);
                }
                Poll::Ready(Ok(Ok(source))) => {
                    self.publication = None;
                    self.source = Some(source);
                    return Ok(true);
                }
                Poll::Ready(Ok(Err(error))) => {
                    self.publication = None;
                    let error = match error {
                        IncomingBodyAdmissionError::Policy(error) => error,
                        IncomingBodyAdmissionError::Cancelled { kind } => {
                            IncomingBodyError::Cancelled { kind }
                        }
                        IncomingBodyAdmissionError::Runtime(_)
                        | IncomingBodyAdmissionError::RuntimeRequired => {
                            self.admission_error_code = Some(H3_INTERNAL_ERROR);
                            IncomingBodyError::SourceDisconnected
                        }
                    };
                    return Err(error);
                }
            }
        }
        Ok(false)
    }

    fn error_code(&self, error: &IncomingBodyError) -> u64 {
        self.admission_error_code
            .unwrap_or_else(|| request_body_error_code(error))
    }

    /// Returns whether publication or a previously blocked frame advanced.
    /// No socket event is required for either progress edge.
    fn poll(&mut self, task_cx: &mut TaskContext<'_>) -> Result<bool, IncomingBodyError> {
        if self.stopped {
            return Ok(false);
        }
        let mut progress = self.poll_publication(task_cx)?;
        if self.publication.is_some() {
            return Ok(progress);
        }
        let Some((request_cx, writer)) = &mut self.source else {
            return Err(IncomingBodyError::SourceDisconnected);
        };
        // Register even while the queue is empty, so a handler that rejects
        // the request without another peer packet still retires receive state.
        match writer.poll_consumer_dropped(task_cx) {
            Poll::Ready(Ok(())) => return Err(IncomingBodyError::ConsumerDropped),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => {}
        }
        if writer.has_pending_frame() {
            match writer.poll_send_frame(request_cx, task_cx, &mut None) {
                Poll::Pending => return Ok(progress),
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Ready(Ok(())) => progress = true,
            }
        }
        Ok(progress)
    }

    fn consumer_failure(&mut self, task_cx: &mut TaskContext<'_>) -> Option<IncomingBodyError> {
        let (_, writer) = self.source.as_mut()?;
        match writer.poll_consumer_dropped(task_cx) {
            Poll::Ready(Err(error)) => Some(error),
            Poll::Ready(Ok(())) | Poll::Pending => None,
        }
    }

    /// A consumer failure that fails the request. A descendant that still
    /// reads after the response completed observes the `ParentCancelled`
    /// stop that `complete` injected; that is the end of its input, not a
    /// failure of the finished request (br-asupersync-1u6l5r item 1).
    fn request_failure(&mut self, task_cx: &mut TaskContext<'_>) -> Option<IncomingBodyError> {
        let error = self
            .poll_publication(task_cx)
            .err()
            .or_else(|| self.consumer_failure(task_cx))?;
        let stopped_by_response = self.stopped_by_response
            && error
                == IncomingBodyError::Cancelled {
                    kind: CancelKind::ParentCancelled,
                };
        (!stopped_by_response).then_some(error)
    }

    fn ready_to_receive(&self) -> bool {
        !self.finished
            && !self.stopped
            && self
                .source
                .as_ref()
                .is_some_and(|(_, writer)| !writer.has_pending_frame())
    }

    fn send_data(
        &mut self,
        data: Bytes,
        task_cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), IncomingBodyError>> {
        let Some((request_cx, writer)) = &mut self.source else {
            return Poll::Ready(Err(IncomingBodyError::SourceDisconnected));
        };
        let mut frame = Some(Frame::Data(BytesCursor::new(data)));
        writer.poll_send_frame(request_cx, task_cx, &mut frame)
    }

    fn finish(&mut self) -> Result<(), IncomingBodyError> {
        let Some((request_cx, writer)) = &mut self.source else {
            return Err(IncomingBodyError::SourceDisconnected);
        };
        writer.finish(request_cx)?;
        self.finished = true;
        self.paused = false;
        Ok(())
    }

    fn send_trailers(
        &mut self,
        fields: Vec<(String, String)>,
        max_bytes: usize,
        task_cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), IncomingBodyError>> {
        let Some((request_cx, writer)) = &mut self.source else {
            return Poll::Ready(Err(IncomingBodyError::SourceDisconnected));
        };
        // The native session has already validated and decoded these fields.
        // Bound their retained size before allocating the handler-side map.
        // This is the same accounting used by the body queue's byte permits.
        let mut retained_bytes = 0_usize;
        for (name, value) in &fields {
            let next = name
                .len()
                .checked_add(value.len())
                .and_then(|bytes| bytes.checked_add(4))
                .and_then(|bytes| retained_bytes.checked_add(bytes));
            let Some(next) = next.filter(|bytes| *bytes <= max_bytes) else {
                return Poll::Ready(Err(IncomingBodyError::TrailersTooLarge));
            };
            retained_bytes = next;
        }
        let mut trailers = HeaderMap::with_capacity(fields.len());
        for (name, value) in fields {
            trailers.append(
                HeaderName::from_string(&name),
                HeaderValue::from_bytes(value.as_bytes()),
            );
        }
        let mut frame = Some(Frame::Trailers(trailers));
        writer.poll_send_frame(request_cx, task_cx, &mut frame)
    }
}

struct RequestWork {
    token: NativeH3RouterDispatchToken,
    opening: Option<ChildRegionOpening>,
    region: Option<ChildRegion>,
    dispatch: Option<NativeH3RouterDispatch>,
    body: Option<RequestBodyWork>,
    body_publisher: Option<oneshot::Sender<RequestBodyPublication>>,
    response_budget: Arc<ResponseBudget>,
    task: Option<TaskHandle<ServerHopOutcome<bool>>>,
    reply: Option<oneshot::Receiver<RequestReply>>,
    command: Option<oneshot::Sender<Option<NativeH3RouterProducer>>>,
    completion: Option<oneshot::Sender<()>>,
    buffered: Option<BufferedResponse>,
    close: Option<RegionClose>,
    deadline: Option<ServerRequestDeadline>,
    terminal: Option<bool>,
    cancellation_reason: Option<CancelReason>,
    task_completed: bool,
    response_started: bool,
    reset_applied: bool,
    input_error_code: Option<u64>,
}

impl RequestWork {
    fn new(
        cx: &Cx,
        dispatch: NativeH3RouterDispatch,
        config: &NativeH3ListenerConfig,
        assembly_deadline: Option<Time>,
        response_budget: Arc<ResponseBudget>,
    ) -> Self {
        let mut budget = cx
            .budget()
            .tightened_by_timeout(cx.now(), config.request_timeout);
        if let Some(deadline) = assembly_deadline {
            budget = budget.meet(Budget::new().with_deadline(deadline));
        }
        let (body_publisher, body) = if config.streaming_request_body_buffer_bytes.is_some() {
            let (sender, receiver) = oneshot::channel();
            (Some(sender), Some(RequestBodyWork::new(receiver)))
        } else {
            (None, None)
        };
        Self {
            token: dispatch.cancellation_token(),
            opening: Some(cx.open_child_region(ChildRegionSpec::inherit().with_budget(budget))),
            region: None,
            dispatch: Some(dispatch),
            body,
            body_publisher,
            response_budget,
            task: None,
            reply: None,
            command: None,
            completion: None,
            buffered: None,
            close: None,
            deadline: cx
                .timer_driver()
                .zip(budget.deadline)
                .map(|(timer, deadline)| ServerRequestDeadline::new(timer, deadline)),
            terminal: None,
            cancellation_reason: None,
            task_completed: false,
            response_started: false,
            reset_applied: false,
            input_error_code: None,
        }
    }

    fn cancel(&mut self, cx: &Cx, grace: Duration) {
        self.cancel_for(cx, grace, CancelKind::ParentCancelled);
    }

    fn cancel_for(&mut self, cx: &Cx, grace: Duration, kind: CancelKind) {
        if self.terminal.is_some() {
            return;
        }
        self.terminal = Some(false);
        self.dispatch.take();
        // Closing the publication receiver also drops any already-published
        // budgeted body. The task handle independently retains cleanup
        // ownership, so response memory need not wait for a region finalizer.
        self.reply.take();
        self.body_publisher.take();
        if let Some(body) = &mut self.body {
            body.fail(IncomingBodyError::Cancelled { kind });
        }
        self.command.take();
        self.completion.take();
        self.buffered.take();
        let reason = CancelReason::with_origin(kind, cx.region_id(), cx.now());
        self.cancellation_reason = Some(reason.clone());
        if let Some(task) = &self.task {
            task.abort_with_reason(reason.clone());
        }
        if let Some(region) = &self.region {
            let _ = region.cancel_with_budget(reason, shutdown_budget(cx, grace));
        }
    }

    fn poll_deadline(&mut self, cx: &Cx, grace: Duration, task_cx: &mut TaskContext<'_>) -> bool {
        if !self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll(task_cx).is_ready())
        {
            return false;
        }
        self.deadline = None;
        // This independent owner timer survives handler/producer completion
        // and registers even while child-region admission is still pending.
        // A region already closing has its separate bounded cleanup budget.
        if self.terminal.is_none() || !self.task_completed {
            self.terminal = None;
            self.cancel_for(cx, grace, CancelKind::Deadline);
        }
        true
    }

    fn complete(
        &mut self,
        cx: &Cx,
        connection: &mut QuicConnection,
        stream_id: StreamId,
    ) -> Result<(), NativeH3SessionError> {
        if self.terminal.is_none() {
            if let Some(body) = &mut self.body
                && !body.finished
                && !body.stopped
            {
                // The response can finish while a descendant still owns an
                // unread body. Stop network input immediately; the existing
                // request-region close below joins that descendant and keeps
                // its final body-failure observer alive through cleanup.
                body.fail(IncomingBodyError::Cancelled {
                    kind: CancelKind::ParentCancelled,
                });
                connection.stop_stream_receiving(cx, stream_id, H3_NO_ERROR)?;
                body.clean_receive_stop = true;
                body.stopped_by_response = true;
            }
            self.terminal = Some(true);
            if let Some(command) = self.command.take() {
                let _ = command.send_blocking(None);
            }
            if let Some(completion) = self.completion.take() {
                let _ = completion.send_blocking(());
            }
        }
        Ok(())
    }

    fn record_input_failure(&mut self, task_cx: &mut TaskContext<'_>) -> bool {
        let Some(body) = &mut self.body else {
            return false;
        };
        let Some(error) = body.request_failure(task_cx) else {
            return false;
        };
        self.input_error_code = Some(body.error_code(&error));
        body.fail(error);
        true
    }

    /// Drive only runtime ownership. Application code executes in the spawned
    /// body task; the UDP callback never polls a handler or producer directly.
    fn poll_owner(
        &mut self,
        cx: &Cx,
        config: &NativeH3ListenerConfig,
        task_cx: &mut TaskContext<'_>,
    ) -> Poll<Result<bool, NativeH3ListenerError>> {
        // A consumer can reject a queued frame after wire FIN, for example
        // after middleware tightens the body policy. Preserve that failure
        // even if its handler catches the error and returns a response in the
        // same driver turn. The observer lives through task/region completion.
        if self.terminal != Some(false) && self.record_input_failure(task_cx) {
            self.terminal = None;
            self.cancel(cx, config.request_drain_timeout);
        }
        self.poll_deadline(cx, config.request_drain_timeout, task_cx);
        if let Some(opening) = &mut self.opening {
            match Pin::new(opening).poll(task_cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    self.opening = None;
                    self.dispatch.take();
                    self.terminal = Some(false);
                    self.task_completed = true;
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Ok(region)) => {
                    self.opening = None;
                    self.region = Some(region);
                    // The new publication receiver is polled on the next
                    // driver turn, even if the handler publishes immediately.
                    task_cx.waker().wake_by_ref();
                    if self.terminal.is_none() {
                        let dispatch = self.dispatch.take().expect("opening request owns dispatch");
                        let body_publisher = self.body_publisher.take();
                        let body_queue_bytes = config.streaming_request_body_buffer_bytes;
                        let response_budget = Arc::clone(&self.response_budget);
                        let response_limit = config.max_buffered_response_bytes;
                        let (reply_tx, reply_rx) = oneshot::channel();
                        let (command_tx, mut command_rx) = oneshot::channel();
                        let (completion_tx, mut completion_rx) = oneshot::channel();
                        let connection_cx = cx.clone();
                        let grace = config.request_drain_timeout;
                        let spawned = self
                            .region
                            .as_ref()
                            .expect("region just admitted")
                            .cx()
                            .spawn(move |request_cx| async move {
                                let hop = ServerRequestRegion::from_body_cx(
                                    "h3",
                                    request_cx.clone(),
                                    request_cx.now(),
                                );
                                let work = async {
                                    let (body, guard) = if let Some(body_publisher) = body_publisher
                                    {
                                        let queue_bytes = body_queue_bytes
                                            .expect("streaming request has a queue budget")
                                            .get();
                                        let (writer, body, guard) = match
                                            IncomingRequestBody::framed_channel_with_limits_checked(
                                                &request_cx,
                                                dispatch.declared_content_length(),
                                                STREAMING_REQUEST_FRAME_CAPACITY,
                                                queue_bytes,
                                                dispatch.max_request_body_size(),
                                            )
                                        {
                                            Ok(admitted) => admitted,
                                            Err(error) => {
                                                let _ = body_publisher.send_blocking(Err(error));
                                                return false;
                                            }
                                        };
                                        let writer = writer.max_trailers_size(
                                            queue_bytes.min(MAX_STREAMING_REQUEST_CHUNK_BYTES),
                                        );
                                        if body_publisher
                                            .send_blocking(Ok((request_cx.clone(), writer)))
                                            .is_err()
                                        {
                                            return false;
                                        }
                                        (Some(body), Some(guard))
                                    } else {
                                        (None, None)
                                    };
                                    let response = async {
                                        let prepared = if let Some(body) = body {
                                            dispatch.run_produced_streaming(&request_cx, body).await
                                        } else {
                                            dispatch.run_produced(&request_cx).await
                                        };
                                        let reply = match prepared {
                                            NativeH3RouterProducedDispatch::Buffered(prepared) => {
                                                let Ok((_, head, body)) = prepared.response else {
                                                    return false;
                                                };
                                                let Some(body) = response_budget
                                                    .try_retain(body, response_limit)
                                                else {
                                                    return false;
                                                };
                                                RequestReply::Buffered { head, body }
                                            }
                                            NativeH3RouterProducedDispatch::Produced(prepared) => {
                                                RequestReply::Produced {
                                                    cx: request_cx.clone(),
                                                    prepared,
                                                }
                                            }
                                        };
                                        if reply_tx.send_blocking(reply).is_ok() {
                                            match command_rx.recv(&request_cx).await {
                                                Ok(Some(producer)) => producer.await,
                                                Ok(None) => {}
                                                Err(_) => return false,
                                            }
                                            // A producer can finish while final
                                            // DATA/trailers remain flow-blocked.
                                            // Retain the task and its absolute
                                            // deadline until transport drain.
                                            return completion_rx.recv(&request_cx).await.is_ok();
                                        }
                                        false
                                    };
                                    if let Some(guard) = guard {
                                        // The callback owns the writer, but its
                                        // credit stays with this live request
                                        // task through handler, producer and
                                        // response drain, including unwinding.
                                        guard.run(response).await
                                    } else {
                                        response.await
                                    }
                                };
                                hop.run_with_protocol_drain(
                                    RequestBudgetSource::ServerConfig,
                                    Some(connection_cx),
                                    grace,
                                    work,
                                )
                                .await
                            });
                        match spawned {
                            Ok(task) => {
                                self.task = Some(task);
                                self.reply = Some(reply_rx);
                                self.command = Some(command_tx);
                                self.completion = Some(completion_tx);
                            }
                            Err(_) => {
                                self.terminal = Some(false);
                                self.task_completed = true;
                            }
                        }
                    } else {
                        self.task_completed = true;
                    }
                }
            }
        }
        if let Some(task) = &mut self.task
            && let Poll::Ready(result) = task.poll_join(task_cx)
        {
            self.task = None;
            self.task_completed = true;
            // A worker may have published a checked-admission refusal and
            // retired during this same owner poll. Observe it before cancel
            // drops the publication receiver and applies a generic reset.
            let input_failed = self.record_input_failure(task_cx);
            if input_failed
                || !matches!(result, Ok(ServerHopOutcome::Ok(true)))
                || !self.response_started
                || self.terminal != Some(true)
            {
                // Queuing FIN does not certify successful task completion.
                // A failed body task still changes the eventual close receipt.
                self.terminal = None;
                self.cancel(cx, config.request_drain_timeout);
            }
        }
        if self.terminal.is_some() && self.task_completed && self.close.is_none() {
            if let Some(region) = self.region.take() {
                // Region exit also bounds spawned descendants and finalizers;
                // do not silently treat an exhausted cleanup as success.
                if let Err(error) = region.cancel_with_budget(
                    cancel_reason(cx),
                    shutdown_budget(cx, config.request_drain_timeout),
                ) {
                    return Poll::Ready(Err(NativeH3ListenerError::Ownership(error)));
                }
                self.close = Some(Box::pin(async move {
                    let outcome = region.close_with_outcome().await?;
                    Ok(outcome
                        .cleanup_outcome
                        .is_none_or(|outcome| matches!(outcome, Outcome::Ok(()))))
                }));
            } else {
                return Poll::Ready(Ok(true));
            }
        }
        if let Some(close) = &mut self.close {
            match close.as_mut().poll(task_cx) {
                Poll::Ready(Ok(true)) => {
                    if self.record_input_failure(task_cx) {
                        self.terminal = Some(false);
                    }
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(NativeH3ListenerError::CleanupFailed));
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(NativeH3ListenerError::Ownership(error)));
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }
}

fn cancel_reason(cx: &Cx) -> CancelReason {
    CancelReason::with_origin(CancelKind::ParentCancelled, cx.region_id(), cx.now())
}

fn trace_request_cleanup_failure(cx: &Cx, connection_id: ConnectionId, stream_id: StreamId) {
    let connection = format!("{connection_id:?}");
    let stream = stream_id.0.to_string();
    cx.trace_with_fields(
        "http3.request_cleanup_failed",
        &[
            ("connection_id", connection.as_str()),
            ("stream_id", stream.as_str()),
            ("region_closed", "true"),
            ("scope", "request"),
        ],
    );
}

fn shutdown_budget(cx: &Cx, grace: Duration) -> Budget {
    // The cleanup ceiling is independent of an already expired request budget.
    Budget::new().with_timeout(cx.now(), grace)
}

fn retire_request_input(
    cx: &Cx,
    bridge: &mut NativeH3Router,
    connection: &mut QuicConnection,
    stream_id: StreamId,
    request: &mut RequestWork,
    config: &NativeH3ListenerConfig,
    error: IncomingBodyError,
) -> Result<(), NativeH3SessionError> {
    let consumer_dropped = error == IncomingBodyError::ConsumerDropped;
    let error_code = request.body.as_ref().map_or_else(
        || request_body_error_code(&error),
        |body| body.error_code(&error),
    );
    if let Some(body) = &mut request.body {
        let need_receive_stop = !body.finished && !body.stopped;
        body.fail(error);
        if consumer_dropped && need_receive_stop {
            // A handler may legitimately reject a request from its HEADERS
            // or a body prefix. Abandon input without resetting the response
            // half that carries that rejection.
            connection.stop_stream_receiving(cx, stream_id, H3_NO_ERROR)?;
            body.clean_receive_stop = true;
        }
    }
    if !consumer_dropped {
        // Publish the exact body failure before owner cancellation. The body
        // observer and eventual request receipt must not turn a length/policy
        // failure into a successful response merely because it was caught.
        request.cancel(cx, config.request_drain_timeout);
        request.input_error_code = Some(error_code);
        bridge.cancel_streaming_dispatch_with_error(cx, connection, &request.token, error_code)?;
        request.reset_applied = true;
    }
    Ok(())
}

fn request_body_error_code(error: &IncomingBodyError) -> u64 {
    match error {
        IncomingBodyError::BadContentLength
        | IncomingBodyError::BadHeader
        | IncomingBodyError::InvalidHeaderName
        | IncomingBodyError::InvalidHeaderValue => H3_MESSAGE_ERROR,
        _ => H3_REQUEST_CANCELLED,
    }
}

struct BufferedResponse {
    writer: NativeH3ResponseWriter,
    body: RetainedResponseBody,
    offset: usize,
}

impl BufferedResponse {
    fn poll(
        &mut self,
        cx: &Cx,
        connection: &mut QuicConnection,
        task_cx: &mut TaskContext<'_>,
    ) -> Poll<Result<bool, NativeH3SessionError>> {
        if self.writer.has_pending_write() {
            return self
                .writer
                .poll_flush_one(cx, connection, task_cx)
                .map(|result| result.map(|_| false));
        }
        if self.writer.is_finished() {
            return connection
                .poll_stream_queue_drained(cx, self.writer.stream_id(), task_cx)
                .map(|result| {
                    result
                        .map(|()| true)
                        .map_err(NativeH3SessionError::Transport)
                });
        }
        if self.offset == self.body.bytes.len() {
            self.writer.finish()?;
            return Poll::Ready(Ok(false));
        }
        let capacity =
            match connection.poll_stream_write_ready(cx, self.writer.stream_id(), 3, task_cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Ready(Ok(capacity)) => capacity,
            };
        // Fit DATA framing as well as payload under both flow-control scopes.
        // Small windows must not wait for a fixed-size chunk they cannot grant.
        let upper = (self.body.bytes.len() - self.offset)
            .min(self.writer.max_frame_payload_size())
            .min(16 * 1024);
        let mut low = 0;
        let mut high = upper;
        while low < high {
            let middle = low + (high - low).div_ceil(2);
            if h3_data_frame_wire_len(middle)? <= capacity {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        if low == 0 {
            return Poll::Ready(Err(NativeH3SessionError::InvalidState(
                "HTTP/3 response DATA frame has no payload capacity",
            )));
        }
        self.writer
            .queue_data(self.body.bytes.slice(self.offset..self.offset + low))?;
        self.offset += low;
        Poll::Ready(Ok(false))
    }
}

struct ListenerConnection {
    id: ConnectionId,
    session: NativeH3Session,
    bridge: NativeH3Router,
    response_budget: Arc<ResponseBudget>,
    control: StreamId,
    requests: BTreeMap<StreamId, RequestWork>,
    // Declared after the bridge and owned requests: on connection drop their
    // retained data is dropped before reservation credit becomes reusable.
    body_reservations: RequestBodyReservations,
    seen_requests: BTreeSet<StreamId>,
    // The seen requests whose stream the QUIC connection still has to keep.
    kept_requests: BTreeSet<StreamId>,
    assembly: BTreeMap<StreamId, (Time, ServerRequestDeadline)>,
    initial_receive_window: u64,
    retiring: bool,
    retirement_forced: bool,
    retirement_deadline: Option<ServerRequestDeadline>,
    application_idle_deadline: Option<ServerRequestDeadline>,
    idle_retirement: bool,
    next_request: u64,
    live: bool,
    goaway_sent: bool,
    drained: bool,
}

struct ListenerState {
    router: Arc<Router>,
    response_budget: Arc<ResponseBudget>,
    request_body_budget: Option<Arc<RequestBodyBudget>>,
    config: NativeH3ListenerConfig,
    max_peer_uni_streams: u64,
    connections: Vec<ListenerConnection>,
    report: NativeH3ListenerReport,
    draining: bool,
    deadline: Option<ServerRequestDeadline>,
    failure: Option<NativeH3ListenerError>,
}

impl ListenerState {
    fn new(router: Arc<Router>, config: NativeH3ListenerConfig, max_peer_uni_streams: u64) -> Self {
        Self {
            router,
            response_budget: Arc::new(ResponseBudget::new(
                config.max_total_buffered_response_bytes,
            )),
            request_body_budget: config
                .max_total_request_body_reservation_bytes
                .map(|limit| Arc::new(RequestBodyBudget::new(limit))),
            config,
            max_peer_uni_streams,
            connections: Vec::new(),
            report: NativeH3ListenerReport::default(),
            draining: false,
            deadline: None,
            failure: None,
        }
    }

    fn start_draining(&mut self, cx: &Cx, endpoint: &mut ManagedQuicEndpoint) {
        endpoint.stop_authenticated_accepts();
        self.draining = true;
        self.deadline = cx
            .timer_driver()
            .map(|timer| ServerRequestDeadline::new(timer, cx.now() + self.config.drain_timeout));
    }

    fn cancel_all(&mut self, cx: &Cx) {
        for connection in &mut self.connections {
            for request in connection.requests.values_mut() {
                request.cancel(cx, self.config.request_drain_timeout);
            }
        }
    }

    fn reap_request(&mut self, success: bool, cleanup_failed: bool) {
        if success {
            self.report.completed_requests = self.report.completed_requests.saturating_add(1);
        } else {
            self.report.cancelled_requests = self.report.cancelled_requests.saturating_add(1);
        }
        if cleanup_failed {
            self.report.failed_request_cleanups =
                self.report.failed_request_cleanups.saturating_add(1);
        }
    }

    fn poll_cleanup(&mut self, cx: &Cx, task_cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut completed = Vec::new();
        for connection in &mut self.connections {
            connection.requests.retain(|stream_id, request| {
                match request.poll_owner(cx, &self.config, task_cx) {
                    Poll::Ready(result) => {
                        let success = request.terminal == Some(true) && result.is_ok();
                        let cleanup_failed =
                            matches!(&result, Err(NativeH3ListenerError::CleanupFailed));
                        if request.body.is_some() {
                            connection
                                .bridge
                                .release_streaming_dispatch_after_close(*stream_id);
                        }
                        if cleanup_failed {
                            trace_request_cleanup_failure(cx, connection.id, *stream_id);
                        } else if let Err(error) = result {
                            self.failure.get_or_insert(error);
                        }
                        completed.push((success, cleanup_failed));
                        false
                    }
                    Poll::Pending => true,
                }
            });
        }
        for (success, cleanup_failed) in completed {
            self.reap_request(success, cleanup_failed);
        }
        if self
            .connections
            .iter()
            .all(|connection| connection.requests.is_empty())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn poll(
        &mut self,
        cx: &Cx,
        endpoint: &mut ManagedQuicEndpoint,
        task_cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), ManagedEndpointError>> {
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll(task_cx).is_ready())
        {
            self.report.drain_timed_out = true;
            self.cancel_all(cx);
            return Poll::Ready(Ok(()));
        }
        let mut progress = false;
        let mut retired_connection = false;
        // Receipt capacity is itself bounded by managed admission. Taking a
        // failed receipt releases only that peer's admission slot.
        while let Some((id, admitted)) = endpoint.take_authenticated_accept_result_with_id() {
            progress = true;
            if admitted.is_err() {
                if !self.draining {
                    self.report.failed_connections =
                        self.report.failed_connections.saturating_add(1);
                }
                continue;
            }
            if self.draining || self.connections.len() >= self.config.endpoint.max_connections {
                // The requests of a peer that has left keep its place until
                // their regions close, longer than the endpoint keeps the route.
                retired_connection |= close_connection(cx, endpoint, id, H3_NO_ERROR);
                continue;
            }
            let mut session = NativeH3Session::with_config(self.config.session_config());
            let initialized = endpoint.with_connection_mut(cx, id, |connection| {
                if let Some(capacity) = self.config.qpack_encoder_table_capacity {
                    session.enable_dynamic_qpack_encoder(capacity)?;
                }
                if let Some(queue_bytes) = self.config.streaming_request_body_buffer_bytes {
                    session.enable_streaming_receive(
                        NonZeroUsize::new(streaming_chunk_bytes(queue_bytes))
                            .expect("streaming request chunk is nonzero"),
                    )?;
                }
                // The transport enforces the stream credit bind advertised, so
                // MAX_STREAMS can grow it from there (br-asupersync-nbixp2 M3).
                let (_, remote_uni) = connection.inner().streams().remote_stream_limits();
                connection
                    .inner_mut()
                    .set_remote_stream_limits(request_stream_credit(&self.config, 0), remote_uni);
                session
                    .initialize(cx, connection, self.config.local_h3_settings())
                    .map(|control| {
                        (
                            control,
                            connection.inner().streams().connection_recv_limit(),
                        )
                    })
            });
            match initialized {
                Ok(Ok((control, initial_receive_window))) => {
                    self.report.accepted_connections =
                        self.report.accepted_connections.saturating_add(1);
                    self.connections.push(ListenerConnection {
                        id,
                        session,
                        bridge: NativeH3Router::with_shared_config(
                            Arc::clone(&self.router),
                            self.config.router,
                        ),
                        response_budget: self
                            .response_budget
                            .for_connection(self.config.max_buffered_response_bytes_per_connection),
                        control,
                        requests: BTreeMap::new(),
                        body_reservations: RequestBodyReservations::new(
                            self.request_body_budget.clone(),
                        ),
                        seen_requests: BTreeSet::new(),
                        kept_requests: BTreeSet::new(),
                        assembly: BTreeMap::new(),
                        initial_receive_window,
                        retiring: false,
                        retirement_forced: false,
                        retirement_deadline: None,
                        application_idle_deadline: None,
                        idle_retirement: false,
                        next_request: 0,
                        live: true,
                        goaway_sent: false,
                        drained: false,
                    });
                }
                failed => {
                    self.report.failed_connections =
                        self.report.failed_connections.saturating_add(1);
                    let code = match failed {
                        Ok(Err(error)) => h3_connection_error_code(&error),
                        _ => H3_INTERNAL_ERROR,
                    };
                    retired_connection |= close_connection(cx, endpoint, id, code);
                }
            }
        }
        let mut active = self
            .connections
            .iter()
            .map(|connection| connection.requests.len())
            .sum::<usize>();
        // Rotate admission priority as well as giving every peer I/O turns.
        // Otherwise the first connected peer can repeatedly consume a scarce
        // global request slot before later peers are visited.
        if self.connections.len() > 1 {
            self.connections.rotate_left(1);
        }
        let mut completed = Vec::new();
        for connection in &mut self.connections {
            for request in connection.requests.values_mut() {
                progress |= request.poll_deadline(cx, self.config.request_drain_timeout, task_cx);
            }
            if connection.live {
                let result = endpoint.with_connection_mut(cx, connection.id, |transport| {
                    connection
                        .poll(
                            cx,
                            transport,
                            &self.config,
                            self.max_peer_uni_streams,
                            self.draining,
                            &mut active,
                            &mut self.report,
                            task_cx,
                        )
                        .map_err(|error| {
                            (
                                h3_connection_error_code(&error),
                                peer_left_cleanly(transport),
                            )
                        })
                });
                let ended = match result {
                    Ok(Ok(made_progress)) => {
                        progress |= made_progress;
                        None
                    }
                    Ok(Err(ended)) => Some(ended),
                    // The endpoint has dropped the route: the peer was silent
                    // for the QUIC idle timeout. Nobody waits for an answer
                    // unless a request is open.
                    Err(ManagedEndpointError::ConnectionRouter(
                        ConnectionRouterError::ConnectionNotFound(_),
                    )) => Some((
                        H3_INTERNAL_ERROR,
                        connection.requests.is_empty() && connection.assembly.is_empty(),
                    )),
                    Err(_) => Some((H3_INTERNAL_ERROR, false)),
                };
                if let Some((code, peer_left)) = ended {
                    connection.live = false;
                    connection.assembly.clear();
                    connection.retirement_deadline = None;
                    connection.application_idle_deadline = None;
                    if !peer_left && !connection.idle_retirement {
                        self.report.failed_connections =
                            self.report.failed_connections.saturating_add(1);
                    }
                    // Owned request regions drain here in the meantime.
                    retired_connection |= close_connection(cx, endpoint, connection.id, code);
                    for request in connection.requests.values_mut() {
                        if let Some(body) = &mut request.body {
                            body.fail(IncomingBodyError::ClientAborted);
                        }
                        request.cancel(cx, self.config.request_drain_timeout);
                    }
                    progress = true;
                }
            }
            connection.requests.retain(|stream_id, request| {
                match request.poll_owner(cx, &self.config, task_cx) {
                    Poll::Pending => true,
                    Poll::Ready(result) => {
                        let success = request.terminal == Some(true) && result.is_ok();
                        let cleanup_failed =
                            matches!(&result, Err(NativeH3ListenerError::CleanupFailed));
                        if cleanup_failed {
                            // close_with_outcome supplied an actual quiescence
                            // receipt. A failed finalizer belongs to this
                            // request, not to unrelated regions or peers. The
                            // response may have queued FIN before finalization;
                            // reset its send half directly even if the Router
                            // already released the completed dispatch token.
                            trace_request_cleanup_failure(cx, connection.id, *stream_id);
                            connection.bridge.reset_during_dispatch.remove(stream_id);
                            connection.bridge.release_in_flight(*stream_id);
                            if connection.live {
                                let _ = endpoint.with_connection_mut(cx, connection.id, |transport| {
                                    if transport
                                        .inner()
                                        .streams()
                                        .stream(*stream_id)
                                        .is_ok_and(|stream| stream.send_reset.is_none())
                                    {
                                        transport.reset_stream(cx, *stream_id, H3_INTERNAL_ERROR)?;
                                    }
                                    Ok::<(), crate::net::quic_native::NativeQuicConnectionError>(())
                                });
                            }
                            request.reset_applied = true;
                        }
                        if !success && !request.reset_applied && connection.live {
                            let _ = endpoint.with_connection_mut(cx, connection.id, |transport| {
                                if let Some(error_code) = request.input_error_code {
                                    connection.bridge.cancel_streaming_dispatch_with_error(
                                        cx,
                                        transport,
                                        &request.token,
                                        error_code,
                                    )
                                } else {
                                    connection
                                        .bridge
                                        .cancel_dispatch_with_optional_reason(
                                            cx,
                                            &mut connection.session,
                                            transport,
                                            &request.token,
                                            request.cancellation_reason.clone(),
                                        )
                                        .map(|_| ())
                                }
                            });
                            request.reset_applied = true;
                        }
                        if request.body.is_some() {
                            connection
                                .bridge
                                .release_streaming_dispatch_after_close(*stream_id);
                        }
                        if !cleanup_failed && let Err(error) = result {
                            self.failure.get_or_insert(error);
                        }
                        completed.push((success, cleanup_failed));
                        progress = true;
                        false
                    }
                }
            });
            if connection.live {
                // Reap only after the owner-reap pass, never at request FIN or
                // response publication. A failed connection can still retain
                // pending bridge bodies, so it keeps all reservations until
                // the complete connection is dropped after owned cleanup.
                connection.body_reservations.retain(|id| {
                    connection.assembly.contains_key(id) || connection.requests.contains_key(id)
                });
            }
            // Requests keep their connection alive until the complete region
            // close receipt, including descendants and finalizers. Check
            // idleness after ingress and ownership retirement so newly
            // observed request work wins over an idle deadline in this poll.
            if connection.poll_application_idle(cx, &self.config, self.draining, task_cx) {
                self.report.idle_connection_timeouts =
                    self.report.idle_connection_timeouts.saturating_add(1);
                progress = true;
            }
            if connection.live
                && connection.retiring
                && connection.requests.is_empty()
                && connection.assembly.is_empty()
                && (connection.drained || connection.retirement_forced)
            {
                match endpoint.request_authenticated_close(
                    cx,
                    connection.id,
                    0x100,
                    connection.retirement_forced,
                ) {
                    Ok(true) => {
                        // The endpoint retains the authenticated route and
                        // protected H3_NO_ERROR close through its drain period.
                        connection.live = false;
                        connection.retirement_deadline = None;
                        connection.application_idle_deadline = None;
                        retired_connection = true;
                        progress = true;
                    }
                    Ok(false) => {}
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
        }
        for (success, cleanup_failed) in completed {
            self.reap_request(success, cleanup_failed);
        }
        self.connections
            .retain(|connection| connection.live || !connection.requests.is_empty());
        if self.failure.is_some() {
            return Poll::Ready(Ok(()));
        }
        if self.draining
            && !retired_connection
            && self.connections.iter().all(|connection| {
                connection.requests.is_empty() && (!connection.live || connection.drained)
            })
            && endpoint.pending_datagram_count() == 0
        {
            return Poll::Ready(Ok(()));
        }
        if progress {
            task_cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl ListenerConnection {
    fn poll_application_idle(
        &mut self,
        cx: &Cx,
        config: &NativeH3ListenerConfig,
        draining: bool,
        task_cx: &mut TaskContext<'_>,
    ) -> bool {
        let Some(timeout) = config.application_idle_timeout else {
            return false;
        };
        if !self.live
            || draining
            || self.retiring
            || !self.requests.is_empty()
            || !self.assembly.is_empty()
        {
            self.application_idle_deadline = None;
            return false;
        }
        if self.application_idle_deadline.is_none() {
            self.application_idle_deadline = cx
                .timer_driver()
                .map(|timer| ServerRequestDeadline::new(timer, cx.now() + timeout));
        }
        if !self
            .application_idle_deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll(task_cx).is_ready())
        {
            return false;
        }
        self.application_idle_deadline = None;
        self.idle_retirement = true;
        self.retiring = true;
        self.retirement_deadline = cx.timer_driver().map(|timer| {
            ServerRequestDeadline::new(timer, cx.now() + config.request_drain_timeout)
        });
        true
    }

    fn poll_request_inputs(
        &mut self,
        cx: &Cx,
        connection: &mut QuicConnection,
        config: &NativeH3ListenerConfig,
        task_cx: &mut TaskContext<'_>,
    ) -> Result<bool, NativeH3SessionError> {
        let mut progress = false;
        for (stream_id, request) in &mut self.requests {
            if request.terminal.is_some() {
                continue;
            }
            let Some(body) = &mut request.body else {
                continue;
            };
            match body.poll(task_cx) {
                Ok(made_progress) => {
                    progress |= made_progress;
                    if body.paused && body.ready_to_receive() {
                        self.session.resume_request_stream(*stream_id)?;
                        body.paused = false;
                        progress = true;
                    }
                }
                Err(error) => {
                    retire_request_input(
                        cx,
                        &mut self.bridge,
                        connection,
                        *stream_id,
                        request,
                        config,
                        error,
                    )?;
                    // Local receive-stop notifications bypass the session
                    // pause. Also rearm its consumer so buffered readiness is
                    // retired without waiting for another network packet.
                    self.session.resume_request_stream(*stream_id)?;
                    progress = true;
                }
            }
        }
        Ok(progress)
    }

    fn observe_streams(
        &mut self,
        cx: &Cx,
        connection: &mut QuicConnection,
        config: &NativeH3ListenerConfig,
        max_peer_uni_streams: u64,
        draining: bool,
        report: &mut NativeH3ListenerReport,
    ) -> Result<bool, NativeH3SessionError> {
        let mut progress = false;
        let mut lifetime_exhausted = false;
        let reservation_bytes =
            config
                .request_body_reservation_bytes()
                .ok_or(NativeH3SessionError::InvalidState(
                    "HTTP/3 request body reservation overflow",
                ))?;
        // Both loops are bounded by the authenticated local transport
        // parameters. Observe raw streams before decoding HEADERS, so a
        // partial frame cannot avoid the request assembly deadline.
        for index in 0..config.max_requests_per_connection {
            let id = StreamId(index * 4);
            let Ok(stream) = connection.inner().streams().stream(id) else {
                continue;
            };
            if self.seen_requests.contains(&id) {
                continue;
            }
            let terminal =
                stream.recv_reset.is_some() || stream.receive_stopped_error_code.is_some();
            self.seen_requests.insert(id);
            self.kept_requests.insert(id);
            self.next_request = self.next_request.max(id.0 + 4);
            lifetime_exhausted |= index + 1 == config.max_requests_per_connection;
            if terminal {
                continue;
            }
            if draining
                || self.retiring
                || self.assembly.len() >= config.router.max_pending_requests
            {
                let reason = if draining {
                    NativeH3RouterRefusal::Draining
                } else if self.retiring {
                    NativeH3RouterRefusal::ConnectionRetiring
                } else {
                    NativeH3RouterRefusal::TooManyPendingRequests {
                        limit: config.router.max_pending_requests,
                    }
                };
                self.bridge
                    .refuse_request(cx, &mut self.session, connection, id, reason, true)?;
                report.refused_requests = report.refused_requests.saturating_add(1);
            } else {
                if !self.body_reservations.admit(id, reservation_bytes) {
                    let limit = self
                        .body_reservations
                        .budget
                        .as_ref()
                        .expect("only a configured request body budget can refuse")
                        .limit;
                    // The connection could not obtain its request allocation
                    // from the listener pool. Preserve the established wire
                    // body-budget refusal and distinguish the enclosing scope
                    // in both the trace and the final listener report.
                    self.bridge.refuse_request(
                        cx,
                        &mut self.session,
                        connection,
                        id,
                        NativeH3RouterRefusal::ConnectionBodyBudgetExhausted { limit },
                        true,
                    )?;
                    report.refused_requests = report.refused_requests.saturating_add(1);
                    let stream = id.0.to_string();
                    let bytes = reservation_bytes.to_string();
                    cx.trace_with_fields(
                        "http3.request_body_budget_refused",
                        &[
                            ("scope", "listener"),
                            ("stream_id", stream.as_str()),
                            ("reservation_bytes", bytes.as_str()),
                        ],
                    );
                    progress = true;
                    continue;
                }
                self.application_idle_deadline = None;
                connection.configure_stream_receive_window(cx, id, config.receive_window_bytes)?;
                let budget = cx
                    .budget()
                    .tightened_by_timeout(cx.now(), config.request_timeout);
                if let Some((timer, deadline)) = cx.timer_driver().zip(budget.deadline) {
                    self.assembly
                        .insert(id, (deadline, ServerRequestDeadline::new(timer, deadline)));
                }
            }
            progress = true;
        }
        for index in 0..max_peer_uni_streams {
            let id = StreamId(index * 4 + 2);
            if connection
                .inner()
                .stream_recv_window_bytes(id)
                .is_ok_and(|window| window.is_none())
            {
                connection.configure_stream_receive_window(cx, id, config.receive_window_bytes)?;
                progress = true;
            }
        }
        if lifetime_exhausted && !self.retiring {
            self.retiring = true;
            self.retirement_deadline = cx.timer_driver().map(|timer| {
                ServerRequestDeadline::new(
                    timer,
                    cx.now()
                        + config
                            .request_timeout
                            .saturating_add(config.request_drain_timeout),
                )
            });
            progress = true;
        }
        Ok(progress)
    }

    /// A request stream is open while it assembles, while its request work
    /// runs, and while a produced response still streams on it.
    fn is_request_open(&self, id: &StreamId) -> bool {
        self.assembly.contains_key(id)
            || self.requests.contains_key(id)
            || self.bridge.produced.contains_key(id)
    }

    /// Let the QUIC connection drop the streams of finished requests. It
    /// would keep each of them until the peer leaves (br-asupersync-bi2462.303).
    fn forget_finished_requests(&mut self, connection: &mut QuicConnection) {
        let mut kept = std::mem::take(&mut self.kept_requests);
        kept.retain(|id| {
            self.is_request_open(id) || !self.session.forget_request_stream(connection, *id)
        });
        self.kept_requests = kept;
    }

    /// Grant MAX_STREAMS credit as request streams finish: the peer may keep
    /// the pending-request cap of request streams open, up to the lifetime
    /// (br-asupersync-nbixp2 M3). A draining or retiring connection grants
    /// nothing more.
    fn refresh_stream_credit(
        &self,
        connection: &mut QuicConnection,
        config: &NativeH3ListenerConfig,
        draining: bool,
    ) -> bool {
        if draining || self.retiring {
            return false;
        }
        let open = self
            .kept_requests
            .iter()
            .filter(|id| self.is_request_open(id))
            .count();
        let finished = self.seen_requests.len().saturating_sub(open);
        let credit = request_stream_credit(config, u64::try_from(finished).unwrap_or(u64::MAX));
        let (remote_bidi, remote_uni) = connection.inner().streams().remote_stream_limits();
        if credit <= remote_bidi {
            return false;
        }
        connection
            .inner_mut()
            .set_remote_stream_limits(credit, remote_uni);
        true
    }

    fn refresh_receive_credit(
        &self,
        cx: &Cx,
        connection: &mut QuicConnection,
    ) -> Result<bool, NativeH3SessionError> {
        let streams = connection.inner().streams();
        let consumed = streams.consumed_connection_receive_bytes();
        let limit = self
            .initial_receive_window
            .saturating_add(consumed)
            .min((1_u64 << 62) - 1);
        if limit > streams.connection_recv_limit() {
            connection.advertise_connection_receive_limit(cx, limit)?;
            return Ok(true);
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn poll(
        &mut self,
        cx: &Cx,
        connection: &mut QuicConnection,
        config: &NativeH3ListenerConfig,
        max_peer_uni_streams: u64,
        draining: bool,
        active: &mut usize,
        report: &mut NativeH3ListenerReport,
        task_cx: &mut TaskContext<'_>,
    ) -> Result<bool, NativeH3SessionError> {
        if connection.state() != QuicConnectionState::Established {
            return Err(NativeH3SessionError::InvalidState(
                "HTTP/3 peer connection closed",
            ));
        }
        let mut progress = self.observe_streams(
            cx,
            connection,
            config,
            max_peer_uni_streams,
            draining,
            report,
        )?;
        let mut expired = Vec::new();
        for (id, (_, timer)) in &mut self.assembly {
            if Pin::new(timer).poll(task_cx).is_ready() {
                expired.push(*id);
            }
        }
        for id in expired {
            self.assembly.remove(&id);
            self.bridge.refuse_request(
                cx,
                &mut self.session,
                connection,
                id,
                NativeH3RouterRefusal::RequestAssemblyTimeout,
                true,
            )?;
            report.refused_requests = report.refused_requests.saturating_add(1);
            progress = true;
        }
        if self
            .retirement_deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll(task_cx).is_ready())
        {
            self.retirement_deadline = None;
            self.retirement_forced = true;
            if draining && !self.idle_retirement {
                report.drain_timed_out = true;
            }
            for request in self.requests.values_mut() {
                request.cancel(cx, config.request_drain_timeout);
            }
            let pending = self.assembly.keys().copied().collect::<Vec<_>>();
            for id in pending {
                self.assembly.remove(&id);
                self.bridge.refuse_request(
                    cx,
                    &mut self.session,
                    connection,
                    id,
                    NativeH3RouterRefusal::ConnectionRetiring,
                    true,
                )?;
                report.refused_requests = report.refused_requests.saturating_add(1);
            }
            progress = true;
        }
        if (draining || self.retiring) && !self.goaway_sent {
            let width = match self.next_request {
                0..=63 => 1,
                64..=16_383 => 2,
                16_384..=1_073_741_823 => 4,
                _ => 8,
            };
            if let Poll::Ready(result) =
                connection.poll_stream_write_ready(cx, self.control, width + 2, task_cx)
            {
                result?;
                self.session
                    .graceful_close(cx, connection, self.next_request)?;
                self.goaway_sent = true;
                progress = true;
                if draining {
                    let pending = self.assembly.keys().copied().collect::<Vec<_>>();
                    for id in pending {
                        self.assembly.remove(&id);
                        self.bridge.refuse_request(
                            cx,
                            &mut self.session,
                            connection,
                            id,
                            NativeH3RouterRefusal::Draining,
                            true,
                        )?;
                        report.refused_requests = report.refused_requests.saturating_add(1);
                    }
                }
            }
        }
        progress |= self.poll_request_inputs(cx, connection, config, task_cx)?;
        for _ in 0..config.application_batch_size {
            let event = match self.session.poll_event(cx, connection, task_cx) {
                Poll::Pending => break,
                Poll::Ready(event) => event?,
            };
            progress = true;
            if let NativeH3Event::RequestHeaders { stream_id, .. } = &event {
                self.next_request = self
                    .next_request
                    .max(stream_id.0.saturating_add(4).min((1_u64 << 62) - 4));
                if draining || (self.retiring && !self.assembly.contains_key(stream_id)) {
                    self.assembly.remove(stream_id);
                    // Raw-stream admission may already have refused this
                    // stream before its buffered HEADERS were decoded.
                    if !self.bridge.discarding.contains(stream_id) {
                        let reason = if draining {
                            NativeH3RouterRefusal::Draining
                        } else {
                            NativeH3RouterRefusal::ConnectionRetiring
                        };
                        self.bridge.refuse_request(
                            cx,
                            &mut self.session,
                            connection,
                            *stream_id,
                            reason,
                            true,
                        )?;
                        report.refused_requests = report.refused_requests.saturating_add(1);
                    }
                    continue;
                }
            }
            if let NativeH3Event::StreamReset { stream_id, .. } = &event
                && let Some(body) = self
                    .requests
                    .get_mut(stream_id)
                    .and_then(|request| request.body.as_mut())
            {
                if body.clean_receive_stop {
                    // RESET_STREAM is the peer's required answer to our
                    // STOP_SENDING. Its application error code need not echo
                    // H3_NO_ERROR. This only completes abandoned input; the
                    // peer can still cancel the response with STOP_SENDING,
                    // which is checked independently below.
                    continue;
                }
                body.fail(IncomingBodyError::ClientAborted);
            }
            let ingress = match event {
                NativeH3Event::RequestHeaders { stream_id, head }
                    if config.streaming_request_body_buffer_bytes.is_some() =>
                {
                    let queue_bytes = config
                        .streaming_request_body_buffer_bytes
                        .expect("streaming mode checked");
                    let retained_bytes = queue_bytes
                        .get()
                        .checked_add(streaming_chunk_bytes(queue_bytes))
                        .ok_or(NativeH3SessionError::InvalidState(
                            "HTTP/3 request queue reservation overflow",
                        ))?;
                    self.bridge.begin_streaming_request_with_cx(
                        cx,
                        &mut self.session,
                        connection,
                        stream_id,
                        head,
                        retained_bytes,
                    )?
                }
                NativeH3Event::Data { stream_id, bytes }
                    if self
                        .requests
                        .get(&stream_id)
                        .is_some_and(|request| request.body.is_some()) =>
                {
                    let request = self
                        .requests
                        .get_mut(&stream_id)
                        .expect("streaming request was checked");
                    if request.terminal.is_none() {
                        let body = request.body.as_mut().expect("streaming body exists");
                        if !body.stopped {
                            match body.send_data(bytes, task_cx) {
                                Poll::Pending => {
                                    self.session.pause_request_stream(stream_id)?;
                                    body.paused = true;
                                }
                                Poll::Ready(Ok(())) => {}
                                Poll::Ready(Err(error)) => {
                                    retire_request_input(
                                        cx,
                                        &mut self.bridge,
                                        connection,
                                        stream_id,
                                        request,
                                        config,
                                        error,
                                    )?;
                                }
                            }
                        }
                    }
                    continue;
                }
                NativeH3Event::Finished { stream_id }
                    if self
                        .requests
                        .get(&stream_id)
                        .is_some_and(|request| request.body.is_some()) =>
                {
                    let request = self
                        .requests
                        .get_mut(&stream_id)
                        .expect("streaming request was checked");
                    if request.terminal.is_none() {
                        let body = request.body.as_mut().expect("streaming body exists");
                        if !body.stopped
                            && let Err(error) = body.finish()
                        {
                            retire_request_input(
                                cx,
                                &mut self.bridge,
                                connection,
                                stream_id,
                                request,
                                config,
                                error,
                            )?;
                        }
                    }
                    continue;
                }
                NativeH3Event::Trailers { stream_id, fields }
                    if self
                        .requests
                        .get(&stream_id)
                        .is_some_and(|request| request.body.is_some()) =>
                {
                    let request = self
                        .requests
                        .get_mut(&stream_id)
                        .expect("streaming request was checked");
                    if request.terminal.is_none() {
                        let body = request.body.as_mut().expect("streaming body exists");
                        if !body.stopped {
                            let max_bytes = streaming_chunk_bytes(
                                config
                                    .streaming_request_body_buffer_bytes
                                    .expect("streaming request has a queue budget"),
                            );
                            match body.send_trailers(fields, max_bytes, task_cx) {
                                Poll::Pending => {
                                    self.session.pause_request_stream(stream_id)?;
                                    body.paused = true;
                                }
                                Poll::Ready(Ok(())) => {}
                                Poll::Ready(Err(error)) => {
                                    retire_request_input(
                                        cx,
                                        &mut self.bridge,
                                        connection,
                                        stream_id,
                                        request,
                                        config,
                                        error,
                                    )?;
                                }
                            }
                        }
                    }
                    continue;
                }
                event => {
                    self.bridge
                        .ingest_event_with_cx(cx, &mut self.session, connection, event)?
                }
            };
            match ingress {
                NativeH3RouterIngress::Dispatch(dispatch) => {
                    let assembly_deadline = self
                        .assembly
                        .remove(&dispatch.stream_id())
                        .map(|(deadline, _)| deadline);
                    if draining || *active >= config.max_concurrent_requests {
                        // No handler has seen the request, so the client may
                        // retry it: H3_REQUEST_REJECTED (RFC 9114 section 4.1.1).
                        let reason = if draining {
                            NativeH3RouterRefusal::Draining
                        } else {
                            NativeH3RouterRefusal::TooManyConcurrentRequests {
                                limit: config.max_concurrent_requests,
                            }
                        };
                        self.bridge.refuse_dispatch_with_cx(
                            cx,
                            &mut self.session,
                            connection,
                            &dispatch.cancellation_token(),
                            reason,
                        )?;
                        if config.streaming_request_body_buffer_bytes.is_some() {
                            // HEADERS reserved credit, but the global owner
                            // cap refused this request before region opening.
                            self.bridge
                                .release_streaming_dispatch_after_close(dispatch.stream_id());
                        }
                        report.refused_requests = report.refused_requests.saturating_add(1);
                    } else {
                        if config.streaming_request_body_buffer_bytes.is_some() {
                            // No DATA is consumed until the request region
                            // has admitted its task and published a body
                            // source carrying that exact task's Cx.
                            self.session.pause_request_stream(dispatch.stream_id())?;
                        }
                        self.requests.insert(
                            dispatch.stream_id(),
                            RequestWork::new(
                                cx,
                                dispatch,
                                config,
                                assembly_deadline,
                                Arc::clone(&self.response_budget),
                            ),
                        );
                        *active += 1;
                    }
                }
                NativeH3RouterIngress::Event(NativeH3RouterEvent::StreamReset {
                    stream_id,
                    ..
                }) => {
                    self.assembly.remove(&stream_id);
                    if let Some(request) = self.requests.get_mut(&stream_id) {
                        // RESET_STREAM terminates only the peer's send half.
                        // The Router preserves this dispatch's ownership until
                        // we acknowledge cancellation, but that acknowledgement
                        // deliberately emits no response. Terminate our send
                        // half here so a client waiting for the cancelled
                        // response cannot remain parked indefinitely. Produced
                        // responses may already have queued this reset while
                        // ingesting the event; never replace their first code.
                        if connection
                            .inner()
                            .streams()
                            .stream(stream_id)
                            .is_ok_and(|stream| stream.send_reset.is_none())
                        {
                            connection.reset_stream(cx, stream_id, H3_REQUEST_CANCELLED)?;
                        }
                        // A queued response FIN is not a completed ownership
                        // receipt. A reset received while its region is still
                        // closing must retain the cancelled outcome.
                        request.terminal = None;
                        request.cancel(cx, config.request_drain_timeout);
                    } else if connection
                        .inner()
                        .streams()
                        .stream(stream_id)
                        .is_ok_and(|stream| {
                            stream.send_reset.is_none() && stream.send_final_size.is_none()
                        })
                    {
                        // The request ended before it was complete, so nothing
                        // here will ever answer it. Say so: the client may
                        // have reset only its own half and wait for a response
                        // (RFC 9114 section 4.1).
                        connection.reset_stream(cx, stream_id, H3_REQUEST_INCOMPLETE)?;
                    }
                }
                NativeH3RouterIngress::Event(NativeH3RouterEvent::RequestRefused {
                    stream_id,
                    ..
                }) => {
                    self.assembly.remove(&stream_id);
                    if let Some(request) = self.requests.get_mut(&stream_id) {
                        request.cancel(cx, config.request_drain_timeout);
                    } else {
                        report.refused_requests = report.refused_requests.saturating_add(1);
                    }
                }
                NativeH3RouterIngress::Event(_) => {}
            }
        }
        for (stream_id, request) in &mut self.requests {
            // STOP_SENDING may precede a response and has no H3 receive event.
            // The endpoint repolls application work after every peer packet.
            if request.terminal.is_none()
                && connection
                    .inner()
                    .streams()
                    .stream(*stream_id)
                    .is_ok_and(|stream| stream.stop_sending_error_code.is_some())
            {
                request.cancel(cx, config.request_drain_timeout);
                progress = true;
            }
            if request.terminal == Some(false) && !request.reset_applied {
                if let Some(error_code) = request.input_error_code {
                    let _ = self.bridge.cancel_streaming_dispatch_with_error(
                        cx,
                        connection,
                        &request.token,
                        error_code,
                    );
                } else {
                    let _ = self.bridge.cancel_dispatch_with_optional_reason(
                        cx,
                        &mut self.session,
                        connection,
                        &request.token,
                        request.cancellation_reason.clone(),
                    );
                }
                request.reset_applied = true;
                progress = true;
            }
            if request.terminal.is_some() {
                continue;
            }
            if let Some(reply) = &mut request.reply {
                match reply.poll_recv_uninterruptible(task_cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(_)) => {
                        request.reply = None;
                        request.cancel(cx, config.request_drain_timeout);
                        progress = true;
                    }
                    Poll::Ready(Ok(prepared)) => {
                        request.reply = None;
                        request.response_started = true;
                        progress = true;
                        match prepared {
                            RequestReply::Buffered { head, body } => {
                                match self.session.start_response_writer(
                                    connection,
                                    *stream_id,
                                    &head,
                                    body.bytes.is_empty(),
                                ) {
                                    Ok(writer) => {
                                        request.buffered = Some(BufferedResponse {
                                            writer,
                                            body,
                                            offset: 0,
                                        })
                                    }
                                    Err(_) => request.cancel(cx, config.request_drain_timeout),
                                }
                            }
                            RequestReply::Produced {
                                cx: request_cx,
                                prepared,
                            } => {
                                match self.bridge.start_produced_dispatch_with_cx(
                                    cx,
                                    &mut self.session,
                                    connection,
                                    prepared,
                                ) {
                                    Ok(NativeH3RouterEvent::ResponseStarted { .. }) => {
                                        self.bridge
                                            .produced
                                            .get_mut(stream_id)
                                            .expect("produced response installed")
                                            .owned_request_cx = Some(request_cx);
                                    }
                                    _ => request.cancel(cx, config.request_drain_timeout),
                                }
                            }
                        }
                    }
                }
            }
            if let Some(buffered) = &mut request.buffered {
                match buffered.poll(cx, connection, task_cx) {
                    Poll::Pending => {}
                    Poll::Ready(Ok(done)) => {
                        progress = true;
                        if done {
                            self.bridge.release_in_flight(*stream_id);
                            request.buffered = None;
                            request.complete(cx, connection, *stream_id)?;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        request.cancel(cx, config.request_drain_timeout);
                        progress = true;
                    }
                }
            }
        }
        for _ in 0..config.application_batch_size {
            let event = match self.bridge.poll_produced_response_with_cx(
                cx,
                &mut self.session,
                connection,
                task_cx,
            ) {
                Poll::Pending => break,
                Poll::Ready(Err(error)) => {
                    // The producer bridge terminalizes its affected stream
                    // before reporting a write/body failure. Reap that stream
                    // without dropping healthy requests on the same peer.
                    let mut attributed = false;
                    for (stream_id, produced) in &self.bridge.produced {
                        if produced.reset_queued {
                            if let Some(request) = self.requests.get_mut(stream_id) {
                                request.cancel(cx, config.request_drain_timeout);
                            }
                            attributed = true;
                        }
                    }
                    if !attributed {
                        return Err(error);
                    }
                    progress = true;
                    break;
                }
                Poll::Ready(Ok(event)) => event,
            };
            progress = true;
            match event {
                NativeH3ProducedEvent::ProducerReady {
                    stream_id,
                    producer,
                } => {
                    if let Some(request) = self.requests.get_mut(&stream_id)
                        && let Some(command) = request.command.take()
                        && command.send(cx, Some(producer)).is_err()
                    {
                        request.cancel(cx, config.request_drain_timeout);
                    }
                }
                NativeH3ProducedEvent::ResponseSent { stream_id, .. } => {
                    if let Some(request) = self.requests.get_mut(&stream_id) {
                        request.complete(cx, connection, stream_id)?;
                    }
                }
                NativeH3ProducedEvent::RequestReset { stream_id } => {
                    if let Some(request) = self.requests.get_mut(&stream_id) {
                        request.cancel(cx, config.request_drain_timeout);
                    }
                }
                _ => {}
            }
        }
        self.forget_finished_requests(connection);
        progress |= self.refresh_receive_credit(cx, connection)?;
        progress |= self.refresh_stream_credit(connection, config, draining);
        if self.retirement_forced && self.requests.is_empty() && self.assembly.is_empty() {
            self.drained = true;
            return Ok(progress);
        }
        if (draining || self.retiring)
            && self.goaway_sent
            && self.requests.is_empty()
            && self.assembly.is_empty()
            && self.bridge.produced.is_empty()
        {
            self.drained = match connection.poll_stream_queue_drained(cx, self.control, task_cx) {
                Poll::Ready(result) => {
                    result?;
                    // Preserve normal loss recovery for the final response
                    // and GOAWAY until acknowledged. The explicit graceful
                    // deadline remains the bound if the peer disappears.
                    connection.path_stats().bytes_in_flight == 0
                }
                Poll::Pending => false,
            };
        }
        Ok(progress)
    }
}

#[cfg(test)]
#[path = "h3_listener_request_body_budget_tests_inline_tests.rs"]
mod request_body_budget_tests;

#[cfg(test)]
#[path = "h3_listener_response_retention_tests_inline_tests.rs"]
mod response_retention_tests;

#[cfg(test)]
#[path = "h3_listener_request_field_section_settings_tests_inline_tests.rs"]
mod request_field_section_settings_tests;
