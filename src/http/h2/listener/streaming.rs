//! Live request ingress for the native HTTP/2 listener.

use super::*;
use crate::bytes::{Bytes, BytesCursor};
use crate::channel::oneshot;
use crate::http::body::{HeaderName, HeaderValue};
use crate::http::h1::stream::{
    FramedIncomingRequestBodyWriter, IncomingBodyAdmissionError, IncomingBodyError,
    IncomingRequestBody, RequestHead, StreamingServerRequest,
};
use crate::tracing_compat::debug;
use std::num::NonZeroU64;
use std::task::Context;

const REQUEST_FRAME_CAPACITY: usize = 8;
const REQUEST_CHUNK_BYTES: usize = 16 * 1024;
const INITIAL_STREAM_CREDIT: usize = 65_535;

type RequestBodyPolicy =
    Arc<dyn Fn(&RequestHead) -> Result<Option<u64>, Response> + Send + Sync + 'static>;
type StreamingHandler = Arc<
    dyn Fn(StreamingServerRequest) -> Pin<Box<dyn Future<Output = H2DispatchResponse> + Send>>
        + Send
        + Sync,
>;

/// A produced response has already published its head, but its terminal
/// outcome cannot leave the request owner until that owner's region closes.
enum StreamingHopResponse {
    Buffered(Http2Response),
    Produced(Http2ProducerOutcome),
    AdmissionRefused(IncomingBodyAdmissionError),
}

/// Opt-in live request-body configuration for [`Http2Listener`].
///
/// The existing [`Http2ListenerConfig`] remains source compatible. Request DATA
/// credit is replenished only after the handler consumes it. The body queue,
/// already granted wire credit, and bounded trailers are reserved together at
/// HEADERS admission and remain charged until the actual request region closes.
#[derive(Clone)]
#[non_exhaustive]
pub struct Http2StreamingListenerConfig {
    /// Shared transport, request deadline, host-policy, and shutdown settings.
    /// The initial stream receive window must be at least 65,535 bytes so a
    /// peer may spend the protocol's initial credit before acknowledging SETTINGS.
    pub listener: Http2ListenerConfig,
    /// Maximum bytes committed to one handler's body queue. Must cover the
    /// larger of the protocol's initial 65,535-byte credit and the configured
    /// initial stream receive window.
    pub request_body_buffer_bytes: NonZeroUsize,
    /// Aggregate reservation available to admitted live bodies on one
    /// connection. Each admission reserves its queue, outstanding receive
    /// credit, and one bounded trailer block.
    ///
    /// By default, this accommodates 16 concurrent streaming requests (~2.3 MiB
    /// total per connection) even though the underlying transport advertises
    /// `MAX_CONCURRENT_STREAMS` of 256. Additional concurrent streams beyond the
    /// reserved capacity are refused with `REFUSED_STREAM` (allowing clients to
    /// retry on another connection or after an active stream completes) rather
    /// than consuming unbounded memory. Operators expecting higher concurrent
    /// streaming loads per connection can tune this setting accordingly.
    pub connection_request_body_buffer_bytes: NonZeroUsize,
    request_body_policy: Option<RequestBodyPolicy>,
    extended_connect_max_bytes: Option<NonZeroU64>,
    connect_tunnel_max_bytes: Option<NonZeroU64>,
}

impl std::fmt::Debug for Http2StreamingListenerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2StreamingListenerConfig")
            .field("listener", &self.listener)
            .field("request_body_buffer_bytes", &self.request_body_buffer_bytes)
            .field(
                "connection_request_body_buffer_bytes",
                &self.connection_request_body_buffer_bytes,
            )
            .field(
                "has_request_body_policy",
                &self.request_body_policy.is_some(),
            )
            .field(
                "extended_connect_max_bytes",
                &self.extended_connect_max_bytes,
            )
            .field("connect_tunnel_max_bytes", &self.connect_tunnel_max_bytes)
            .finish()
    }
}

impl Default for Http2StreamingListenerConfig {
    fn default() -> Self {
        Self {
            listener: Http2ListenerConfig::default(),
            request_body_buffer_bytes: NonZeroUsize::new(INITIAL_STREAM_CREDIT)
                .expect("positive initial stream window"),
            connection_request_body_buffer_bytes: NonZeroUsize::new(
                16 * (2 * INITIAL_STREAM_CREDIT + REQUEST_CHUNK_BYTES),
            )
            .expect("positive connection reservation"),
            request_body_policy: None,
            extended_connect_max_bytes: None,
            connect_tunnel_max_bytes: None,
        }
    }
}

impl Http2StreamingListenerConfig {
    /// Accept ordinary RFC 9113 CONNECT with a finite DATA limit per direction.
    ///
    /// Use a streaming-produced handler to accept with a 2xx response; a
    /// buffered response can refuse the request. The listener exposes the
    /// validated destination through [`StreamingServerRequest::connect_authority`]
    /// and as the authority-form request URI. It never resolves or dials it.
    /// Application authorization must approve the target before accepting.
    /// A request-body admission policy can inspect that URI before allocation.
    ///
    /// `listener.allowed_hosts` still checks ordinary requests and extended
    /// CONNECT service authorities. It is not applied to ordinary CONNECT's
    /// destination, which is a different authority. A supplied Host must
    /// match that validated destination exactly, ignoring ASCII case.
    ///
    /// The limit bounds cumulative incoming DATA and, independently, DATA
    /// committed by a successful tunnel's response producer. Existing queue,
    /// connection, listener, deadline, and ownership limits remain in force.
    /// Content-Length, HTTP transfer framing, and trailers are refused.
    /// The output may half-close while the request-owned input drains.
    /// This does not enable RFC 8441 extended CONNECT or advertise its setting.
    #[must_use]
    pub fn with_connect_tunnels(mut self, max_tunnel_bytes: NonZeroU64) -> Self {
        self.connect_tunnel_max_bytes = Some(max_tunnel_bytes);
        self
    }

    /// Advertise and accept RFC 8441 extended CONNECT on this listener.
    ///
    /// The explicit limit bounds cumulative inbound tunnel DATA over the
    /// entire request lifetime, replacing `listener.max_body_size` only for
    /// negotiated extended-CONNECT requests. Request-body policies can still
    /// tighten it. The existing per-request queue, connection reservation,
    /// request deadline, and idle deadline continue to apply.
    ///
    /// Use the produced streaming-response lane for duplex protocols, such as
    /// `WebSocketAcceptor::accept_http2`. Ordinary requests keep their existing
    /// body limit. The default does not advertise or accept extended CONNECT.
    /// A successful tunnel's explicit output finish may emit END_STREAM while
    /// its request-owned input drains; the producer, descendants, and admission
    /// credit remain live until the actual request region completes.
    #[must_use]
    pub fn with_extended_connect(mut self, max_tunnel_bytes: NonZeroU64) -> Self {
        self.extended_connect_max_bytes = Some(max_tunnel_bytes);
        self
    }

    /// Add an admission policy evaluated after transport header validation and
    /// host checks, before allocating a request region or body channel.
    ///
    /// `Ok(Some(bytes))` tightens the transport's total-body ceiling;
    /// `Ok(None)` leaves it unchanged. `Err(response)` rejects this request
    /// without invoking its handler. Chained policies all apply in order and
    /// their byte limits meet, so adding Router policy cannot loosen an
    /// existing application policy.
    #[must_use]
    pub fn with_request_body_policy<F>(mut self, policy: F) -> Self
    where
        F: Fn(&RequestHead) -> Result<Option<u64>, Response> + Send + Sync + 'static,
    {
        let previous = self.request_body_policy.take();
        self.request_body_policy = Some(Arc::new(move |head| {
            let first = match &previous {
                Some(previous) => previous(head)?,
                None => None,
            };
            let second = policy(head)?;
            Ok(match (first, second) {
                (Some(first), Some(second)) => Some(first.min(second)),
                (Some(limit), None) | (None, Some(limit)) => Some(limit),
                (None, None) => None,
            })
        }));
        self
    }

    fn wire_credit(&self) -> usize {
        INITIAL_STREAM_CREDIT.max(self.listener.settings.initial_window_size as usize)
    }

    fn reservation(&self) -> Option<usize> {
        self.request_body_buffer_bytes
            .get()
            .checked_add(self.wire_credit())?
            .checked_add(REQUEST_CHUNK_BYTES)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.listener.settings.initial_window_size < INITIAL_STREAM_CREDIT as u32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/2 live ingress requires an initial stream window of at least 65,535 bytes",
            ));
        }
        if self.request_body_buffer_bytes.get() < self.wire_credit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/2 live body queue must cover the initial stream receive credit",
            ));
        }
        if self
            .reservation()
            .is_none_or(|reservation| reservation > self.connection_request_body_buffer_bytes.get())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/2 live body connection budget cannot admit one request",
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct StreamingDispatch {
    pub(super) config: Http2StreamingListenerConfig,
    pub(super) handler: StreamingHandler,
}

struct BodySource {
    cx: Cx,
    writer: FramedIncomingRequestBodyWriter,
    cancel_on_drop: bool,
    failure: Arc<parking_lot::Mutex<Option<IncomingBodyError>>>,
}

enum BodyPublication {
    Admitted(BodySource),
    /// The request owner refused checked admission without creating a body.
    /// Its coordinator still publishes the ordinary terminal response.
    Refused,
}

impl Drop for BodySource {
    fn drop(&mut self) {
        // Publication may race connection loss before the driver receives the
        // oneshot. Keep cancellation attached to the source itself so dropping
        // the unopened publication cannot strand an already-running handler.
        if self.cancel_on_drop {
            let error = self
                .failure
                .lock()
                .clone()
                .unwrap_or(IncomingBodyError::ClientAborted);
            let kind = match &error {
                IncomingBodyError::Cancelled { kind } => *kind,
                _ => CancelKind::ParentCancelled,
            };
            self.writer.fail(error);
            self.cx
                .cancel_with(kind, Some("HTTP/2 request source retired"));
        }
    }
}

/// Retain the cancellation and completion handle for every live admission.
enum StreamingCoordinator {
    Root(Pin<Box<CatchUnwind<JoinHandle<()>>>>),
    Owned { handle: TaskHandle<()>, owner: Cx },
}

impl StreamingCoordinator {
    fn poll_completion(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
        match self {
            Self::Root(handle) => handle
                .as_mut()
                .poll(cx)
                .map(|result| result.map_err(|_| ())),
            Self::Owned { handle, .. } => handle.poll_join(cx).map(|result| result.map_err(|_| ())),
        }
    }

    fn cancel(&self, kind: CancelKind) {
        if let Self::Owned { handle, owner } = self {
            handle.abort_with_reason(h2_request_cancel_reason(owner, kind));
        }
    }
}

struct LiveRequest {
    publication: Option<oneshot::Receiver<BodyPublication>>,
    source: Option<BodySource>,
    coordinator: Option<StreamingCoordinator>,
    // A ring, so taking each chunk off the front never moves the rest of a
    // receive window that a slow consumer left staged.
    pending_data: std::collections::VecDeque<u8>,
    pending_trailers: Option<HeaderMap>,
    total_bytes: u64,
    declared_length: Option<u64>,
    max_body_size: u64,
    connect_tunnel: bool,
    end_stream: bool,
    finished: bool,
    abandoned: bool,
    failed: bool,
    completion_seen: bool,
    failure: Arc<parking_lot::Mutex<Option<IncomingBodyError>>>,
    completion_posted: Arc<std::sync::atomic::AtomicBool>,
}

impl LiveRequest {
    fn receive_publication(&mut self, publication: BodyPublication) {
        self.publication = None;
        match publication {
            BodyPublication::Admitted(source) => self.source = Some(source),
            BodyPublication::Refused => {
                self.abandoned = true;
                self.pending_data.clear();
                self.pending_trailers = None;
            }
        }
    }

    /// Stop taking request input while the response path keeps the stream.
    fn abandon(&mut self, error: IncomingBodyError) {
        if !self.abandoned {
            debug!(error = %error, "h2 request body abandoned");
        }
        self.abandoned = true;
        self.pending_data.clear();
        self.pending_trailers = None;
        if let Some(BodySource { writer, .. }) = &mut self.source {
            writer.fail(error);
        }
    }

    fn fail(&mut self, error: IncomingBodyError) {
        if self.failed {
            return;
        }
        self.failed = true;
        let kind = match &error {
            IncomingBodyError::Cancelled { kind } => *kind,
            _ => CancelKind::ParentCancelled,
        };
        *self.failure.lock() = Some(error.clone());
        if let Some(mut publication) = self.publication.take()
            && let Ok(publication) = publication.try_recv()
        {
            self.receive_publication(publication);
        }
        self.pending_data.clear();
        self.pending_trailers = None;
        if let Some(BodySource { cx, writer, .. }) = &mut self.source {
            // Publish the exact body cause before cancellation wakes readers.
            // Keep the coordinator itself uncancelled so its retirement barrier
            // and terminal cleanup publication complete without aborting.
            writer.fail(error.clone());
            cx.cancel_with(kind, Some("HTTP/2 live request body failed"));
        } else if let Some(coordinator) = &self.coordinator {
            // A coordinator can still be waiting for request admission and have
            // no published BodySource. Its task handle must be cancelled too.
            coordinator.cancel(kind);
        }
    }

    fn poll(&mut self, poll_cx: &mut Context<'_>) -> Result<(bool, u64), IncomingBodyError> {
        let mut progress = false;
        if let Some(coordinator) = &mut self.coordinator {
            if let Poll::Ready(result) = coordinator.poll_completion(poll_cx) {
                self.coordinator = None;
                progress = true;
                if result.is_err() || !self.completion_posted.load(Ordering::Acquire) {
                    self.completion_seen = true;
                    if !self.failed {
                        return Err(IncomingBodyError::SourceDisconnected);
                    }
                }
            }
        }
        if self.failed || self.abandoned {
            return Ok((progress, 0));
        }
        if let Some(publication) = &mut self.publication {
            match publication.poll_recv_uninterruptible(poll_cx) {
                Poll::Pending => return Ok((progress, 0)),
                Poll::Ready(Err(_)) => return Err(IncomingBodyError::SourceDisconnected),
                Poll::Ready(Ok(publication)) => {
                    self.receive_publication(publication);
                    progress = true;
                }
            }
        }
        let Some(BodySource { cx, writer, .. }) = &mut self.source else {
            return Ok((progress, 0));
        };
        match writer.poll_consumer_dropped(poll_cx) {
            Poll::Ready(Ok(())) => return Err(IncomingBodyError::ConsumerDropped),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => {}
        }
        let consumed = writer.poll_consumed_data(poll_cx);
        if self.finished {
            return Ok((progress, consumed));
        }
        if writer.has_pending_frame() {
            match writer.poll_send_frame(cx, poll_cx, &mut None) {
                Poll::Pending => return Ok((progress, consumed)),
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Ready(Ok(())) => progress = true,
            }
        }
        // Coalesce arbitrarily many tiny peer DATA frames into bounded byte
        // storage. At most one frame is parked in the writer, independent of
        // how many frames the peer used to spend its advertised credit.
        if !self.pending_data.is_empty() {
            let take = self.pending_data.len().min(REQUEST_CHUNK_BYTES);
            // Copy only this bounded chunk so each queued prefix cannot retain
            // an entire receive-window allocation; the staging allocation
            // stays owned by this entry and is covered by its wire-credit
            // reservation.
            let mut chunk = Vec::with_capacity(take);
            let (front, back) = self.pending_data.as_slices();
            let from_front = front.len().min(take);
            chunk.extend_from_slice(&front[..from_front]);
            chunk.extend_from_slice(&back[..take - from_front]);
            self.pending_data.drain(..take);
            let bytes = Bytes::from(chunk);
            let mut frame = Some(BodyFrame::Data(BytesCursor::new(bytes)));
            match writer.poll_send_frame(cx, poll_cx, &mut frame) {
                Poll::Pending => return Ok((true, consumed)),
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Ready(Ok(())) => progress = true,
            }
        }
        if self.pending_data.is_empty() {
            if let Some(trailers) = self.pending_trailers.take() {
                let mut frame = Some(BodyFrame::Trailers(trailers));
                match writer.poll_send_frame(cx, poll_cx, &mut frame) {
                    Poll::Pending => return Ok((true, consumed)),
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Ready(Ok(())) => progress = true,
                }
            }
            if self.end_stream {
                writer.finish(cx)?;
                self.finished = true;
                progress = true;
            }
        }
        Ok((progress, consumed))
    }
}

impl Drop for LiveRequest {
    fn drop(&mut self) {
        if !self.completion_seen {
            self.fail(IncomingBodyError::ClientAborted);
        }
        if let Some(coordinator) = &self.coordinator {
            coordinator.cancel(CancelKind::ParentCancelled);
        }
    }
}

pub(super) struct StreamingRequests {
    dispatch: StreamingDispatch,
    body_budget: Arc<BodyBudget>,
    entries: BTreeMap<u32, LiveRequest>,
    early_response_stops: HashSet<u32>,
    reserved_bytes: usize,
    // Streams whose consumed body bytes were returned to the peer as credit
    // since the driver last took them; each may send again.
    credit_released: Vec<u32>,
}

impl StreamingRequests {
    pub(super) fn extended_connect_enabled(&self) -> bool {
        self.dispatch.config.extended_connect_max_bytes.is_some()
    }

    pub(super) fn new(dispatch: StreamingDispatch, body_budget: Arc<BodyBudget>) -> Self {
        Self {
            dispatch,
            body_budget,
            entries: BTreeMap::new(),
            early_response_stops: HashSet::new(),
            credit_released: Vec::new(),
            reserved_bytes: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.early_response_stops.is_empty()
    }

    /// Streams that got receive credit back since the last call. Their peers
    /// may send again, so a stalled-upload clock restarts from now.
    pub(super) fn take_credit_released(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.credit_released)
    }

    pub(super) fn contains(&self, stream_id: u32) -> bool {
        self.entries.contains_key(&stream_id) || self.early_response_stops.contains(&stream_id)
    }

    /// Whether the stream's request body can still receive peer input.
    ///
    /// The per-stream idle timeout bounds a stalled upload only. Once the
    /// request has ended, failed or been abandoned by its consumer, a
    /// produced response may keep streaming under its own deadlines.
    pub(super) fn awaits_input(&self, stream_id: u32) -> bool {
        self.entries.get(&stream_id).is_some_and(|entry| {
            !entry.failed && !entry.abandoned && !entry.completion_seen && !entry.end_stream
        })
    }

    /// Whether the peer ended this request's input and nothing failed it.
    pub(super) fn input_ended(&self, stream_id: u32) -> bool {
        self.entries
            .get(&stream_id)
            .is_some_and(|entry| entry.end_stream && !entry.failed)
    }

    pub(super) fn fail(&mut self, stream_id: u32, error: IncomingBodyError) {
        self.early_response_stops.remove(&stream_id);
        if let Some(entry) = self.entries.get_mut(&stream_id) {
            entry.fail(error);
        }
    }

    fn reject(
        &mut self,
        conn: &mut Connection,
        stream_id: u32,
        response: Response,
        suppress_body: bool,
        end_stream: bool,
        guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
    ) {
        queue_h2_response(
            conn,
            stream_id,
            response.into_h2_response(),
            InFlightRequestGuard::acquire(None),
            suppress_body,
            guards,
        );
        if !end_stream {
            self.early_response_stops.insert(stream_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit(
        &mut self,
        conn: &mut Connection,
        stream_id: u32,
        headers: Vec<Header>,
        end_stream: bool,
        peer_addr: Option<SocketAddr>,
        resp_tx: &mpsc::Sender<FunnelItem>,
        signal: &ShutdownSignal,
        in_flight: &Arc<AtomicUsize>,
        runtime: &RuntimeHandle,
        owner: Option<&Cx>,
        response_guards: &mut HashMap<u32, Arc<InFlightRequestGuard>>,
        request_limits: H2RequestLimits,
    ) -> bool {
        if self.entries.len() >= request_limits.connection {
            conn.reset_stream(stream_id, ErrorCode::RefusedStream);
            return false;
        }
        let H2StreamingRequestHead {
            head,
            declared_length,
            extended_connect,
            connect_authority,
        } = match request_head_from_h2_headers(headers) {
            Ok(parts) => parts,
            Err(_) => {
                conn.reset_stream(stream_id, ErrorCode::ProtocolError);
                return false;
            }
        };
        if end_stream && declared_length.is_some_and(|length| length != 0) {
            conn.reset_stream(stream_id, ErrorCode::ProtocolError);
            return false;
        }
        if conn.defer_stream_receive_window(stream_id).is_err() {
            conn.reset_stream(stream_id, ErrorCode::InternalError);
            return false;
        }
        let suppress_response_body = head.method == Method::Head;
        let extended_connect_request = extended_connect.is_some();
        let config = &self.dispatch.config;
        let connect_tunnel = connect_authority.is_some();
        let connect_limit = if connect_tunnel {
            let Some(limit) = config.connect_tunnel_max_bytes else {
                conn.reset_stream(stream_id, ErrorCode::ProtocolError);
                return false;
            };
            Some(limit.get())
        } else {
            None
        };
        // The regular service Host policy cannot authorize a proxy target.
        // Its exact syntax and Host agreement were checked before this point;
        // application/admission policy decides whether to accept the target.
        if !connect_tunnel
            && let Err(rejection) =
                validate_host_header(&head.headers, head.version, &config.listener.allowed_hosts)
        {
            self.reject(
                conn,
                stream_id,
                Response::new(
                    rejection.status(),
                    rejection.reason(),
                    rejection.body().into_bytes(),
                )
                .with_header("content-type", "text/plain; charset=utf-8"),
                suppress_response_body,
                end_stream,
                response_guards,
            );
            return false;
        }
        let mut max_body_size = if let Some(limit) = connect_limit {
            limit
        } else if extended_connect.is_some() {
            let Some(limit) = config.extended_connect_max_bytes else {
                conn.reset_stream(stream_id, ErrorCode::ProtocolError);
                return false;
            };
            limit.get()
        } else {
            config.listener.max_body_size as u64
        };
        if let Some(policy) = &config.request_body_policy {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| policy(&head))) {
                Ok(Ok(Some(limit))) => max_body_size = max_body_size.min(limit),
                Ok(Ok(None)) => {}
                Ok(Err(response)) => {
                    let response = if connect_tunnel && (200..300).contains(&response.status) {
                        // A refusal policy cannot establish an unowned tunnel
                        // by returning a successful buffered response.
                        invalid_h2_response_fallback().response
                    } else {
                        response
                    };
                    self.reject(
                        conn,
                        stream_id,
                        response,
                        suppress_response_body,
                        end_stream,
                        response_guards,
                    );
                    return false;
                }
                Err(_) => {
                    conn.reset_stream(stream_id, ErrorCode::InternalError);
                    return false;
                }
            }
        }
        if declared_length.is_some_and(|length| length > max_body_size) {
            self.reject(
                conn,
                stream_id,
                Response::new(413, "Payload Too Large", Vec::new()),
                suppress_response_body,
                end_stream,
                response_guards,
            );
            return false;
        }
        let reservation = config
            .reservation()
            .expect("validated streaming reservation");
        let Some(reserved) = self
            .reserved_bytes
            .checked_add(reservation)
            .filter(|bytes| *bytes <= config.connection_request_body_buffer_bytes.get())
        else {
            conn.reset_stream(stream_id, ErrorCode::RefusedStream);
            return false;
        };
        let mut body_reservation = BodyReservation::new(Arc::clone(&self.body_budget));
        if body_reservation.try_grow(reservation).is_err() {
            conn.reset_stream(stream_id, ErrorCode::RefusedStream);
            return false;
        }
        let (publisher, publication) = oneshot::channel();
        let failure = Arc::new(parking_lot::Mutex::new(None));
        let source_failure = Arc::clone(&failure);
        let completion_posted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let posted_by_coordinator = Arc::clone(&completion_posted);
        let queue_bytes = config.request_body_buffer_bytes.get();
        let request_timeout = config.listener.request_timeout;
        let timeout_cap = config.listener.request_timeout_header_cap;
        let drain_grace = config.listener.request_drain_grace;
        let handler = Arc::clone(&self.dispatch.handler);
        let response_sender = resp_tx.clone();
        let signal = signal.clone();
        let Some(mut guard) = InFlightRequestGuard::try_acquire(in_flight, request_limits.global)
        else {
            conn.reset_stream(stream_id, ErrorCode::RefusedStream);
            return false;
        };
        guard.request_body = Some(body_reservation);
        let guard = Arc::new(guard);
        let coordinator = move |cx: Cx| async move {
            let now = cx.now();
            let (budget, source) = derive_request_budget(
                cx.budget(),
                now,
                request_timeout,
                parse_request_timeout_header(&head.headers),
                timeout_cap,
            );
            let produced_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let started_by_body = Arc::clone(&produced_started);
            let body_response_sender = response_sender.clone();
            let body_guard = Arc::clone(&guard);
            let completion = run_owned_h2_hop_with_cx(
                &cx,
                &signal,
                OwnedH2HopConfig {
                    budget,
                    started_at: now,
                    source,
                    drain_grace,
                    idle_timeout: None,
                },
                Arc::clone(&guard),
                move |request_cx| async move {
                    let (writer, body, ownership) =
                        match IncomingRequestBody::framed_channel_with_limits_checked(
                            &request_cx,
                            declared_length,
                            REQUEST_FRAME_CAPACITY,
                            queue_bytes,
                            max_body_size,
                        ) {
                            Ok(admitted) => admitted,
                            Err(error) => {
                                let _ = publisher.send_blocking(BodyPublication::Refused);
                                return StreamingHopResponse::AdmissionRefused(error);
                            }
                        };
                    let mut writer = writer
                        .max_body_size(max_body_size)
                        .max_trailers_size(REQUEST_CHUNK_BYTES);
                    // The driver receives the writer, while the actual request
                    // task retains its checked credit and synchronous drop
                    // backstop through the handler and deferred producer.
                    let work = async move {
                        // Only HEADERS with END_STREAM certify an empty body.
                        // Content-Length: 0 without that flag stays open.
                        if end_stream && let Err(error) = writer.finish(&request_cx) {
                            let _ = publisher.send_blocking(BodyPublication::Refused);
                            let error = match error {
                                IncomingBodyError::Cancelled { kind } => {
                                    IncomingBodyAdmissionError::Cancelled { kind }
                                }
                                error => IncomingBodyAdmissionError::Policy(error),
                            };
                            return StreamingHopResponse::AdmissionRefused(error);
                        }
                        if publisher
                            .send_blocking(BodyPublication::Admitted(BodySource {
                                cx: request_cx.clone(),
                                writer,
                                cancel_on_drop: true,
                                failure: source_failure,
                            }))
                            .is_err()
                        {
                            return StreamingHopResponse::Buffered(invalid_h2_response_fallback());
                        }
                        let mut request = StreamingServerRequest::new(head, body);
                        request.peer_addr = peer_addr;
                        if let Some((protocol, scheme, authority)) = extended_connect {
                            request = request.with_extended_connect(protocol, scheme, authority);
                        }
                        if let Some(authority) = connect_authority {
                            request = request.with_connect_authority(authority);
                        }
                        match handler(request).await {
                            H2DispatchResponse::Buffered(response) => {
                                // Successful ordinary CONNECT must retain the
                                // live duplex producer, never a buffered body
                                // that skips the tunnel output/lifetime limits.
                                StreamingHopResponse::Buffered(
                                    if connect_tunnel
                                        && (200..300).contains(&response.response.status)
                                    {
                                        invalid_h2_response_fallback()
                                    } else {
                                        response
                                    },
                                )
                            }
                            H2DispatchResponse::Produced(plan) => {
                                let ordinary_tunnel =
                                    connect_tunnel && (200..300).contains(&plan.response.status);
                                let validation = if ordinary_tunnel {
                                    validate_h2_produced_connect_response(&plan.response)
                                } else if suppress_response_body {
                                    validate_h2_produced_head_for_queue(&plan.response)
                                } else {
                                    validate_h2_produced_response_for_queue(&plan.response)
                                };
                                if validation.is_err() {
                                    return StreamingHopResponse::Buffered(
                                        invalid_h2_response_fallback(),
                                    );
                                }
                                if suppress_response_body {
                                    return StreamingHopResponse::Buffered(
                                        plan.response.into_h2_response(),
                                    );
                                }

                                // The producer and incoming body share this actual
                                // admitted child Cx. Returning a plan never closes
                                // the child or transfers production to an orphan.
                                let (response, body, mut sender, producer) =
                                    plan.into_parts(&request_cx);
                                let duplex_tunnel = (extended_connect_request || connect_tunnel)
                                    && (200..300).contains(&response.status);
                                if ordinary_tunnel {
                                    sender.connect_limit = connect_limit;
                                }
                                let Ok(permit) = body_response_sender.reserve(&request_cx).await
                                else {
                                    return StreamingHopResponse::Produced(
                                        Http2ProducerOutcome::Cancelled,
                                    );
                                };
                                if permit
                                    .try_send(FunnelItem::ProducedStart {
                                        stream_id,
                                        response,
                                        body,
                                        cancellation: ProducedCancellationGuard::new(
                                            request_cx.clone(),
                                        )
                                        .with_duplex_tunnel(duplex_tunnel)
                                        .with_connect_limit(if ordinary_tunnel {
                                            connect_limit
                                        } else {
                                            None
                                        }),
                                        guard: body_guard,
                                    })
                                    .is_err()
                                {
                                    return StreamingHopResponse::Produced(
                                        Http2ProducerOutcome::Cancelled,
                                    );
                                }
                                started_by_body.store(true, Ordering::Release);
                                let result = producer(request_cx.clone(), sender).await;
                                StreamingHopResponse::Produced(classify_h2_producer_hop(
                                    Some(ServerHopOutcome::Ok(result)),
                                    &request_cx,
                                ))
                            }
                        }
                    };
                    ownership.run(work).await
                },
            )
            .await;
            let item = if produced_started.load(Ordering::Acquire) {
                let outcome = match completion {
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Ok(StreamingHopResponse::Produced(outcome)),
                        ..
                    }) => outcome,
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::DeadlineExceeded,
                        ..
                    }) => Http2ProducerOutcome::DeadlineExceeded,
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Cancelled,
                        ..
                    }) => Http2ProducerOutcome::Cancelled,
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::ConnectionLost,
                        ..
                    }) => Http2ProducerOutcome::ConnectionLost,
                    _ => Http2ProducerOutcome::Failed,
                };
                FunnelItem::ProducedDone { stream_id, outcome }
            } else {
                let response = match completion {
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Ok(StreamingHopResponse::Buffered(response)),
                        ..
                    }) => Some(response),
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::Ok(StreamingHopResponse::AdmissionRefused(error)),
                        ..
                    }) => admission_refusal_response(error),
                    Ok(OwnedH2HopCompletion {
                        hop: ServerHopOutcome::DeadlineExceeded,
                        ..
                    }) => Some(
                        Response::new(
                            503,
                            "Service Unavailable",
                            HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC.as_bytes().to_vec(),
                        )
                        .into_h2_response(),
                    ),
                    Ok(OwnedH2HopCompletion {
                        hop:
                            ServerHopOutcome::Cancelled
                            | ServerHopOutcome::ConnectionLost
                            | ServerHopOutcome::Ok(StreamingHopResponse::Produced(_)),
                        ..
                    }) => None,
                    _ => Some(invalid_h2_response_fallback()),
                };
                FunnelItem::StreamingDone {
                    stream_id,
                    response,
                    guard: Arc::clone(&guard),
                    suppress_response_body,
                }
            };
            // Cleanup publication happens only after the request retirement
            // barrier above; a cancelled request or coordinator Cx must not
            // drop terminal cleanup and strand `ActiveProducedBody` / in-flight
            // credit.
            if let Ok(permit) = reserve_funnel_cleanup(&response_sender, &cx).await {
                let posted = permit.try_send(item).is_ok();
                posted_by_coordinator.store(posted, Ordering::Release);
            }
        };
        let coordinator = match owner {
            Some(owner) => owner
                .spawn(coordinator)
                .map(|handle| StreamingCoordinator::Owned {
                    handle,
                    owner: owner.clone(),
                }),
            None => runtime
                .try_spawn(async move {
                    if let Some(cx) = Cx::current() {
                        coordinator(cx).await;
                    }
                })
                .map(|handle| StreamingCoordinator::Root(Box::pin(CatchUnwind { inner: handle }))),
        };
        let coordinator = match coordinator {
            Ok(coordinator) => coordinator,
            Err(_) => {
                conn.reset_stream(stream_id, ErrorCode::RefusedStream);
                return false;
            }
        };
        self.reserved_bytes = reserved;
        self.entries.insert(
            stream_id,
            LiveRequest {
                publication: Some(publication),
                source: None,
                coordinator: Some(coordinator),
                pending_data: std::collections::VecDeque::with_capacity(config.wire_credit()),
                pending_trailers: None,
                total_bytes: 0,
                declared_length,
                max_body_size,
                connect_tunnel,
                end_stream,
                finished: false,
                abandoned: false,
                failed: false,
                completion_seen: false,
                failure,
                completion_posted,
            },
        );
        true
    }

    pub(super) fn data(
        &mut self,
        stream_id: u32,
        data: Bytes,
        end_stream: bool,
        conn: &mut Connection,
    ) {
        let Some(entry) = self.entries.get_mut(&stream_id) else {
            return;
        };
        if entry.failed || entry.abandoned {
            return;
        }
        let Some(total) = entry.total_bytes.checked_add(data.len() as u64) else {
            entry.fail(IncomingBodyError::AccountingOverflow);
            conn.reset_stream(stream_id, ErrorCode::EnhanceYourCalm);
            return;
        };
        let error = if total > entry.max_body_size {
            Some(IncomingBodyError::BodyTooLarge {
                actual: Some(total),
                limit: entry.max_body_size,
            })
        } else if entry
            .declared_length
            .is_some_and(|length| total > length || (end_stream && total != length))
        {
            Some(IncomingBodyError::BadContentLength)
        } else if entry.pending_data.len().saturating_add(data.len())
            > self.dispatch.config.wire_credit()
        {
            Some(IncomingBodyError::AccountingOverflow)
        } else {
            None
        };
        if let Some(error) = error {
            let code = body_error_code(&error);
            entry.fail(error);
            conn.reset_stream(stream_id, code);
            return;
        }
        entry.total_bytes = total;
        entry.pending_data.extend(data.iter().copied());
        entry.end_stream = end_stream;
    }

    pub(super) fn trailers(
        &mut self,
        stream_id: u32,
        headers: Vec<Header>,
        end_stream: bool,
        conn: &mut Connection,
    ) {
        let Some(entry) = self.entries.get_mut(&stream_id) else {
            return;
        };
        if entry.failed || entry.abandoned {
            return;
        }
        let checked = (|| {
            if entry.connect_tunnel
                || !end_stream
                || entry.end_stream
                || entry.pending_trailers.is_some()
            {
                return Err(IncomingBodyError::BadHeader);
            }
            if entry
                .declared_length
                .is_some_and(|length| length != entry.total_bytes)
            {
                return Err(IncomingBodyError::BadContentLength);
            }
            let bytes = headers
                .iter()
                .try_fold(0usize, |total, header| {
                    total
                        .checked_add(header.name.len())?
                        .checked_add(header.value.len())?
                        .checked_add(4)
                })
                .ok_or(IncomingBodyError::AccountingOverflow)?;
            if bytes > REQUEST_CHUNK_BYTES {
                return Err(IncomingBodyError::TrailersTooLarge);
            }
            let mut trailers = HeaderMap::new();
            for header in headers {
                crate::http::h1::codec::validate_header_field(&header.name, &header.value)
                    .map_err(|_| IncomingBodyError::BadHeader)?;
                if crate::http::h1::codec::is_forbidden_trailer(&header.name) {
                    return Err(IncomingBodyError::BadHeader);
                }
                let name = HeaderName::from_string(&header.name);
                let value = HeaderValue::from_bytes(header.value.as_bytes());
                trailers.append(name, value);
            }
            Ok(trailers)
        })();
        match checked {
            Ok(trailers) => {
                entry.pending_trailers = Some(trailers);
                entry.end_stream = true;
            }
            Err(error) => {
                let code = body_error_code(&error);
                entry.fail(error);
                conn.reset_stream(stream_id, code);
            }
        }
    }

    pub(super) fn poll(&mut self, conn: &mut Connection, poll_cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        for (&stream_id, entry) in &mut self.entries {
            match entry.poll(poll_cx) {
                Ok((progress, consumed)) => {
                    progressed |= progress;
                    if consumed != 0 {
                        match u32::try_from(consumed).ok().and_then(|bytes| {
                            conn.release_stream_receive_capacity(stream_id, bytes).ok()
                        }) {
                            Some(()) => {
                                self.credit_released.push(stream_id);
                                progressed = true;
                            }
                            None => {
                                entry.fail(IncomingBodyError::AccountingOverflow);
                                conn.reset_stream(stream_id, ErrorCode::InternalError);
                                progressed = true;
                            }
                        }
                    }
                }
                Err(IncomingBodyError::ConsumerDropped) => {
                    entry.abandon(IncomingBodyError::ConsumerDropped);
                    progressed = true;
                }
                // The request Cx was cancelled, as by a gRPC deadline or
                // service cancel. That stops input, not the stream: the
                // handler or its producer may still commit a response or
                // terminal trailers, and the response path ends the stream.
                Err(error @ IncomingBodyError::Cancelled { .. }) => {
                    entry.abandon(error);
                    progressed = true;
                }
                Err(error) => {
                    let code = body_error_code(&error);
                    entry.fail(error);
                    conn.reset_stream(stream_id, code);
                    progressed = true;
                }
            }
        }
        progressed
    }

    pub(super) fn complete(
        &mut self,
        stream_id: u32,
        conn: &mut Connection,
        poll_cx: &mut Context<'_>,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(&stream_id) else {
            return false;
        };
        if let Some(publication) = &mut entry.publication
            && let Ok(publication) = publication.try_recv()
        {
            entry.receive_publication(publication);
        }
        if !entry.failed {
            if let Some(source) = &entry.source
                && let Poll::Ready(Err(error)) = source.writer.poll_consumer_dropped(poll_cx)
            {
                if matches!(
                    error,
                    IncomingBodyError::ConsumerDropped | IncomingBodyError::Cancelled { .. }
                ) {
                    entry.abandon(error);
                } else {
                    let code = body_error_code(&error);
                    entry.fail(error);
                    conn.reset_stream(stream_id, code);
                }
            }
        }
        entry.completion_seen = true;
        if let Some(source) = &mut entry.source {
            source.cancel_on_drop = false;
        }
        if !entry.failed && !entry.end_stream {
            self.early_response_stops.insert(stream_id);
        }
        !entry.failed
    }

    pub(super) fn after_flush(
        &mut self,
        conn: &mut Connection,
        response_guards: &HashMap<u32, Arc<InFlightRequestGuard>>,
        produced_bodies: &BTreeMap<u32, ActiveProducedBody>,
    ) -> bool {
        let reservation = self
            .dispatch
            .config
            .reservation()
            .expect("validated reservation");
        self.entries.retain(|_, entry| {
            if entry.completion_seen && entry.coordinator.is_none() {
                self.reserved_bytes = self.reserved_bytes.saturating_sub(reservation);
                false
            } else {
                true
            }
        });
        let mut reset_queued = false;
        self.early_response_stops.retain(|stream_id| {
            if response_guards.contains_key(stream_id) || produced_bodies.contains_key(stream_id) {
                return true;
            }
            // A failed producer or a drain timeout may already have reset the
            // stream. A second RST_STREAM would land on a closed stream
            // (br-asupersync-jz8jfr).
            if conn
                .stream(*stream_id)
                .is_none_or(|stream| stream.state().is_closed())
            {
                return false;
            }
            conn.reset_stream(*stream_id, ErrorCode::NoError);
            reset_queued = true;
            false
        });
        reset_queued
    }

    /// Fail every request except those in `ended`, then wait until these have
    /// returned and closed their regions.
    ///
    /// The caller bounds the wait. [`Self::close`] cancels what still runs.
    pub(super) async fn retire_ended(&mut self, ended: &[u32], error: &IncomingBodyError) {
        for (stream_id, entry) in &mut self.entries {
            if !ended.contains(stream_id) {
                entry.fail(error.clone());
            }
        }
        std::future::poll_fn(|poll_cx| {
            for stream_id in ended {
                let Some(entry) = self.entries.get_mut(stream_id) else {
                    continue;
                };
                // Also hands over input that the handler had not read yet.
                loop {
                    match entry.poll(poll_cx) {
                        Ok((false, 0)) => break,
                        Ok(_) => {}
                        // The handler is done with its request body.
                        Err(error) => entry.abandon(error),
                    }
                }
                if entry.coordinator.is_none() {
                    entry.completion_seen = true;
                    if let Some(source) = &mut entry.source {
                        source.cancel_on_drop = false;
                    }
                    self.entries.remove(stream_id);
                }
            }
            if ended.iter().any(|id| self.entries.contains_key(id)) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    pub(super) async fn close(&mut self, error: IncomingBodyError) {
        // Cancel every coordinator before awaiting any one. This also reaches
        // admissions that have not yet published a request body owner.
        for entry in self.entries.values_mut() {
            entry.fail(error.clone());
        }
        for entry in self.entries.values_mut() {
            if let Some(mut coordinator) = entry.coordinator.take() {
                let _ = std::future::poll_fn(|cx| coordinator.poll_completion(cx)).await;
            }
        }
    }
}

fn admission_refusal_response(error: IncomingBodyAdmissionError) -> Option<Http2Response> {
    let response = match error {
        IncomingBodyAdmissionError::Policy(_) => {
            Response::new(413, "Payload Too Large", Vec::new())
        }
        IncomingBodyAdmissionError::Cancelled {
            kind: CancelKind::Deadline | CancelKind::Timeout,
        } => Response::new(
            503,
            "Service Unavailable",
            HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC.as_bytes().to_vec(),
        ),
        IncomingBodyAdmissionError::Cancelled { .. } => return None,
        IncomingBodyAdmissionError::Runtime(_) | IncomingBodyAdmissionError::RuntimeRequired => {
            Response::new(
                503,
                "Service Unavailable",
                b"request body admission unavailable".to_vec(),
            )
        }
    };
    Some(response.into_h2_response())
}

fn body_error_code(error: &IncomingBodyError) -> ErrorCode {
    match error {
        IncomingBodyError::BadContentLength
        | IncomingBodyError::BadHeader
        | IncomingBodyError::InvalidHeaderName
        | IncomingBodyError::InvalidHeaderValue
        | IncomingBodyError::BadChunkedEncoding => ErrorCode::ProtocolError,
        IncomingBodyError::BodyTooLarge { .. }
        | IncomingBodyError::TrailersTooLarge
        | IncomingBodyError::AccountingOverflow
        | IncomingBodyError::QueueFrameTooLarge { .. } => ErrorCode::EnhanceYourCalm,
        _ => ErrorCode::Cancel,
    }
}
