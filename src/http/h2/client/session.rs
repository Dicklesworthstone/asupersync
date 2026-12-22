//! Explicitly driven, bounded multiplexing over one HTTP/2 connection.
//!
//! The connection owner is separate from its request handles. There is no
//! implicit task, connection replacement, or replay. This supplies the native
//! client side of parity contract C14.3 and the request-isolation requirements
//! of `br-asupersync-server-stack-hardening-eeexl1`.

use super::{
    Arc, AsyncRead, AsyncWrite, Bytes, CancelReason, Cancellation, ConnectionState, Cx, DATA_CHUNK,
    Duration, ErrorCode, Frame, Future, H2Error, Header, Http2Client, Http2ClientError,
    Http2ClientIo, Http2Conn, Http2RequestBuilder, Http2Response, Method, Mutex, NonZeroUsize,
    Origin, OwnedSemaphorePermit, POLL_STEPS, ParsedUrl, Pin, Poll, PreparedRequest, ReceivedFrame,
    RequestControl, ResponseState, Scheme, Semaphore, Stream, budget_now, fmt, invalid, io,
    is_overhead_frame, poll_fn, protocol, require_native_io,
};
#[cfg(feature = "http2-streaming")]
use super::{Waker, header_size};
use crate::channel::{mpsc, oneshot};
use std::collections::{BTreeMap, VecDeque};
use std::task::Context;

#[cfg(feature = "http2-streaming")]
mod streaming;
#[cfg(feature = "http2-streaming")]
pub use streaming::{Http2SessionBody, Http2SessionStreamingResponse};
#[cfg(feature = "http2-streaming")]
use streaming::StreamingState;

/// Memory and concurrency admission for one multiplexed connection.
#[derive(Debug, Clone, Copy)]
pub struct Http2SessionConfig {
    /// Maximum simultaneously open request streams. The peer's advertised
    /// limit can reduce this, including to zero, without failing queued calls.
    pub max_concurrent_streams: NonZeroUsize,
    /// Maximum admitted requests, including requests waiting for peer credit,
    /// active streams, and completed responses not yet observed by their caller.
    /// Further callers wait in FIFO semaphore order before joining the queue.
    pub max_admitted_requests: NonZeroUsize,
}

impl Default for Http2SessionConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: NonZeroUsize::new(16).expect("nonzero"),
            max_admitted_requests: NonZeroUsize::new(32).expect("nonzero"),
        }
    }
}

impl Http2SessionConfig {
    fn validate(self) -> Result<Self, Http2ClientError> {
        if self.max_concurrent_streams > self.max_admitted_requests {
            return Err(invalid("session stream limit exceeds its admission limit"));
        }
        if self.max_admitted_requests.get() > u32::MAX as usize {
            return Err(invalid("session admission limit exceeds HTTP/2 stream space"));
        }
        Ok(self)
    }
}

struct Shared {
    admission: Arc<Semaphore>,
    closed: Mutex<Option<Arc<Http2ClientError>>>,
}

impl Shared {
    fn seal(&self, error: Http2ClientError) {
        let error = Arc::new(error);
        {
            let mut closed = self.closed.lock();
            if closed.is_none() {
                *closed = Some(error);
            }
        }
        // Closing a gate runs arbitrary wake callbacks; never do it under the
        // status lock. It wakes capacity waiters even if the driver is dropped.
        self.admission.close();
    }

    fn error(&self) -> Http2ClientError {
        let reason = self.closed.lock().clone();
        reason.map_or_else(closed_error, |error| copy_error(&error))
    }

    fn is_closed(&self) -> bool {
        self.closed.lock().is_some()
    }
}

/// Clonable request handle for one origin and one explicitly driven transport.
///
/// Poll the paired [`Http2SessionDriver`] concurrently with requests, in a
/// caller-owned task or combinator. Requests make no wire progress otherwise.
/// All URLs must have the session's scheme, host, and port. Redirects, retries,
/// reconnects, and cross-origin connection coalescing are not implicit.
///
/// Request timeout, body limits, and header validation come from the client.
/// The session config supplies its own concurrency and admission limits; the
/// legacy client's idle pool and independent-exchange admission are not used.
/// The client's overhead-frame cap applies to the session's entire lifetime.
///
/// The admission count covers queued, active, and completed-but-unobserved
/// calls. Each admits at most the configured request and response body limits
/// plus bounded headers; caller-owned `Bytes` backing allocations and requests
/// still waiting to be admitted are outside that retained-payload bound.
#[derive(Clone)]
pub struct Http2Session {
    client: Http2Client,
    origin: Origin,
    sender: mpsc::Sender<PendingRequest>,
    shared: Arc<Shared>,
}

impl fmt::Debug for Http2Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2Session")
            .field("origin", &self.origin)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Http2Session {
    /// Prepare a bounded request to an absolute URL on this session's origin.
    #[must_use]
    pub fn request(&self, method: Method, url: impl Into<String>) -> Http2SessionRequestBuilder {
        Http2SessionRequestBuilder {
            session: self.clone(),
            request: self.client.request(method, url),
        }
    }

    /// Prepare a GET request to an absolute URL on this session's origin.
    #[must_use]
    pub fn get(&self, url: impl Into<String>) -> Http2SessionRequestBuilder {
        self.request(Method::Get, url)
    }

    /// Prepare a POST request to an absolute URL on this session's origin.
    #[must_use]
    pub fn post(&self, url: impl Into<String>) -> Http2SessionRequestBuilder {
        self.request(Method::Post, url)
    }

    /// Stop new admissions and drain calls already queued or active.
    ///
    /// The driver must continue being polled. Once admitted calls finish, it
    /// flushes GOAWAY and shuts down the transport. Request deadlines and the
    /// driver's owning Cx bound the drain. The client's timeout also bounds
    /// final drain/shutdown once the driver observes closure. Dropping the
    /// driver aborts it.
    pub fn close(&self) {
        self.shared.seal(closed_error());
        self.sender.wake_receiver();
    }

    /// Whether new requests are refused. Admitted streams may still be draining.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed() || self.sender.is_closed()
    }
}

/// Request on a shared HTTP/2 session, with buffered or streamed body delivery.
#[derive(Debug)]
pub struct Http2SessionRequestBuilder {
    session: Http2Session,
    request: Http2RequestBuilder,
}

impl Http2SessionRequestBuilder {
    /// Append a regular header, using the normal HTTP/2 client's validation.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request = self.request.header(name, value);
        self
    }

    /// Set the buffered upload, subject to the client's request-body limit.
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.request = self.request.body(body);
        self
    }

    /// Shorten the total timeout, including local and peer admission waits.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.request = self.request.timeout(timeout);
        self
    }

    /// Further limit the total response DATA bytes for this request.
    ///
    /// This can only tighten the session's configured response-body limit;
    /// repeated calls retain the smallest limit. Zero permits an empty body.
    /// The driver enforces the bound before retaining each DATA frame, for
    /// both buffered and streaming responses, including bytes already consumed
    /// by a streaming caller. Exceeding it fails and resets only this stream.
    #[must_use]
    pub fn max_response_body(mut self, limit: usize) -> Self {
        self.request.client.max_response_body =
            self.request.client.max_response_body.min(limit);
        self
    }

    /// Admit and observe this request while the session driver runs concurrently.
    ///
    /// Before admission, cancellation produces no request frames. After
    /// admission, the driver observes the request's deadline and cancellation
    /// independently of caller polling. Dropping this future abandons its
    /// result and wakes the driver to reset only this stream. Already-sent
    /// effects cannot be recalled; requests are never replayed automatically.
    pub async fn send(self, cx: &Cx) -> Result<Http2Response, Http2ClientError> {
        self.send_response(cx, ResponseMode::Buffered).await?.result
    }

    /// Keep the final HEADERS frame's END_STREAM bit for protocols with a
    /// trailers-only response. An empty body can also come from an empty DATA
    /// frame or an empty trailing field section, so it cannot supply this bit.
    pub(crate) async fn send_with_header_boundary(
        self,
        cx: &Cx,
    ) -> Result<(Http2Response, bool), Http2ClientError> {
        let completed = self.send_response(cx, ResponseMode::Buffered).await?;
        Ok((completed.result?, completed.headers_end_stream))
    }

    /// Return final response headers without buffering the complete body.
    ///
    /// The session driver continues both the buffered upload and response
    /// independently. A slow body consumer withholds only its stream's receive
    /// credit; sibling requests and connection control frames keep progressing.
    /// Dropping the returned body resets only this request. The original total
    /// deadline and cancellation remain active until its response ends.
    #[cfg(feature = "http2-streaming")]
    pub async fn send_streaming(self, cx: &Cx) -> Result<Http2SessionStreamingResponse, Http2ClientError> {
        self.send_response(cx, ResponseMode::Streaming).await?.into_streaming()
    }

    /// Stream an owned upload and receive response headers before its body ends.
    ///
    /// The session driver polls the producer under the request's restricted
    /// context. It retains at most one producer DATA frame and emits bounded
    /// chunks as the peer grants stream and connection credit. A parked
    /// producer or exhausted stream window does not block sibling requests.
    /// Caller-owned producer buffers remain outside the session's allocation
    /// bound; the configured total request-body limit is still enforced.
    ///
    /// An exact size hint supplies Content-Length. Explicit lengths are checked
    /// against actual DATA and EOF, and one final trailer frame is supported.
    /// The producer need not be Unpin, but it and its buffers must be Send and
    /// 'static because the independently owned driver consumes them. The
    /// producer is never retried. A nonempty buffered body is rejected.
    ///
    /// Producer polling, buffer access, and destruction retain the request
    /// owner's context, including when this future is dropped before polling.
    /// Producer errors reset only this stream. A panic propagates through the
    /// driver; a driver resumed after a panic retires the entire connection.
    #[cfg(feature = "http2-streaming")]
    pub fn send_with_body<B>(
        self,
        cx: &Cx,
        source: B,
    ) -> impl Future<Output = Result<Http2SessionStreamingResponse, Http2ClientError>> + use<B>
    where
        B: crate::http::body::Body + Send + 'static,
        B::Data: Send + 'static,
        B::Error: fmt::Display,
    {
        let source = super::streaming::SourceOwner::new(cx, source);
        let cx = cx.clone();
        async move {
            if !self.request.body.is_empty() {
                return Err(invalid("streaming request also has a buffered body"));
            }
            let prepared = self.request.prepare_for_length(source.size_hint().exact())?;
            let upload = streaming::SessionUpload::new(
                source,
                prepared.content_length,
                self.request.client.max_request_body,
                header_size(&prepared.headers),
            );
            self.send_prepared(
                &cx, ResponseMode::Streaming, prepared, RequestBody::Streaming(Box::new(upload)),
            ).await?.into_streaming()
        }
    }

    async fn send_response(mut self, cx: &Cx, mode: ResponseMode) -> Result<Completed, Http2ClientError> {
        let prepared = self.request.prepare()?;
        let body = RequestBody::Buffered(std::mem::take(&mut self.request.body));
        self.send_prepared(cx, mode, prepared, body).await
    }

    async fn send_prepared(
        self, cx: &Cx, mode: ResponseMode, prepared: PreparedRequest, body: RequestBody,
    ) -> Result<Completed, Http2ClientError> {
        if session_origin(&prepared.url) != self.session.origin {
            return Err(invalid("request URL differs from the HTTP/2 session origin"));
        }
        if self.session.is_closed() {
            return Err(self.session.shared.error());
        }
        let timeout = self.request.timeout
            .unwrap_or(self.request.client.timeout)
            .min(self.request.client.timeout);
        let mut control = RequestControl::new(cx, timeout);
        let acquire = crate::sync::semaphore::OwnedAcquireFuture::new_uncancelable(
            Arc::clone(&self.session.shared.admission), 1,
        );
        let credit = control.drive(async {
            acquire.await.map_err(|_| self.session.shared.error())
        }).await?;
        // Admission can invoke custom wakers. Recheck the owner before the
        // synchronous queue commit; no await separates commit and observation.
        poll_fn(|task| Poll::Ready(control.check(task))).await?;
        if self.session.is_closed() {
            return Err(self.session.shared.error());
        }
        let (sender, mut receiver) = oneshot::channel();
        let mut pending = PendingRequest {
            request: prepared,
            body,
            response_limit: self.request.client.max_response_body,
            control,
            sender: Some(sender),
            credit: Some(credit),
            #[cfg(feature = "http2-streaming")]
            streaming: None,
        };
        pending.set_mode(mode);
        self.session.sender.try_send(pending)
            .map_err(|_| self.session.shared.error())?;
        let completed = poll_fn(|task| receiver.poll_recv_uninterruptible(task))
            .await
            .map_err(|_| self.session.shared.error())?;
        Ok(completed)
    }
}

enum ResponseMode {
    Buffered,
    #[cfg(feature = "http2-streaming")]
    Streaming,
}

enum RequestBody {
    Buffered(Bytes),
    #[cfg(feature = "http2-streaming")]
    Streaming(Box<dyn streaming::UploadSource>),
}

enum UploadStep {
    Data(Bytes, bool),
    #[cfg(feature = "http2-streaming")]
    Trailers(Vec<Header>),
    #[cfg(feature = "http2-streaming")]
    Progress,
    Finished,
}

impl RequestBody {
    fn initially_empty(&self) -> bool {
        matches!(self, Self::Buffered(bytes) if bytes.is_empty())
    }

    fn complete(&self, sent: usize) -> bool {
        match self {
            Self::Buffered(bytes) => sent == bytes.len(),
            #[cfg(feature = "http2-streaming")]
            Self::Streaming(source) => source.is_done(),
        }
    }

    fn poll_upload(
        &mut self, _task: &mut Context<'_>, sent: &mut usize, capacity: usize,
    ) -> Poll<Result<UploadStep, Http2ClientError>> {
        match self {
            Self::Buffered(bytes) => {
                let length = capacity.min(DATA_CHUNK).min(bytes.len() - *sent);
                if *sent == bytes.len() { return Poll::Ready(Ok(UploadStep::Finished)); }
                if length == 0 { return Poll::Pending; }
                let end = *sent + length;
                let data = bytes.slice(*sent..end);
                *sent = end;
                Poll::Ready(Ok(UploadStep::Data(data, end == bytes.len())))
            }
            #[cfg(feature = "http2-streaming")]
            Self::Streaming(source) => source.poll_upload(_task, capacity.min(DATA_CHUNK)),
        }
    }
}

struct PendingRequest {
    request: PreparedRequest,
    body: RequestBody,
    response_limit: usize,
    control: RequestControl,
    sender: Option<oneshot::Sender<Completed>>,
    credit: Option<OwnedSemaphorePermit>,
    #[cfg(feature = "http2-streaming")]
    streaming: Option<Arc<StreamingState>>,
}

struct Completed {
    result: Result<Http2Response, Http2ClientError>,
    headers_end_stream: bool,
    // A completed, unobserved response still occupies bounded admission.
    _credit: Option<OwnedSemaphorePermit>,
    #[cfg(feature = "http2-streaming")]
    body: Option<Http2SessionBody>,
    #[cfg(feature = "http2-streaming")]
    _streaming_credit: Option<Arc<StreamingState>>,
}

#[cfg(feature = "http2-streaming")]
impl Completed {
    fn into_streaming(self) -> Result<Http2SessionStreamingResponse, Http2ClientError> {
        let response = self.result?;
        let body = self.body.ok_or_else(|| protocol("streaming response has no body owner"))?;
        Ok(Http2SessionStreamingResponse { status: response.status, headers: response.headers, body })
    }
}

impl PendingRequest {
    fn set_mode(&mut self, mode: ResponseMode) {
        match mode {
            ResponseMode::Buffered => {}
            #[cfg(feature = "http2-streaming")]
            ResponseMode::Streaming => {
                self.streaming = Some(Arc::new(StreamingState::new(
                    self.credit.take().expect("new request admission credit"),
                )));
            }
        }
    }

    fn stop(&mut self, task: &mut Context<'_>) -> Option<Http2ClientError> {
        if self.sender.as_mut().is_some_and(|sender| sender.poll_closed(task).is_ready()) {
            return Some(Http2ClientError::Cancelled(CancelReason::user(
                "HTTP/2 session request future dropped",
            )));
        }
        #[cfg(feature = "http2-streaming")]
        if self.streaming.as_ref().is_some_and(|state| state.register_driver(task)) {
            return Some(Http2ClientError::Cancelled(CancelReason::user(
                "HTTP/2 session response body dropped",
            )));
        }
        self.control.check(task).err()
    }

    fn complete(self, result: Result<Http2Response, Http2ClientError>) {
        self.complete_with_boundary(result, false);
    }

    fn complete_with_boundary(
        mut self,
        result: Result<Http2Response, Http2ClientError>,
        headers_end_stream: bool,
    ) {
        #[cfg(feature = "http2-streaming")]
        let streaming = self.streaming.take();
        #[cfg(feature = "http2-streaming")]
        if let Some(streaming) = &streaming {
            streaming.finish(match &result {
                Ok(response) => Ok(response.trailers.clone()),
                Err(error) => Err(copy_error(error)),
            });
        }
        // Result publication must not be vetoed by the failed request's Cx.
        if let Some(sender) = self.sender.take() {
            let _ = sender.send_blocking(Completed {
                result,
                headers_end_stream,
                _credit: self.credit.take(),
                #[cfg(feature = "http2-streaming")]
                body: None,
                #[cfg(feature = "http2-streaming")]
                _streaming_credit: streaming,
            });
        }
    }

    #[cfg(feature = "http2-streaming")]
    fn publish_head(&mut self, response: &mut ResponseState, end_stream: bool) {
        let Some(streaming) = &self.streaming else { return; };
        let Some(sender) = self.sender.take() else { return; };
        let body = Http2SessionBody::new(Arc::clone(streaming), response, end_stream);
        let head = Http2Response {
            status: response.response.status,
            headers: std::mem::take(&mut response.response.headers),
            trailers: Vec::new(), body: Bytes::new(),
        };
        let _ = sender.send_blocking(Completed {
            result: Ok(head),
            headers_end_stream: end_stream,
            _credit: None,
            body: Some(body),
            _streaming_credit: None,
        });
    }
}

#[cfg(feature = "http2-streaming")]
impl Drop for PendingRequest {
    fn drop(&mut self) {
        // A producer destructor can panic while the driver drains its other
        // requests. Publish a terminal body error before any producer field
        // is destroyed, even for entries retired only by unwinding a drain.
        if let Some(streaming) = &self.streaming {
            streaming.finish(Err(closed_error()));
        }
    }
}

struct ActiveRequest {
    pending: PendingRequest,
    sent: usize,
    response: ResponseState,
}

enum ResponseInput {
    Headers(Vec<Header>, bool),
    Data(Bytes, bool),
}

impl ActiveRequest {
    fn receive(&mut self, input: ResponseInput) -> Result<bool, Http2ClientError> {
        match input {
            ResponseInput::Headers(headers, end) => self.response.headers(headers, end),
            ResponseInput::Data(data, end) => {
                #[cfg(feature = "http2-streaming")]
                if let Some(streaming) = &self.pending.streaming {
                    self.response.record_data(data.len())?;
                    let done = if end { self.response.finish()? } else { false };
                    streaming.push(&data);
                    return Ok(done);
                }
                self.response.data(&data, end)
            }
        }
    }
}

/// Connection owner for a multiplexed [`Http2Session`].
///
/// This future must be polled concurrently with requests. It finishes after
/// all request handles are dropped or [`Http2Session::close`] seals admission,
/// and the admitted calls and final transport shutdown complete. Peer GOAWAY
/// drains accepted streams and refuses the others without replay. A fatal
/// connection error completes every outstanding call with the same cause.
///
/// Dropping the driver closes admission, wakes request/capacity waiters, drops
/// the transport, and fails outstanding calls. It does not perform async I/O
/// from Drop or claim graceful shutdown. Cancelling the driver's owner Cx
/// affects the entire session; cancelling a request Cx affects its calls,
/// leaving calls with independent contexts and the transport alive.
#[must_use = "the session and its requests progress only while the driver is polled"]
pub struct Http2SessionDriver<T> {
    conn: Option<Http2Conn<T>>,
    control: Option<RequestControl>,
    poller: Option<Cancellation>,
    native: bool,
    incoming: mpsc::Receiver<PendingRequest>,
    pending: VecDeque<PendingRequest>,
    active: BTreeMap<u32, ActiveRequest>,
    shared: Arc<Shared>,
    config: Http2SessionConfig,
    response_limit: usize,
    last_upload: u32,
    poisoned: bool,
    incoming_closed: bool,
    peer_goaway: Option<(u32, ErrorCode)>,
    finishing: bool,
    read_closed: bool,
    drain_timeout: Duration,
    drain_started: bool,
    #[cfg(any(test, feature = "test-internals"))]
    between_seal_and_poll_recv_hook: Option<Box<dyn FnMut() + Send>>,
}

impl<T> fmt::Debug for Http2SessionDriver<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2SessionDriver")
            .field("queued", &self.pending.len())
            .field("active", &self.active.len())
            .field("retired", &self.conn.is_none())
            .finish_non_exhaustive()
    }
}

impl Http2Client {
    /// Start a multiplexed session over a fresh caller-supplied transport.
    ///
    /// Setup writes the HTTP/2 preface within the client's timeout; the returned
    /// driver sends SETTINGS and waits for the peer's settings before opening
    /// streams. The URL fixes the session origin and is not dialed. Supplying
    /// TLS makes the caller responsible for certificate and h2 ALPN checks.
    /// Setup failure/cancellation drops the supplied transport. No task is spawned.
    pub async fn session_on<T>(
        &self,
        cx: &Cx,
        origin_url: impl Into<String>,
        transport: T,
        config: Http2SessionConfig,
    ) -> Result<(Http2Session, Http2SessionDriver<T>), Http2ClientError>
    where T: AsyncRead + AsyncWrite + Unpin,
    {
        let config = config.validate()?;
        let prepared = self.get(origin_url).prepare()?;
        let lifetime = RequestControl::new(cx, Duration::MAX);
        let mut setup = RequestControl::new(cx, self.timeout);
        let conn = setup.drive(Http2Conn::start(
            transport, self.max_response_body, self.max_overhead_frames,
        )).await?;
        Ok(self.make_session(prepared.url, config, lifetime, conn, false))
    }

    /// Resolve, dial, and negotiate a native multiplexed session for one origin.
    ///
    /// Uses this client's DNS/Happy Eyeballs/TLS policy and verifies h2 ALPN.
    /// One setup deadline covers resolution, connection, TLS, and the preface.
    /// Later requests have their own total deadlines. The returned driver owns
    /// the supplied Cx's cancellation and budget for the session lifetime.
    pub async fn connect_session(
        &self,
        cx: &Cx,
        origin_url: impl Into<String>,
        config: Http2SessionConfig,
    ) -> Result<(Http2Session, Http2SessionDriver<Http2ClientIo>), Http2ClientError> {
        let config = config.validate()?;
        let prepared = self.get(origin_url).prepare()?;
        self.validate_native_target(cx, &prepared.url)?;
        let lifetime = RequestControl::new(cx, Duration::MAX);
        let mut setup = RequestControl::new(cx, self.timeout);
        let conn = {
            let mut operation = std::pin::pin!(cx.with_ambient(async {
                let transport = self.connect_transport(cx, &prepared.url).await?;
                Http2Conn::start(transport, self.max_response_body, self.max_overhead_frames).await
            }));
            setup.drive(poll_fn(|task| {
                require_native_io(cx)?;
                operation.as_mut().poll(task)
            })).await?
        };
        Ok(self.make_session(prepared.url, config, lifetime, conn, true))
    }

    fn make_session<T>(
        &self,
        url: ParsedUrl,
        config: Http2SessionConfig,
        control: RequestControl,
        mut conn: Http2Conn<T>,
        native: bool,
    ) -> (Http2Session, Http2SessionDriver<T>) {
        conn.connection.set_malformed_header_isolation(true);
        let shared = Arc::new(Shared {
            admission: Arc::new(Semaphore::new(config.max_admitted_requests.get())),
            closed: Mutex::new(None),
        });
        let (sender, incoming) = mpsc::channel(config.max_admitted_requests.get());
        let handle = Http2Session {
            client: self.clone(),
            origin: session_origin(&url),
            sender,
            shared: Arc::clone(&shared),
        };
        let driver = Http2SessionDriver {
            conn: Some(conn), control: Some(control), poller: None, native,
            incoming, pending: VecDeque::new(), active: BTreeMap::new(), shared, config,
            response_limit: self.max_response_body,
            last_upload: 0, poisoned: false, incoming_closed: false, peer_goaway: None, finishing: false, read_closed: false,
            drain_timeout: self.timeout, drain_started: false,
            #[cfg(any(test, feature = "test-internals"))]
            between_seal_and_poll_recv_hook: None,
        };
        (handle, driver)
    }
}

impl<T> Http2SessionDriver<T> {
    /// Install a test-only callback invoked inside `poll_inner` after the
    /// `seal_input()` check and immediately before `incoming.poll_recv()`.
    ///
    /// Exposed under `test-internals` so out-of-crate E2E harnesses (e.g.,
    /// E2E-RT-05) can deterministically exercise the `close()` window between
    /// the seal check and receive-waker registration.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn set_between_seal_and_poll_recv_hook(&mut self, hook: impl FnMut() + Send + 'static) {
        self.between_seal_and_poll_recv_hook = Some(Box::new(hook));
    }

    /// Remove any previously installed between-seal-and-`poll_recv` hook.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn clear_between_seal_and_poll_recv_hook(&mut self) {
        self.between_seal_and_poll_recv_hook = None;
    }

    fn retire(&mut self, error: Http2ClientError) {
        let _owner = self.control.as_ref().map(|control| control.caller.cx.clone().set_current_restricted());
        self.conn = None;
        self.shared.seal(copy_error(&error));
        self.incoming.close();
        while let Ok(pending) = self.incoming.try_recv() {
            pending.complete(Err(copy_error(&error)));
        }
        for pending in self.pending.drain(..) {
            pending.complete(Err(copy_error(&error)));
        }
        for (_, active) in std::mem::take(&mut self.active) {
            active.pending.complete(Err(copy_error(&error)));
        }
        self.control = None;
        self.poller = None;
    }

    fn check_owner(&mut self, task: &mut Context<'_>) -> Result<(), Http2ClientError> {
        let control = self.control.as_mut().ok_or_else(closed_error)?;
        if self.native {
            require_native_io(&control.caller.cx)?;
        }
        let current = Cx::current().filter(|current| {
            !Arc::ptr_eq(&current.inner, &control.caller.cx.inner)
                && !control.ambient.as_ref().is_some_and(|guard| Arc::ptr_eq(&current.inner, &guard.cx.inner))
        });
        if let Some(current) = current {
            if self.poller.as_ref().is_none_or(|guard| !Arc::ptr_eq(&guard.cx.inner, &current.inner)) {
                self.poller = Some(Cancellation::new(current));
            }
        } else {
            self.poller = None;
        }
        if let Some(poller) = &mut self.poller {
            poller.register(task.waker());
            poller.check()?;
            if let Some(deadline) = poller.cx.budget().deadline {
                let remaining = deadline.as_nanos().saturating_sub(budget_now(&poller.cx).as_nanos());
                let deadline = control.now().saturating_add_nanos(remaining);
                if deadline < control.deadline {
                    control.deadline = deadline;
                    control.sleep.reset(deadline);
                }
            }
        }
        control.check(task)
    }

    fn finish_stream(&mut self, id: u32, result: Result<Http2Response, Http2ClientError>, reset: bool) {
        if let Some(active) = self.active.remove(&id) {
            if reset && let Some(conn) = &mut self.conn {
                // Active entries are published only after their first HEADERS
                // entered Framed. Its partial prefix and any CONTINUATION
                // finish before Connection emits this reset.
                conn.connection.reset_stream(id, ErrorCode::Cancel);
            }
            active.pending.complete(result);
        }
    }

    fn reap_cancelled(&mut self, task: &mut Context<'_>) -> bool {
        let mut progress = false;
        let mut index = 0;
        while index < self.pending.len() {
            if let Some(error) = self.pending[index].stop(task) {
                if let Some(pending) = self.pending.remove(index) {
                    pending.complete(Err(error));
                }
                progress = true;
            } else {
                index += 1;
            }
        }
        let stopped: Vec<_> = self.active.iter_mut().filter_map(|(&id, active)| {
            active.pending.stop(task).map(|error| (id, error))
        }).collect();
        for (id, error) in stopped {
            self.finish_stream(id, Err(error), true);
            progress = true;
        }
        #[cfg(feature = "http2-streaming")]
        {
            let released: Vec<_> = self.active.iter().filter_map(|(&id, active)| {
                active.pending.streaming.as_ref().and_then(|streaming| {
                    let count = streaming.take_released();
                    (count != 0).then_some((id, count))
                })
            }).collect();
            for (id, count) in released {
                let result = self.conn.as_mut().expect("live session connection")
                    .connection.release_stream_receive_capacity(id, count);
                if let Err(error) = result { self.finish_stream(id, Err(error.into()), true); }
                progress = true;
            }
        }
        progress
    }

    fn seal_input(&mut self) {
        if self.shared.is_closed() {
            self.incoming.close();
            if !self.drain_started {
                let control = self.control.as_mut().expect("live control");
                let nanos = u64::try_from(self.drain_timeout.as_nanos()).unwrap_or(u64::MAX);
                let deadline = control.now().saturating_add_nanos(nanos).min(control.deadline);
                control.deadline = deadline;
                control.sleep.reset(deadline);
                self.drain_started = true;
            }
        }
    }
}

impl<T> Http2SessionDriver<T>
where T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_uploads(&mut self, task: &mut Context<'_>) -> Result<bool, Http2ClientError> {
        let conn = self.conn.as_ref().ok_or_else(closed_error)?;
        if conn.connection.has_pending_frames() || !conn.wire.write_buffer().is_empty() {
            return Ok(false);
        }
        // Visit each stream at most once without allocating a temporary list.
        // A Pending producer must not hide another stream's ready upload.
        let mut cursor = self.last_upload;
        for _ in 0..self.active.len() {
            let Some(id) = self.active.range((cursor.saturating_add(1))..)
                .chain(self.active.range(..=cursor)).next().map(|(&id, _)| id)
            else { break; };
            cursor = id;
            let active = self.active.get_mut(&id).expect("upload stream");
            if active.pending.body.complete(active.sent) { continue; }
            if let Some(error) = active.pending.stop(task) {
                self.finish_stream(id, Err(error), true);
                self.last_upload = id;
                return Ok(true);
            }
            let capacity = self.conn.as_ref().expect("live connection")
                .connection.available_send_capacity(id);
            let step = active.pending.body.poll_upload(task, &mut active.sent, capacity);
            // Producer callbacks can request cancellation or advance a virtual
            // clock. No newly produced bytes may enter framing after that.
            if let Some(error) = active.pending.stop(task) {
                self.finish_stream(id, Err(error), true);
                self.last_upload = id;
                return Ok(true);
            }
            match step {
                Poll::Pending | Poll::Ready(Ok(UploadStep::Finished)) => continue,
                Poll::Ready(Err(error)) => self.finish_stream(id, Err(error), true),
                Poll::Ready(Ok(UploadStep::Data(data, end))) => {
                    self.conn.as_mut().expect("live connection")
                        .connection.send_data(id, data, end)?;
                }
                #[cfg(feature = "http2-streaming")]
                Poll::Ready(Ok(UploadStep::Trailers(headers))) => {
                    self.conn.as_mut().expect("live connection")
                        .connection.send_headers(id, headers, true)?;
                }
                #[cfg(feature = "http2-streaming")]
                Poll::Ready(Ok(UploadStep::Progress)) => {}
            }
            self.last_upload = id;
            return Ok(true);
        }
        Ok(false)
    }

    fn receive(&mut self, frame: Frame, task: &mut Context<'_>) -> Result<(), Http2ClientError> {
        let conn = self.conn.as_mut().ok_or_else(closed_error)?;
        if is_overhead_frame(&frame, &conn.connection, &mut conn.settings_acked) {
            if conn.overhead_frames >= conn.max_overhead_frames {
                return Err(H2Error::connection(ErrorCode::EnhanceYourCalm,
                    "HTTP/2 session overhead-frame limit exceeded").into());
            }
            conn.overhead_frames += 1;
        }
        let event = match conn.connection.process_frame(frame) {
            Ok(event) => event,
            Err(error) => {
                if let Some(id) = error.stream_id {
                    conn.connection.reset_stream(id, error.code);
                    self.finish_stream(id, Err(error.into()), false);
                    return Ok(());
                }
                return Err(error.into());
            }
        };
        match event {
            Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                self.response_frame(stream_id, task, ResponseInput::Headers(headers, end_stream));
            }
            Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                self.response_frame(stream_id, task, ResponseInput::Data(data, end_stream));
            }
            Some(ReceivedFrame::Reset { stream_id, error_code }) => {
                self.finish_stream(stream_id, Err(Http2ClientError::Reset(error_code)), false);
            }
            Some(ReceivedFrame::GoAway { last_stream_id, error_code, .. }) => {
                let error = Http2ClientError::GoAway { last_stream_id, error_code };
                if error_code != ErrorCode::NoError {
                    return Err(error);
                }
                self.peer_goaway = Some((last_stream_id, error_code));
                self.shared.seal(copy_error(&error));
                self.incoming.close();
                for pending in self.pending.drain(..) {
                    pending.complete(Err(copy_error(&error)));
                }
                let excluded: Vec<_> = self.active.range((last_stream_id.saturating_add(1))..)
                    .map(|(&id, _)| id).collect();
                for id in excluded {
                    self.finish_stream(id, Err(copy_error(&error)), false);
                }
            }
            Some(_) => return Err(protocol("unexpected HTTP/2 session response event")),
            None => {}
        }
        Ok(())
    }

    fn response_frame(
        &mut self, id: u32, task: &mut Context<'_>,
        input: ResponseInput,
    ) {
        let Some(active) = self.active.get_mut(&id) else {
            // Connection validated this as a legal late frame for a retired
            // stream. Its HPACK and flow-control bookkeeping already ran.
            return;
        };
        let had_final_headers = active.response.response.status != 0;
        let result = if let Some(error) = active.pending.stop(task) {
            Err(error)
        } else {
            active.receive(input)
        };
        #[cfg(feature = "http2-streaming")]
        if let Ok(done) = &result
            && active.pending.streaming.is_some()
            && !had_final_headers
            && active.response.response.status != 0
        {
            if !*done {
                let conn = self.conn.as_mut().expect("live session connection");
                if let Err(error) = conn.connection.defer_stream_receive_window(id) {
                    self.finish_stream(id, Err(error.into()), true);
                    return;
                }
            }
            active.pending.publish_head(&mut active.response, *done);
        }
        match result {
            Ok(false) => {}
            Ok(true) => {
                let active = self.active.remove(&id).expect("response stream retained");
                let conn = self.conn.as_mut().expect("live session connection");
                if !active.pending.body.complete(active.sent)
                    || conn.connection.has_pending_frames_for_stream(id)
                {
                    // An early final response does not authorize continuing an
                    // upload. Framed finishes any already-encoded frame before
                    // the reset; Connection discards later queued stream DATA.
                    conn.connection.reset_stream(id, ErrorCode::Cancel);
                }
                // A successful transition from no final headers directly to
                // complete is precisely a final HEADERS carrying END_STREAM.
                active.pending.complete_with_boundary(
                    Ok(active.response.response),
                    !had_final_headers,
                );
            }
            Err(error) => self.finish_stream(id, Err(error), true),
        }
    }

    fn poll_inner(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Http2ClientError>> {
        self.check_owner(task)?;
        let owner = self.control.as_ref().expect("live control").caller.cx.clone();
        self.seal_input();
        let mut progress = self.reap_cancelled(task);
        for _ in 0..POLL_STEPS {
            self.seal_input();
            self.check_owner(task)?;
            #[cfg(any(test, feature = "test-internals"))]
            if let Some(hook) = self.between_seal_and_poll_recv_hook.as_mut() {
                hook();
            }
            if !self.incoming_closed {
                match self.incoming.poll_recv(&owner, task) {
                    Poll::Ready(Ok(mut pending)) => {
                        progress = true;
                        if let Some(error) = pending.stop(task) {
                            pending.complete(Err(error));
                        } else if let Some((last_stream_id, error_code)) = self.peer_goaway {
                            pending.complete(Err(Http2ClientError::GoAway { last_stream_id, error_code }));
                        } else {
                            self.pending.push_back(pending);
                        }
                    }
                    Poll::Ready(Err(mpsc::RecvError::Disconnected)) => {
                        self.incoming_closed = true;
                        self.shared.seal(closed_error());
                    }
                    Poll::Ready(Err(_)) => {
                        self.check_owner(task)?;
                        return Poll::Ready(Err(closed_error()));
                    }
                    Poll::Pending => {
                        // Re-check session close after registering the receive
                        // waker so a close() that landed between the earlier
                        // seal_input() and poll_recv() cannot park the driver.
                        if self.shared.is_closed() && !self.drain_started {
                            self.seal_input();
                            progress = true;
                        }
                    }
                }
            }

            // Always service inbound frames while output or stream credit is
            // blocked. This lets WINDOW_UPDATE, cancellations, and sibling
            // responses progress independently of an upload.
            let read = if self.read_closed {
                Poll::Pending
            } else {
                let _owner = owner.clone().set_current_restricted();
                Pin::new(&mut self.conn.as_mut().expect("live connection").wire).poll_next(task)
            };
            self.check_owner(task)?;
            match read {
                Poll::Ready(Some(Ok(frame))) => {
                    progress = true;
                    self.receive(frame, task)?;
                }
                Poll::Ready(Some(Err(error))) => {
                    let conn = self.conn.as_mut().expect("live connection");
                    return Poll::Ready(Err(conn.wire.get_mut().read_error.take()
                        .map_or_else(|| error.into(), Http2ClientError::Io)));
                }
                Poll::Ready(None) => {
                    if self.incoming_closed && self.pending.is_empty() && self.active.is_empty() {
                        // A peer half-close is not the completion of our own
                        // drain. Still flush queued framing and shut down the
                        // write side before reporting graceful completion.
                        self.read_closed = true;
                        progress = true;
                    } else {
                        return Poll::Ready(Err(Http2ClientError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof, "HTTP/2 session peer closed before session drain",
                        ))));
                    }
                }
                Poll::Pending => {}
            }
            let conn = self.conn.as_mut().expect("live connection");
            if !self.pending.is_empty()
                && self.active.len() < self.config.max_concurrent_streams.get()
                && self.active.len() < conn.connection.remote_settings().max_concurrent_streams as usize
                && conn.connection.state() == ConnectionState::Open
                && !conn.connection.has_pending_frames()
            {
                let ready = {
                    let _owner = owner.clone().set_current_restricted();
                    conn.wire.poll_ready(task)
                };
                self.check_owner(task)?;
                match ready {
                    Poll::Ready(Ok(())) => {
                        let mut pending = self.pending.pop_front().expect("queued request");
                        if let Some(error) = pending.stop(task) {
                            pending.complete(Err(error));
                        } else {
                            let conn = self.conn.as_mut().expect("live connection");
                            let headers = std::mem::take(&mut pending.request.headers);
                            match conn.connection.open_stream(headers, pending.body.initially_empty()) {
                                Ok(id) => {
                                    // Allocate and encode the initial field block
                                    // in one synchronous step. Until this point
                                    // cancellation owns no peer stream identifier.
                                    // Unsent retired HEADERS cannot accumulate
                                    // behind a permanently blocked transport.
                                    let response = ResponseState::new(
                                        pending.request.head,
                                        pending.response_limit.min(self.response_limit),
                                    );
                                    self.active.insert(id, ActiveRequest { pending, sent: 0, response });
                                    let frame = conn.connection.next_frame()
                                        .ok_or_else(|| protocol("new session stream has no HEADERS"))?;
                                    conn.wire.start_send(frame)?;
                                }
                                Err(error) => pending.complete(Err(error.into())),
                            }
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => {}
                }
            }

            progress |= self.poll_uploads(task)?;
            if self.incoming_closed && self.pending.is_empty() && self.active.is_empty() && !self.finishing {
                self.conn.as_mut().expect("live connection").connection.goaway(ErrorCode::NoError, Bytes::new());
                self.finishing = true;
                progress = true;
            }
            let conn = self.conn.as_mut().expect("live connection");
            let _owner = owner.clone().set_current_restricted();
            if conn.connection.has_pending_frames() {
                match conn.wire.poll_ready(task) {
                    Poll::Ready(Ok(())) => {
                        if let Some(frame) = conn.connection.next_frame() {
                            conn.wire.start_send(frame)?;
                            progress = true;
                        }
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => {}
                }
            }
            let buffered = !conn.wire.write_buffer().is_empty();
            let flushed = match conn.wire.poll_flush(task) {
                Poll::Ready(Ok(())) => { progress |= buffered; true }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => false,
            };
            conn.connection.prune_closed_streams();
            if self.finishing && flushed && !conn.connection.has_pending_frames() {
                let shutdown = Pin::new(&mut conn.wire.get_mut().inner).poll_shutdown(task);
                drop(_owner);
                self.check_owner(task)?;
                return shutdown.map_err(Http2ClientError::Io);
            }
            if !progress {
                return Poll::Pending;
            }
            progress = false;
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T> Future for Http2SessionDriver<T>
where T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), Http2ClientError>;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.conn.is_none() {
            return Poll::Ready(Ok(()));
        }
        if std::mem::replace(&mut this.poisoned, true) {
            let error = protocol("HTTP/2 session driver resumed after a panic");
            this.retire(copy_error(&error));
            return Poll::Ready(Err(error));
        }
        let result = this.poll_inner(task);
        this.poisoned = false;
        match result {
            Poll::Ready(result) => {
                let reason = result.as_ref().err().map_or_else(closed_error, copy_error);
                this.retire(reason);
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for Http2SessionDriver<T> {
    fn drop(&mut self) {
        if self.conn.is_some() {
            self.retire(closed_error());
        }
    }
}

fn session_origin(url: &ParsedUrl) -> Origin {
    (url.scheme == Scheme::Https, url.host.trim_matches(['[', ']']).to_ascii_lowercase(), url.port)
}

fn closed_error() -> Http2ClientError {
    Http2ClientError::Io(io::Error::new(io::ErrorKind::BrokenPipe,
        "HTTP/2 session admission or driver is closed"))
}

fn copy_error(error: &Http2ClientError) -> Http2ClientError {
    match error {
        Http2ClientError::InvalidRequest(message) => invalid(message.clone()),
        Http2ClientError::MissingIoCapability => Http2ClientError::MissingIoCapability,
        Http2ClientError::Io(error) => Http2ClientError::Io(io::Error::new(error.kind(), error.to_string())),
        Http2ClientError::Tls(message) => Http2ClientError::Tls(message.clone()),
        Http2ClientError::Protocol(error) => Http2ClientError::Protocol(H2Error {
            code: error.code, message: error.message.clone(), stream_id: error.stream_id,
        }),
        Http2ClientError::Reset(code) => Http2ClientError::Reset(*code),
        Http2ClientError::GoAway { last_stream_id, error_code } => Http2ClientError::GoAway {
            last_stream_id: *last_stream_id, error_code: *error_code,
        },
        Http2ClientError::BodyTooLarge { request, limit } => Http2ClientError::BodyTooLarge { request: *request, limit: *limit },
        Http2ClientError::DeadlineExceeded => Http2ClientError::DeadlineExceeded,
        Http2ClientError::Cancelled(reason) => Http2ClientError::Cancelled(reason.clone()),
    }
}

#[cfg(test)]
mod tests;
