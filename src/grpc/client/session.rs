//! Typed gRPC calls over an owned multiplexed HTTP/2 session.
//!
//! The existing HTTP/2 owner supplies transport, stream admission, flow control,
//! and cancellation isolation. gRPC retains its codec, metadata, message limits,
//! absolute deadline, and terminal-status validation.

use super::*;
use crate::cx::Cx;
use crate::http::h2::{Http2ClientError, Http2Response, Http2Session};

#[cfg(feature = "http2-streaming")]
use crate::bytes::{Buf as _, BytesCursor};
#[cfg(feature = "http2-streaming")]
use crate::cx::CancelWakerToken;
#[cfg(feature = "http2-streaming")]
use crate::grpc::native_stream::{ResponseHead, check_cancellation};
#[cfg(feature = "http2-streaming")]
use crate::http::body::{Body, Frame as BodyFrame};
#[cfg(feature = "http2-streaming")]
use crate::http::h2::Http2SessionBody;
#[cfg(feature = "http2-streaming")]
use crate::time::Sleep;

#[cfg(feature = "http2-streaming")]
mod upload;

impl<C: Codec> GrpcClient<C> {
    /// Make a typed unary RPC on an existing shared HTTP/2 session.
    ///
    /// Poll the session's driver concurrently with calls. Distinct clients
    /// (including clients with different codecs) can share the same session;
    /// responses are matched to their own streams even when they arrive out of
    /// order. No task, connection, redirect, reconnect, or retry is implicit.
    /// The channel's logical scheme, host, and port must match the session.
    ///
    /// The channel supplies interceptors, compression, message-size limits,
    /// and the call deadline. The supplied `cx` owns cancellation, inherited
    /// budgets, and every interceptor/codec callback. Callbacks retain the
    /// first poll's capability ceiling and respect later pollers' restrictions.
    /// Request metadata can tighten the captured deadline but cannot extend
    /// it. Setup and local/peer stream admission consume the same allowance
    /// as response delivery.
    ///
    /// Transport policy comes from the already-created session: its DNS, TLS,
    /// proxy route, receive windows, and connection ownership are retained.
    /// The channel's dial settings, idle pool, independent-unary admission,
    /// and keepalive settings are not applied to that existing connection.
    /// Session request/admission limits remain authoritative; the channel's
    /// receive-message limit additionally tightens this stream's body bound.
    ///
    /// Dropping or cancelling a call wakes the driver to reset only its stream.
    /// The driver must remain polled to publish that reset. Already-delivered
    /// server effects cannot be recalled. A non-OK gRPC status, malformed
    /// framing, or codec error is returned for this call; sibling streams keep
    /// progressing. Success requires exactly one complete message and a final
    /// `grpc-status: 0`. Trailers-only errors preserve the peer's gRPC status.
    /// Framing state belongs to this call, so a decode error does not poison
    /// later calls made by this client.
    pub async fn unary_on_session(
        &mut self,
        cx: &Cx,
        session: &Http2Session,
        path: &str,
        request: Request<C::Encode>,
    ) -> Result<Response<C::Decode>, Status> {
        with_explicit_call_context(cx, async {
            let owner = Cx::current().expect("shared unary call installs its owner");
            let cx = &owner;
            super::super::native_stream::check_cancellation(cx)?;
            validate_rpc_path(path)?;
            // HTTP URLs remove fragments. Refuse one instead of silently
            // calling a different RPC from the path supplied by the caller.
            if path.contains('#') {
                return Err(Status::invalid_argument("RPC path cannot contain a fragment"));
            }
            if channel_target_is_loopback(self.channel.uri()) {
                return Err(Status::failed_precondition(
                    "a shared HTTP/2 session requires a network channel, not deterministic loopback",
                ));
            }

            // Capture before any user callback. Neither interceptor nor codec
            // work can restart the relative timeout or adopt the polling task.
            let mut deadline =
                CallDeadline::capture(cx, request.metadata(), self.channel.config.timeout)?;
            let mut metadata = self.build_admitted_metadata(cx, &request, path, &mut deadline)?;
            validate_session_compression(&metadata, self.channel.config())?;
            let target = NativeH2Target::from_channel(&self.channel)?;

            // Share only the user's codec. FramedCodec's fail-closed state is
            // per RPC, including when a peer sends an invalid compression flag
            // or the user's message decoder rejects a payload.
            let mut codec = client_framed_codec(&self.channel, self.codec.inner().share());
            super::super::native_stream::check_cancellation(cx)?;
            deadline.check()?;
            let mut body = BytesMut::new();
            let encoded = codec.encode_message(&request.into_inner(), &mut body);
            super::super::native_stream::check_cancellation(cx)?;
            deadline.apply_remaining(&mut metadata)?;
            encoded.map_err(GrpcError::into_status)?;

            let headers =
                native_h2_request_headers(&target.authority, target.scheme, path, &metadata)?;
            let mut call = session
                .post(format!("{}://{}{path}", target.scheme, target.authority))
                .max_response_body(self.channel.config.max_recv_message_size.saturating_add(5))
                .body(body.freeze());
            for header in headers {
                // The session derives pseudo-headers from its validated URL.
                // All ordinary gRPC fields use the shared metadata encoder.
                if !header.name.starts_with(':') {
                    call = call.header(header.name, header.value);
                }
            }
            if let Some(timeout) = effective_native_call_timeout(&metadata) {
                call = call.timeout(timeout);
            }
            let (response, headers_end_stream) = deadline
                .run(async {
                    call.send_with_header_boundary(cx)
                        .await
                        .map_err(session_status)
                })
                .await?;
            super::super::native_stream::check_cancellation(cx)?;
            deadline.check()?;

            let response = session_unary_response(
                response,
                headers_end_stream,
                self.channel.config.max_recv_message_size,
            )?;
            if let Some(encoding) = response.grpc_encoding.as_deref() {
                let selected = CompressionEncoding::from_header_value(encoding)
                    .ok_or_else(|| Status::internal("unsupported gRPC response encoding"))?;
                if selected != CompressionEncoding::Identity
                    && !effective_accept_compressions(&self.channel.config).contains(&selected)
                {
                    return Err(Status::internal("gRPC response encoding was not accepted"));
                }
            }
            let mut body = BytesMut::from(response.body.as_ref());
            let decoded = codec.decode_message_with_negotiated_encoding(
                &mut body,
                response.grpc_encoding.as_deref(),
            );
            super::super::native_stream::check_cancellation(cx)?;
            deadline.check()?;
            let message = decoded
                .map_err(GrpcError::into_status)?
                .ok_or_else(|| Status::internal("gRPC unary response contained no message"))?;
            if !body.is_empty() {
                return Err(Status::internal(
                    "gRPC unary response contained multiple or trailing message bytes",
                ));
            }
            Ok(Response::with_metadata(message, response.metadata))
        })
        .await
    }

    /// Start a server-streaming RPC on an existing shared HTTP/2 session.
    ///
    /// Poll the session driver concurrently with this call and its returned
    /// stream. Response messages arrive incrementally, while unary calls and
    /// other server streams continue on independent streams of that connection.
    /// Dropping or cancelling the returned owner resets only its HTTP/2 stream;
    /// the driver must remain polled to publish the reset and retire admission.
    /// No connection, task, retry, or background body drain is created.
    ///
    /// Interceptors, the codec, compression, message limits, and the absolute
    /// call deadline come from this client. The supplied `cx` owns every
    /// callback and subsequent message wait. The response owner retains the
    /// first poll's capability ceiling even after handoff. Setup, admission,
    /// response headers, and all messages share that deadline. Metadata is
    /// bounded to 16 KiB per field section, as on the dedicated native streaming
    /// path. Initial and terminal metadata remain separate, including
    /// trailers-only responses.
    ///
    /// The existing session supplies DNS, TLS, proxy routing, receive windows,
    /// connection ownership, and its total request deadline and response-body
    /// cap. Its aggregate body cap still applies across all messages; configure
    /// it for the intended stream lifetime. The channel's receive-message limit
    /// bounds each encoded and decompressed message independently. A paused
    /// consumer withholds only its stream's receive credit.
    ///
    /// Unlike unary calls, a valid server stream may deliver zero or many
    /// messages. Consume through `Ok(None)` to verify terminal `grpc-status: 0`.
    /// Missing status, truncated framing, and unsupported compression are
    /// failures of this call and do not poison sibling requests or this client.
    #[cfg(feature = "http2-streaming")]
    pub async fn server_streaming_on_session(
        &mut self,
        cx: &Cx,
        session: &Http2Session,
        path: &str,
        request: Request<C::Encode>,
    ) -> Result<GrpcSessionResponseStream<C>, Status> {
        with_explicit_call_context(cx, async {
            let owner = Cx::current().expect("shared server stream installs its owner");
            let cx = &owner;
            check_cancellation(cx)?;
            validate_rpc_path(path)?;
            if path.contains('#') {
                return Err(Status::invalid_argument("RPC path cannot contain a fragment"));
            }
            if channel_target_is_loopback(self.channel.uri()) {
                return Err(Status::failed_precondition(
                    "a shared HTTP/2 session requires a network channel, not deterministic loopback",
                ));
            }

            let mut deadline =
                CallDeadline::capture(cx, request.metadata(), self.channel.config.timeout)?;
            let mut metadata = self.build_admitted_metadata(cx, &request, path, &mut deadline)?;
            validate_session_compression(&metadata, self.channel.config())?;
            let target = NativeH2Target::from_channel(&self.channel)?;
            let mut codec = client_framed_codec(&self.channel, self.codec.inner().share());
            check_cancellation(cx)?;
            deadline.check()?;
            let mut body = BytesMut::new();
            let encoded = codec.encode_message(&request.into_inner(), &mut body);
            check_cancellation(cx)?;
            deadline.apply_remaining(&mut metadata)?;
            encoded.map_err(GrpcError::into_status)?;

            let metadata_limit = NativeStreamConfig::default().max_metadata_bytes;
            let headers =
                native_h2_request_headers(&target.authority, target.scheme, path, &metadata)?;
            headers
                .iter()
                .try_fold(0usize, |used, header| {
                    used.checked_add(header.name.len())
                        .and_then(|n| n.checked_add(header.value.len()))
                        .and_then(|n| n.checked_add(32))
                        .filter(|n| *n <= metadata_limit)
                })
                .ok_or_else(|| {
                    Status::resource_exhausted("gRPC request metadata exceeds its byte limit")
                })?;
            let mut call = session
                .post(format!("{}://{}{path}", target.scheme, target.authority))
                .body(body.freeze());
            for header in headers {
                if !header.name.starts_with(':') {
                    call = call.header(header.name, header.value);
                }
            }
            if let Some(timeout) = effective_native_call_timeout(&metadata) {
                call = call.timeout(timeout);
            }
            let response = deadline
                .run(async { call.send_streaming(cx).await.map_err(session_status) })
                .await?;
            check_cancellation(cx)?;
            deadline.check()?;

            let head_ended_stream = response.headers_end_stream();
            let accept_gzip = effective_accept_compressions(&self.channel.config)
                .contains(&CompressionEncoding::Gzip);
            let mut head = ResponseHead::new(metadata_limit, accept_gzip);
            let mut headers = response.headers;
            headers.insert(0, Header::new(":status", response.status.to_string()));
            // This is the actual HEADERS flag, not an inference from
            // grpc-status or from whether the driver has since seen EOF.
            head.headers(headers, head_ended_stream)?;
            let timer = deadline.timer().map(Box::pin);
            Ok(GrpcSessionResponseStream {
                body: Some(response.body),
                codec,
                cx: effective_call_owner(cx),
                cancel_waker: None,
                deadline,
                timer,
                response: head,
                pending: BytesMut::new(),
                data: None,
                eof: false,
                terminal: None,
                ready_messages: 0,
                upload_failure: None,
            })
        })
        .await
    }
}

/// Typed response messages from one streaming RPC on a shared session.
///
/// Poll the paired HTTP/2 driver concurrently. A paused consumer retains at
/// most one framed gRPC message and one HTTP body chunk in this adapter, in
/// addition to the session's bounded receive window and metadata state. Values
/// already returned to the application and memory internal to its codec are
/// outside those bounds. Framing is retained across dropped `message()` waits.
///
/// Each message uses the original call's context, cancellation, and absolute
/// deadline, including when another task polls the stream. A complete message
/// is returned before requesting another body chunk. Terminal status is yielded
/// once, followed by `Ok(None)`; inspect `terminal_status()` to retain it.
/// Dropping or explicitly cancelling an unfinished owner wakes the driver to
/// reset only that stream. Neither operation cancels the caller's context.
#[cfg(feature = "http2-streaming")]
#[must_use = "consume or drop the response stream to release its session admission"]
pub struct GrpcSessionResponseStream<C: Codec> {
    body: Option<Http2SessionBody>,
    codec: FramedCodec<SharedCodec<C>>,
    cx: Cx,
    cancel_waker: Option<CancelWakerToken>,
    deadline: CallDeadline,
    timer: Option<Pin<Box<Sleep>>>,
    response: ResponseHead,
    pending: BytesMut,
    data: Option<BytesCursor>,
    eof: bool,
    terminal: Option<Status>,
    ready_messages: usize,
    upload_failure: Option<Arc<upload::UploadFailure>>,
}

#[cfg(feature = "http2-streaming")]
impl<C: Codec> fmt::Debug for GrpcSessionResponseStream<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcSessionResponseStream")
            .field("buffered_message_bytes", &self.pending.len())
            .field("terminal_code", &self.terminal.as_ref().map(Status::code))
            .finish_non_exhaustive()
    }
}

// No field is structurally pinned; the optional timer owns its own pin.
#[cfg(feature = "http2-streaming")]
impl<C: Codec> Unpin for GrpcSessionResponseStream<C> {}

#[cfg(feature = "http2-streaming")]
impl<C: Codec> GrpcSessionResponseStream<C> {
    /// Initial metadata, separate from terminal trailers.
    #[must_use]
    pub fn initial_metadata(&self) -> &Metadata {
        self.response.initial.as_ref().expect("final headers validated")
    }

    /// Terminal metadata once received, including for a non-OK status.
    #[must_use]
    pub fn trailing_metadata(&self) -> Option<&Metadata> {
        self.response.trailers.as_ref()
    }

    /// Exact observed local or remote terminal status.
    #[must_use]
    pub fn terminal_status(&self) -> Option<&Status> {
        self.terminal.as_ref()
    }

    /// Receive the next message, or validate the terminal status.
    ///
    /// Dropping this borrowing wait preserves partial framing in the owner.
    pub async fn message(&mut self) -> Result<Option<C::Decode>, Status> {
        std::future::poll_fn(|task| self.poll_message(task)).await
    }

    /// Abandon this stream without closing the session or cancelling its Cx.
    ///
    /// The driver sends a reset if the stream is still active. Later message
    /// waits return `Ok(None)`; the recorded terminal status is CANCELLED.
    pub fn cancel(&mut self) {
        let _owner = effective_call_owner(&self.cx).set_current_restricted();
        if self.terminal.is_none() {
            self.finish(Status::cancelled(
                "shared gRPC stream cancelled by its consumer",
            ));
        }
    }

    /// Poll a message under the original owner and deadline.
    pub fn poll_message(
        &mut self,
        task: &mut Context<'_>,
    ) -> Poll<Result<Option<C::Decode>, Status>> {
        if self.terminal.is_some() {
            return Poll::Ready(Ok(None));
        }
        let _owner = effective_call_owner(&self.cx).set_current_restricted();
        let result = self.poll_progress(task);
        if let Poll::Ready(Err(status)) = &result {
            self.finish(status.clone());
        }
        result
    }

    fn gate(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        self.cancel_waker =
            Some(self.cx.refresh_cancel_waker(self.cancel_waker, task.waker()));
        check_cancellation(&self.cx)?;
        self.deadline.check()?;
        if self
            .timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
        {
            return Err(Status::deadline_exceeded("shared gRPC call deadline expired"));
        }
        if let Some(status) = self
            .upload_failure
            .as_ref()
            .and_then(|failure| failure.status())
        {
            return Err(status);
        }
        Ok(())
    }

    fn poll_progress(
        &mut self,
        task: &mut Context<'_>,
    ) -> Poll<Result<Option<C::Decode>, Status>> {
        const POLL_STEPS: usize = 32;
        self.gate(task)?;
        if self.ready_messages == POLL_STEPS {
            self.ready_messages = 0;
            task.waker().wake_by_ref();
            return Poll::Pending;
        }
        for _ in 0..POLL_STEPS {
            self.gate(task)?;
            if let Some(message) = self
                .codec
                .decode_message_with_negotiated_encoding(
                    &mut self.pending,
                    self.response.encoding.as_deref(),
                )
                .map_err(GrpcError::into_status)?
            {
                // User codecs may advance time or cancel the call.
                self.gate(task)?;
                self.ready_messages += 1;
                return Poll::Ready(Ok(Some(message)));
            }
            if let Some(data) = self.data.as_mut() {
                // Decode the five-byte prefix before retaining its declared
                // payload. The codec above refuses over-limit lengths even
                // when that payload has not arrived.
                let target = if self.pending.len() < 5 {
                    5
                } else {
                    let length = u32::from_be_bytes([
                        self.pending[1],
                        self.pending[2],
                        self.pending[3],
                        self.pending[4],
                    ]) as usize;
                    length.checked_add(5).ok_or_else(|| {
                        Status::resource_exhausted("gRPC message length overflows address space")
                    })?
                };
                let amount = target
                    .saturating_sub(self.pending.len())
                    .min(data.chunk().len());
                self.pending.extend_from_slice(&data.chunk()[..amount]);
                data.advance(amount);
                if !data.has_remaining() {
                    self.data = None;
                }
                continue;
            }
            if self.eof {
                let status = if self.pending.is_empty() {
                    self.response
                        .terminal
                        .clone()
                        .unwrap_or_else(|| Status::internal("missing gRPC terminal status"))
                } else {
                    Status::internal("truncated gRPC message before stream termination")
                };
                self.finish(status.clone());
                return Poll::Ready(if status.is_ok() { Ok(None) } else { Err(status) });
            }
            let body = self.body.as_mut().expect("live session response body");
            match Pin::new(body).poll_frame(task) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(error))) => {
                    // The independently polled driver may record a producer
                    // failure after gate() checked it and before this body
                    // observes HTTP's erased error. Preserve its typed status
                    // at the point the failure is consumed as well.
                    let status = self
                        .upload_failure
                        .as_ref()
                        .and_then(|failure| failure.status())
                        .unwrap_or_else(|| session_status(error));
                    return Poll::Ready(Err(status));
                }
                Poll::Ready(Some(Ok(BodyFrame::Data(data)))) => {
                    self.response.data(false)?;
                    self.data = Some(data);
                }
                Poll::Ready(Some(Ok(BodyFrame::Trailers(trailers)))) => {
                    let headers = trailers
                        .iter()
                        .map(|(name, value)| {
                            value
                                .to_str()
                                .map(|value| Header::new(name.as_str(), value))
                                .map_err(|_| Status::internal("invalid gRPC trailer value"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    self.response.headers(headers, true)?;
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    drop(self.body.take());
                    if !self.response.ended {
                        self.response.data(true)?;
                    }
                }
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn finish(&mut self, status: Status) {
        if self.terminal.is_some() {
            return;
        }
        self.terminal = Some(status);
        self.clear_cancellation();
        self.timer = None;
        drop(self.body.take());
        self.data = None;
        self.pending = BytesMut::new();
    }

    fn clear_cancellation(&mut self) {
        if let Some(token) = self.cancel_waker.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

#[cfg(feature = "http2-streaming")]
impl<C: Codec> Drop for GrpcSessionResponseStream<C> {
    fn drop(&mut self) {
        let _owner = effective_call_owner(&self.cx).set_current_restricted();
        self.clear_cancellation();
        drop(self.body.take());
    }
}

#[cfg(feature = "http2-streaming")]
impl<C: Codec> Streaming for GrpcSessionResponseStream<C> {
    type Message = C::Decode;

    fn poll_next(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<Self::Message, Status>>> {
        self.get_mut().poll_message(task).map(|result| match result {
            Ok(message) => message.map(Ok),
            Err(status) => Some(Err(status)),
        })
    }
}

fn validate_session_compression(metadata: &Metadata, config: &ChannelConfig) -> Result<(), Status> {
    let outbound = effective_send_compression(config)
        .unwrap_or(CompressionEncoding::Identity)
        .as_header_value();
    let accepted = effective_accept_compressions(config);
    let requires_accept_header = accepted
        .iter()
        .any(|encoding| *encoding != CompressionEncoding::Identity);
    let accepted = accepted
        .into_iter()
        .map(CompressionEncoding::as_header_value)
        .collect::<Vec<_>>()
        .join(",");
    for (key, expected, required) in [
        ("grpc-encoding", outbound, outbound != "identity"),
        (
            "grpc-accept-encoding",
            accepted.as_str(),
            requires_accept_header,
        ),
    ] {
        let mut fields = metadata.iter().filter(|(name, _)| *name == key);
        let valid = match fields.next() {
            // Absent encoding means identity. An interceptor cannot remove a
            // negotiated compressor while its codec still sets frame flag 1,
            // or remove the algorithms that the response decoder will accept.
            None => !required,
            Some((_, value)) => {
                matches!(value, MetadataValue::Ascii(value) if value == expected)
                    && fields.next().is_none()
            }
        };
        if !valid {
            return Err(Status::invalid_argument(
                "shared-session metadata cannot override channel compression",
            ));
        }
    }
    Ok(())
}

/// Reuse the native unary metadata/status parser rather than accepting an HTTP
/// success without a gRPC terminal result. The HTTP layer already validated
/// field sections, Content-Length, END_STREAM, and the per-request byte cap.
fn session_unary_response(
    response: Http2Response,
    headers_end_stream: bool,
    max_message_size: usize,
) -> Result<NativeUnaryWireResponse, Status> {
    let mut accumulator = NativeUnaryAccumulator::new(max_message_size);
    if response.body.len() > accumulator.max_body_bytes {
        return Err(Status::resource_exhausted(
            "gRPC unary response exceeds configured receive-message limit",
        ));
    }
    let mut headers = response.headers;
    headers.insert(0, Header::new(":status", response.status.to_string()));
    accumulator.observe_headers(headers, headers_end_stream)?;
    if !response.trailers.is_empty() {
        accumulator.observe_headers(response.trailers, true)?;
    }
    // finish() validates terminal status and metadata independently of DATA.
    // Keep the owned HTTP body intact instead of copying it into the legacy
    // accumulator only to freeze and copy it again for framing.
    let mut result = accumulator.finish()?;
    result.body = response.body;
    Ok(result)
}

fn session_status(error: Http2ClientError) -> Status {
    match error {
        Http2ClientError::InvalidRequest(message) => Status::invalid_argument(message),
        Http2ClientError::MissingIoCapability => {
            Status::failed_precondition("HTTP/2 session is missing I/O authority")
        }
        Http2ClientError::Io(error) => GrpcError::transport_kind(
            TransportErrorKind::from_io_error_kind(error.kind()),
            format!("gRPC session transport: {error}"),
        )
        .into_status(),
        Http2ClientError::Tls(message) => Status::unavailable(message),
        Http2ClientError::Reset(code) => Status::from_h2_rst_stream_code(code),
        Http2ClientError::GoAway {
            last_stream_id,
            error_code,
        } => Status::unavailable(format!(
            "HTTP/2 session GOAWAY after stream {last_stream_id}: {error_code}",
        )),
        Http2ClientError::Protocol(error) => Status::internal(error.to_string()),
        Http2ClientError::BodyTooLarge { .. } => {
            Status::resource_exhausted("gRPC session message exceeds its body limit")
        }
        Http2ClientError::DeadlineExceeded => {
            Status::deadline_exceeded("gRPC session call deadline expired")
        }
        Http2ClientError::Cancelled(reason) => match reason.kind {
            crate::types::CancelKind::Deadline | crate::types::CancelKind::Timeout => {
                Status::deadline_exceeded("gRPC session caller deadline elapsed")
            }
            crate::types::CancelKind::PollQuota | crate::types::CancelKind::CostBudget => {
                Status::resource_exhausted("gRPC session caller budget exhausted")
            }
            _ => Status::cancelled("gRPC session caller cancelled"),
        },
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
