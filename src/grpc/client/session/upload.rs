//! Owned, message-bounded request producers on the shared HTTP/2 driver.

use super::*;

impl<C: Codec> GrpcClient<C> {
    /// Start a bidirectional RPC on an existing shared HTTP/2 session.
    ///
    /// The owned producer yields typed request messages through [`Streaming`].
    /// Its EOF half-closes the request; response messages can arrive before
    /// that EOF. Poll the session driver concurrently with this future and the
    /// returned response stream. A parked producer or a blocked send window
    /// does not prevent sibling calls or this call's responses from progressing.
    /// No connection, task, retry, or background drain is created.
    /// [`crate::grpc::native_upload::native_request_channel`] supplies a bounded
    /// sender and a compatible source when requests are produced interactively;
    /// call its sender's `close` method for a graceful request half-close.
    ///
    /// The driver retains at most one encoded request message at a time, plus
    /// its bounded HTTP/2 write buffers. Each encoded and uncompressed message
    /// obeys the channel's send limit; the session's aggregate request and
    /// response limits still apply. Memory retained by the producer or its
    /// codec is outside these bounds. The producer need not be `Unpin`.
    ///
    /// The explicit `cx` owns interceptors, producer polling and destruction,
    /// and codec callbacks, even if a different task polls or drops the call.
    /// Source ownership is captured before this method returns, including for
    /// an unpolled start future. Construction and first-poll restrictions
    /// survive handoff to the driver and the response consumer. All work
    /// shares the captured call deadline.
    /// Producer and codec errors preserve their gRPC status and reset only
    /// this stream. Once the peer ends its response, the driver drops any
    /// unfinished producer; an early response does not authorize more upload.
    ///
    /// Dropping or cancelling the response owner abandons both directions of
    /// this call. The driver must keep running to retire its producer and
    /// publish the reset. Already-sent request effects cannot be recalled.
    /// Initial metadata and terminal trailers remain separate, and success
    /// requires consuming the response through terminal `grpc-status: 0`.
    /// Channel/session transport-policy rules are the same as
    /// [`Self::server_streaming_on_session`].
    pub fn bidi_streaming_on_session<'a, S>(
        &'a mut self,
        cx: &Cx,
        session: &Http2Session,
        path: &str,
        request: Request<S>,
    ) -> impl Future<Output = Result<GrpcSessionResponseStream<C>, Status>> + use<'a, C, S>
    where
        S: Streaming<Message = C::Encode> + 'static,
    {
        let cx = effective_call_owner(cx);
        let session = session.clone();
        let path = path.to_owned();
        let mut request = request.map(|source| OwnedMessages::new(&cx, source));
        async move {
            with_explicit_call_context(&cx, async {
                // Capture this before any refusal or callback. Even a source
                // discarded during preflight must retain both ceilings.
                let cx = Cx::current().expect("shared upload installs its owner");
                request.get_mut().cx = cx.clone();
                check_cancellation(&cx)?;
                validate_rpc_path(&path)?;
                if path.contains('#') {
                    return Err(Status::invalid_argument("RPC path cannot contain a fragment"));
                }
                if channel_target_is_loopback(self.channel.uri()) {
                    return Err(Status::failed_precondition(
                        "a shared HTTP/2 session requires a network channel, not deterministic loopback",
                    ));
                }

                let mut deadline =
                    CallDeadline::capture(&cx, request.metadata(), self.channel.config.timeout)?;
                let mut metadata =
                    self.build_admitted_metadata(&cx, &request, &path, &mut deadline)?;
                validate_session_compression(&metadata, self.channel.config())?;
                let target = NativeH2Target::from_channel(&self.channel)?;
                // Framing failures are private to this direction and call.
                // Only the user's codec is shared with responses and siblings.
                let upload_codec = client_framed_codec(&self.channel, self.codec.inner().share());
                let response_codec = client_framed_codec(&self.channel, self.codec.inner().share());
                check_cancellation(&cx)?;
                deadline.apply_remaining(&mut metadata)?;
                let metadata_limit = NativeStreamConfig::default().max_metadata_bytes;
                let headers =
                    native_h2_request_headers(&target.authority, target.scheme, &path, &metadata)?;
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
                let mut call =
                    session.post(format!("{}://{}{path}", target.scheme, target.authority));
                for header in headers {
                    if !header.name.starts_with(':') {
                        call = call.header(header.name, header.value);
                    }
                }
                if let Some(timeout) = effective_native_call_timeout(&metadata) {
                    call = call.timeout(timeout);
                }
                let failure = Arc::new(UploadFailure::default());
                let body = MessageBody {
                    source: request.into_inner(),
                    codec: upload_codec,
                    deadline: deadline.clone(),
                    timer: deadline.timer().map(Box::pin),
                    failure: Arc::clone(&failure),
                    finished: false,
                };
                let response = deadline
                    .run(async {
                        call.send_with_body(&cx, body)
                            .await
                            .map_err(|error| {
                                failure.status().unwrap_or_else(|| session_status(error))
                            })
                    })
                    .await?;
                check_cancellation(&cx)?;
                deadline.check()?;
                if let Some(status) = failure.status() {
                    return Err(status);
                }
                let head_ended_stream = response.headers_end_stream();
                let accept_gzip = effective_accept_compressions(&self.channel.config)
                    .contains(&CompressionEncoding::Gzip);
                let mut head = ResponseHead::new(metadata_limit, accept_gzip);
                let mut headers = response.headers;
                headers.insert(0, Header::new(":status", response.status.to_string()));
                head.headers(headers, head_ended_stream)?;
                let timer = deadline.timer().map(Box::pin);
                Ok(GrpcSessionResponseStream {
                    body: Some(response.body),
                    codec: response_codec,
                    cx: effective_call_owner(&cx),
                    cancel_waker: None,
                    deadline,
                    timer,
                    response: head,
                    pending: BytesMut::new(),
                    data: None,
                    eof: false,
                    terminal: None,
                    ready_messages: 0,
                    upload_failure: Some(failure),
                })
            })
            .await
        }
    }

    /// Stream owned request messages and receive exactly one response.
    ///
    /// Uses [`Self::bidi_streaming_on_session`]'s bounded upload, cancellation,
    /// compression, callback ownership and shared-session transport. The peer
    /// may finish early and retire an unfinished producer. Success requires
    /// exactly one complete response message followed by `grpc-status: 0`;
    /// zero messages or a second message are protocol errors. Response metadata
    /// combines initial fields and terminal trailers, preserving repeated and
    /// binary values. Non-OK peer statuses retain their details.
    pub fn client_streaming_on_session<'a, S>(
        &'a mut self,
        cx: &Cx,
        session: &Http2Session,
        path: &str,
        request: Request<S>,
    ) -> impl Future<Output = Result<Response<C::Decode>, Status>> + use<'a, C, S>
    where
        S: Streaming<Message = C::Encode> + 'static,
    {
        let call = self.bidi_streaming_on_session(cx, session, path, request);
        let cx = effective_call_owner(cx);
        async move {
            with_explicit_call_context(&cx, async move {
                let mut response = call.await?;
                let message = response.message().await?.ok_or_else(|| {
                    Status::internal("gRPC client-streaming response contained no message")
                })?;
                if response.message().await?.is_some() {
                    response.cancel();
                    return Err(Status::internal(
                        "gRPC client-streaming response contained multiple messages",
                    ));
                }
                let mut metadata = response.initial_metadata().clone();
                if let Some(trailers) = response.trailing_metadata() {
                    for (key, value) in trailers.iter() {
                        match value {
                            MetadataValue::Ascii(value) => {
                                let _ = metadata.insert(key, value.clone());
                            }
                            MetadataValue::Binary(value) => {
                                let _ = metadata.insert_bin(key, value.clone());
                            }
                        }
                    }
                }
                Ok(Response::with_metadata(message, metadata))
            })
            .await
        }
    }
}

/// Keep typed producer failures when HTTP's generic body error becomes an I/O
/// error. The source records only its own failure, never a guessed peer status.
#[derive(Default)]
pub(super) struct UploadFailure {
    status: Mutex<Option<Status>>,
}

impl UploadFailure {
    pub(super) fn status(&self) -> Option<Status> {
        lock_unpoisoned(&self.status).clone()
    }

    fn record(&self, status: Status) {
        let mut slot = lock_unpoisoned(&self.status);
        if slot.is_none() {
            *slot = Some(status);
        }
    }
}

struct OwnedMessages<S> {
    cx: Cx,
    source: Option<Pin<Box<S>>>,
}

impl<S> OwnedMessages<S> {
    fn new(cx: &Cx, source: S) -> Self {
        Self {
            cx: cx.clone(),
            source: Some(Box::pin(source)),
        }
    }

    fn clear(&mut self) {
        let _owner = effective_call_owner(&self.cx).set_current_restricted();
        drop(self.source.take());
    }
}

impl<S> Drop for OwnedMessages<S> {
    fn drop(&mut self) {
        self.clear();
    }
}

struct MessageBody<S, C: Codec> {
    source: OwnedMessages<S>,
    codec: FramedCodec<SharedCodec<C>>,
    deadline: CallDeadline,
    timer: Option<Pin<Box<Sleep>>>,
    failure: Arc<UploadFailure>,
    finished: bool,
}

// The producer and timer own their pins; no field is structurally pinned.
impl<S, C: Codec> Unpin for MessageBody<S, C> {}

impl<S, C: Codec> MessageBody<S, C> {
    fn gate(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        check_cancellation(&self.source.cx)?;
        self.deadline.check()?;
        if self
            .timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
        {
            return Err(Status::deadline_exceeded("shared gRPC upload deadline expired"));
        }
        Ok(())
    }

    fn fail(&mut self, status: Status) -> Poll<Option<Result<BodyFrame<BytesCursor>, Status>>> {
        self.failure.record(status.clone());
        self.finished = true;
        self.timer = None;
        self.source.clear();
        Poll::Ready(Some(Err(status)))
    }
}

impl<S, C> Body for MessageBody<S, C>
where
    S: Streaming<Message = C::Encode>,
    C: Codec,
{
    type Data = BytesCursor;
    type Error = Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Status>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        let _owner = effective_call_owner(&this.source.cx).set_current_restricted();
        if let Err(status) = this.gate(task) {
            return this.fail(status);
        }
        let next = this
            .source
            .source
            .as_mut()
            .expect("live gRPC request producer")
            .as_mut()
            .poll_next(task);
        // A producer can cancel its owner or advance the captured clock.
        if let Err(status) = this.gate(task) {
            return this.fail(status);
        }
        let message = match next {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                this.finished = true;
                this.timer = None;
                this.source.clear();
                return Poll::Ready(None);
            }
            Poll::Ready(Some(Err(status))) => {
                let status = if status.is_ok() {
                    Status::internal("gRPC request producer returned OK as an error")
                } else {
                    status
                };
                return this.fail(status);
            }
            Poll::Ready(Some(Ok(message))) => message,
        };
        let mut frame = BytesMut::new();
        let encoded = this.codec.encode_message(&message, &mut frame);
        if let Err(status) = this.gate(task) {
            return this.fail(status);
        }
        if let Err(error) = encoded {
            return this.fail(error.into_status());
        }
        Poll::Ready(Some(Ok(BodyFrame::Data(BytesCursor::new(frame.freeze())))))
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }
}
