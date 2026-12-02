//! Typed gRPC unary calls over an explicitly driven multiplexed HTTP/2 session.
//!
//! The existing HTTP/2 owner supplies transport, stream admission, flow control,
//! and cancellation isolation. gRPC retains its codec, metadata, message limits,
//! absolute deadline, and terminal-status validation.

use super::*;
use crate::cx::Cx;
use crate::http::h2::{Http2ClientError, Http2Response, Http2Session};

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
    /// budgets, and every interceptor/codec callback. Request metadata can
    /// tighten the captured deadline but cannot extend it. Setup and local/peer
    /// stream admission consume the same allowance as response delivery.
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
            let response = deadline
                .run(async { call.send(cx).await.map_err(session_status) })
                .await?;
            super::super::native_stream::check_cancellation(cx)?;
            deadline.check()?;

            let response =
                session_unary_response(response, self.channel.config.max_recv_message_size)?;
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
    accumulator.observe_headers(headers)?;
    if !response.trailers.is_empty() {
        accumulator.observe_headers(response.trailers)?;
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
