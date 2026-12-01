//! One caller-owned duplex pump for a unary HTTP/2 exchange.
//!
//! A response can finish before the request upload, a TLS flush, or a queued
//! WINDOW_UPDATE. Keep reading in those states: the peer's terminal status
//! must not depend on unrelated remaining writes. Only a fully flushed
//! exchange is eligible for the unary pool.

use super::{
    NativeH2Conn, NativeUnaryAccumulator, NativeUnaryWireResponse, Status, UnaryFailure,
    transport_status,
};
use crate::bytes::{Bytes, BytesMut};
use crate::channel::OwnedCancelRegistration;
use crate::codec::Decoder as _;
use crate::cx::Cx;
use crate::grpc::native_stream::check_cancellation;
use crate::http::h2::connection::ReceivedFrame;
use crate::http::h2::{ErrorCode, Header};
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

const FRAME_BYTES: usize = 16 * 1024;
const POLL_STEPS: usize = 32;

pub(super) struct Completion {
    pub(super) outcome: Result<NativeUnaryWireResponse, Status>,
    pub(super) stream_id: u32,
    pub(super) reusable: bool,
}

pub(super) async fn run(
    conn: &mut NativeH2Conn,
    headers: Vec<Header>,
    request_body: Bytes,
    max_recv_message_size: usize,
) -> Result<Completion, UnaryFailure> {
    // Explicit-context clients install their owner around every poll. Retain
    // that owner and its cancellation registration while either direction is
    // parked; there is no reader task or work surviving this call's drop.
    let cancel = Cx::current().map(OwnedCancelRegistration::new);
    if let Some(cancel) = &cancel {
        check_cancellation(cancel.cx()).map_err(UnaryFailure::processed)?;
    }
    let stream_id = conn
        .connection
        .open_stream(headers, false)
        .map_err(|error| {
            UnaryFailure::unprocessed(Status::unavailable(format!(
                "open HTTP/2 request stream: {error}"
            )))
        })?;
    conn.connection
        .send_data(stream_id, request_body, true)
        .map_err(|error| {
            UnaryFailure::processed(Status::internal(format!(
                "queue HTTP/2 request body: {error}"
            )))
        })?;
    let mut pump = Pump {
        conn,
        stream_id,
        response: Some(NativeUnaryAccumulator::new(max_recv_message_size)),
        outbound: BytesMut::new(),
        flushed: false,
        write_failure: None,
        read_failure: None,
        cancel,
    };
    poll_fn(|task| pump.poll(task)).await
}

struct Pump<'a> {
    conn: &'a mut NativeH2Conn,
    stream_id: u32,
    response: Option<NativeUnaryAccumulator>,
    // next_frame removes its bytes from Connection. Retain this cursor until
    // every byte is accepted, including across Pending and cooperative yields.
    outbound: BytesMut,
    flushed: bool,
    write_failure: Option<Status>,
    // Keep a terminal read failure behind the bytes returned by that read.
    // A complete peer response remains authoritative, but the connection retires.
    read_failure: Option<Status>,
    cancel: Option<OwnedCancelRegistration>,
}

impl Pump<'_> {
    fn check_cancel(&self) -> Result<(), UnaryFailure> {
        if let Some(cancel) = &self.cancel {
            check_cancellation(cancel.cx()).map_err(UnaryFailure::processed)?;
        }
        Ok(())
    }

    fn poll(&mut self, task: &mut Context<'_>) -> Poll<Result<Completion, UnaryFailure>> {
        if let Some(cancel) = &mut self.cancel {
            cancel.refresh(task.waker());
        }
        for _ in 0..POLL_STEPS {
            self.check_cancel()?;
            if self.write_failure.is_none() && self.read_failure.is_none() {
                // Ready writes get a bounded head start. A blocked write or
                // flush must still allow inbound frames in this same poll.
                if let Poll::Ready(Err(status)) = self.poll_outbound(task)
                    && self.write_failure.is_none()
                {
                    return Poll::Ready(Err(UnaryFailure::processed(status)));
                }
            }
            self.check_cancel()?;
            match self.conn.codec.decode(&mut self.conn.inbound) {
                Ok(Some(frame)) => {
                    // Connection already bounds queued control operations;
                    // do not impose a read-frame cap that could strand a
                    // valid fragmented response behind a parked writer.
                    let received = self.conn.connection.process_frame(frame).map_err(|error| {
                        UnaryFailure::processed(Status::internal(format!(
                            "process HTTP/2 frame: {error}"
                        )))
                    })?;
                    if let Some(received) = received {
                        let refused = match &received {
                            ReceivedFrame::Reset {
                                stream_id,
                                error_code,
                            } => {
                                *stream_id == self.stream_id
                                    && *error_code == ErrorCode::RefusedStream
                            }
                            ReceivedFrame::GoAway { last_stream_id, .. } => {
                                *last_stream_id < self.stream_id
                            }
                            _ => false,
                        };
                        self.response
                            .as_mut()
                            .expect("live unary response")
                            .observe(self.stream_id, received)
                            .map_err(|status| {
                                if refused {
                                    UnaryFailure::unprocessed(status)
                                } else {
                                    UnaryFailure::processed(status)
                                }
                            })?;
                    }
                    if self
                        .response
                        .as_ref()
                        .expect("live unary response")
                        .is_complete()
                    {
                        return self.complete(task);
                    }
                }
                Ok(None) => {
                    if let Some(status) = self.read_failure.clone() {
                        return Poll::Ready(Err(self.read_failed(status)));
                    }
                    let mut bytes = [0_u8; FRAME_BYTES];
                    let offered = bytes.len();
                    let start = bytes.as_ptr();
                    let mut read = ReadBuf::new(&mut bytes);
                    let result = Pin::new(&mut self.conn.io).poll_read(task, &mut read);
                    // A transport callback can cancel the owner on its final
                    // successful poll. Do not publish or retry afterward.
                    self.check_cancel()?;
                    if !crate::io::transfer_session::filled_in_place(read.filled(), start, offered)
                    {
                        return Poll::Ready(Err(UnaryFailure::processed(Status::internal(
                            "transport replaced the HTTP/2 response read buffer",
                        ))));
                    }
                    let received = read.filled();
                    if self.conn.inbound.len().saturating_add(received.len()) > 2 * FRAME_BYTES {
                        return Poll::Ready(Err(UnaryFailure::processed(
                            Status::resource_exhausted("native HTTP/2 input buffer bound exceeded"),
                        )));
                    }
                    // AsyncRead exposes progress through ReadBuf independently
                    // of readiness or failure. Never discard a consumed prefix.
                    self.conn.inbound.extend_from_slice(received);
                    match result {
                        Poll::Ready(Ok(())) if received.is_empty() => {
                            return Poll::Ready(Err(self.read_failed(Status::unavailable(
                                "HTTP/2 peer closed before the unary gRPC response completed",
                            ))));
                        }
                        Poll::Ready(Err(error))
                            if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Poll::Ready(Err(error)) => {
                            self.read_failure =
                                Some(transport_status("read HTTP/2 response", error));
                        }
                        Poll::Pending if received.is_empty() => {
                            // A failed writer cannot make further progress.
                            // Drain any already available peer response first,
                            // then report the original ambiguous I/O failure.
                            return match self.write_failure.clone() {
                                Some(status) => Poll::Ready(Err(UnaryFailure::processed(status))),
                                None => Poll::Pending,
                            };
                        }
                        Poll::Pending | Poll::Ready(Ok(())) => {}
                    }
                }
                Err(error) => {
                    return Poll::Ready(Err(UnaryFailure::processed(Status::internal(format!(
                        "decode HTTP/2 frame: {error}"
                    )))));
                }
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_outbound(&mut self, task: &mut Context<'_>) -> Poll<Result<(), Status>> {
        self.flushed = false;
        for _ in 0..POLL_STEPS {
            if let Some(cancel) = &self.cancel {
                check_cancellation(cancel.cx())?;
            }
            if self.outbound.is_empty() {
                match self.conn.connection.next_frame() {
                    Some(frame) => frame.encode(&mut self.outbound).map_err(|error| {
                        Status::internal(format!("encode HTTP/2 frame: {error}"))
                    })?,
                    None => {
                        return match Pin::new(&mut self.conn.io).poll_flush(task) {
                            Poll::Ready(Ok(())) => {
                                self.flushed = true;
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Err(error)) => {
                                Poll::Ready(Err(self.write_failed("flush HTTP/2 frames", error)))
                            }
                            Poll::Pending => Poll::Pending,
                        };
                    }
                }
            }
            match Pin::new(&mut self.conn.io).poll_write(task, &self.outbound) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.write_failed(
                        "write HTTP/2 frames",
                        std::io::Error::new(std::io::ErrorKind::WriteZero, "zero write progress"),
                    )));
                }
                Poll::Ready(Ok(written)) if written > self.outbound.len() => {
                    return Poll::Ready(Err(Status::internal(
                        "transport overreported HTTP/2 write progress",
                    )));
                }
                Poll::Ready(Ok(written)) => self.outbound.advance(written),
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.write_failed("write HTTP/2 frames", error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn write_failed(&mut self, context: &str, error: std::io::Error) -> Status {
        let status = transport_status(context, error);
        self.write_failure = Some(status.clone());
        status
    }

    fn read_failed(&self, fallback: Status) -> UnaryFailure {
        // Accepted bytes followed by a write/flush failure do not prove that
        // this RPC was unprocessed. Only local refusal, REFUSED_STREAM, or a
        // GOAWAY excluding the stream permits the caller's existing retry.
        UnaryFailure::processed(self.write_failure.clone().unwrap_or(fallback))
    }

    fn complete(&mut self, task: &mut Context<'_>) -> Poll<Result<Completion, UnaryFailure>> {
        self.check_cancel()?;
        if self.write_failure.is_none()
            && self.read_failure.is_none()
            && self.outbound.is_empty()
            && !self
                .conn
                .connection
                .has_pending_frames_for_stream(self.stream_id)
        {
            // The request is fully emitted. Give terminal-triggered control
            // frames one bounded opportunity to flush, never wait for them.
            // Pending or failure retires the connection but not the response.
            let _ = self.poll_outbound(task);
        }
        self.check_cancel()?;
        let reusable = self.write_failure.is_none()
            && self.read_failure.is_none()
            && self.flushed
            && self.outbound.is_empty()
            && !self.conn.connection.has_pending_frames();
        Poll::Ready(Ok(Completion {
            outcome: self.response.take().expect("live unary response").finish(),
            stream_id: self.stream_id,
            reusable,
        }))
    }
}

#[cfg(test)]
#[path = "unary_exchange_tests.rs"]
mod tests;
