#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use futures_lite::future;
use std::pin::Pin;

use std::task::Poll;

enum WriteBehavior {
    Immediate,
    PendingFirst,
    PartialThenPending(PartialWriteStage),
}

enum PartialWriteStage {
    WritePrefix(usize),
    PendingTail,
}

struct TestIo {
    read_data: Vec<u8>,
    read_pos: usize,
    written: Vec<u8>,
    fail_writes: bool,
    pending_first_read: bool,
    write_behavior: WriteBehavior,
    pending_first_flush: bool,
    stall_reads: bool,
    stall_writes: bool,
    stall_flush: bool,
    stall_shutdown: bool,
    read_calls: usize,
    write_calls: usize,
    flush_calls: usize,
    shutdown_calls: usize,
}

impl TestIo {
    fn new() -> Self {
        Self::with_read_data(Vec::new())
    }

    fn with_read_data(read_data: Vec<u8>) -> Self {
        Self {
            read_data,
            read_pos: 0,
            written: Vec::new(),
            fail_writes: false,
            pending_first_read: false,
            write_behavior: WriteBehavior::Immediate,
            pending_first_flush: false,
            stall_reads: false,
            stall_writes: false,
            stall_flush: false,
            stall_shutdown: false,
            read_calls: 0,
            write_calls: 0,
            flush_calls: 0,
            shutdown_calls: 0,
        }
    }

    fn with_write_failure(mut self) -> Self {
        self.fail_writes = true;
        self
    }

    fn with_pending_first_read(mut self) -> Self {
        self.pending_first_read = true;
        self
    }

    fn with_pending_first_write(mut self) -> Self {
        self.write_behavior = WriteBehavior::PendingFirst;
        self
    }

    fn with_partial_first_write(mut self, len: usize) -> Self {
        self.write_behavior =
            WriteBehavior::PartialThenPending(PartialWriteStage::WritePrefix(len));
        self
    }

    fn with_pending_first_flush(mut self) -> Self {
        self.pending_first_flush = true;
        self
    }

    fn io_polls(&self) -> (usize, usize, usize, usize) {
        (
            self.read_calls,
            self.write_calls,
            self.flush_calls,
            self.shutdown_calls,
        )
    }
}

fn encode_client_frame(frame: Frame) -> Vec<u8> {
    let mut codec = FrameCodec::client();
    let mut out = BytesMut::new();
    codec
        .encode(frame, &mut out)
        .expect("frame encoding should succeed");
    out.to_vec()
}

fn encode_server_frame(frame: Frame) -> Vec<u8> {
    let mut codec = FrameCodec::server();
    let mut out = BytesMut::new();
    codec
        .encode(frame, &mut out)
        .expect("frame encoding should succeed");
    out.to_vec()
}

impl AsyncRead for TestIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_calls += 1;
        if self.stall_reads {
            return Poll::Pending;
        }
        if self.pending_first_read {
            self.pending_first_read = false;
            _cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let remaining = &self.read_data[self.read_pos..];
        let to_read = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..to_read]);
        self.read_pos += to_read;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TestIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_calls += 1;
        if self.stall_writes {
            return Poll::Pending;
        }
        if self.fail_writes {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic write failure",
            )));
        }
        match std::mem::replace(&mut self.write_behavior, WriteBehavior::Immediate) {
            WriteBehavior::Immediate => {}
            WriteBehavior::PendingFirst
            | WriteBehavior::PartialThenPending(PartialWriteStage::PendingTail) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            WriteBehavior::PartialThenPending(PartialWriteStage::WritePrefix(len)) => {
                let to_write = len.min(buf.len());
                self.written.extend_from_slice(&buf[..to_write]);
                self.write_behavior =
                    WriteBehavior::PartialThenPending(PartialWriteStage::PendingTail);
                return Poll::Ready(Ok(to_write));
            }
        }
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.flush_calls += 1;
        if self.stall_flush {
            return Poll::Pending;
        }
        if self.pending_first_flush {
            self.pending_first_flush = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.shutdown_calls += 1;
        if self.stall_shutdown {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

#[test]
fn test_acceptor_builder() {
    let acceptor = WebSocketAcceptor::new()
        .protocol("chat")
        .protocol("superchat")
        .max_frame_size(1024 * 1024)
        .max_pending_write_bytes(4096)
        .slow_consumer_policy(SlowConsumerPolicy::CloseWithTryAgainLater)
        .ping_interval(Some(Duration::from_secs(30)))
        .close_timeout(Duration::from_secs(10));

    assert_eq!(acceptor.config.max_frame_size, 1024 * 1024);
    assert_eq!(acceptor.config.max_pending_write_bytes, 4096);
    assert_eq!(
        acceptor.config.slow_consumer_policy,
        SlowConsumerPolicy::CloseWithTryAgainLater
    );
    assert_eq!(acceptor.config.ping_interval, Some(Duration::from_secs(30)));
    assert_eq!(
        acceptor.config.close_config.close_timeout,
        Duration::from_secs(10)
    );
}

#[test]
fn test_ws_accept_error_display() {
    let err = WsAcceptError::Cancelled;
    assert_eq!(err.to_string(), "accept cancelled");

    let err = WsAcceptError::InvalidRequest("bad header".into());
    assert!(err.to_string().contains("invalid request"));
}

#[test]
fn acceptor_protocol_and_extension_builder() {
    let acceptor = WebSocketAcceptor::new()
        .protocol("graphql-ws")
        .protocol("graphql-transport-ws")
        .extension("permessage-deflate");

    // Protocols should be tracked in config.
    assert_eq!(acceptor.config.protocols.len(), 2);
    assert_eq!(acceptor.config.protocols[0], "graphql-ws");
    assert_eq!(acceptor.config.protocols[1], "graphql-transport-ws");
}

#[test]
fn acceptor_default() {
    let acceptor = WebSocketAcceptor::default();
    assert_eq!(acceptor.config.max_frame_size, 16 * 1024 * 1024);
    assert!(acceptor.config.protocols.is_empty());
}

#[test]
fn acceptor_max_message_size_builder() {
    let acceptor = WebSocketAcceptor::new().max_message_size(1024);
    assert_eq!(acceptor.config.max_message_size, 1024);
}

#[test]
fn ws_accept_error_source() {
    use std::error::Error;

    let err = WsAcceptError::Cancelled;
    assert!(err.source().is_none());

    let io_err = WsAcceptError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "broken"));
    assert!(io_err.source().is_some());
}

#[test]
fn ws_accept_error_from_io() {
    let io_err = io::Error::new(io::ErrorKind::ConnectionReset, "reset");
    let ws_err = WsAcceptError::from(io_err);
    assert!(matches!(ws_err, WsAcceptError::Io(_)));
    assert!(ws_err.to_string().contains("I/O error"));
}

// Pure data-type tests (wave 15 – CyanBarn)

#[test]
fn acceptor_debug() {
    let acceptor = WebSocketAcceptor::new();
    let dbg = format!("{acceptor:?}");
    assert!(dbg.contains("WebSocketAcceptor"));
}

#[test]
fn acceptor_clone() {
    let acceptor = WebSocketAcceptor::new()
        .protocol("chat")
        .max_frame_size(4096);
    let cloned = acceptor;
    assert_eq!(cloned.config.max_frame_size, 4096);
    assert_eq!(cloned.config.protocols.len(), 1);
}

#[test]
fn acceptor_close_timeout_default() {
    let acceptor = WebSocketAcceptor::default();
    // Default close timeout should be reasonable (non-zero).
    assert!(acceptor.config.close_config.close_timeout > Duration::ZERO);
}

#[test]
fn acceptor_builder_chain_all() {
    let acceptor = WebSocketAcceptor::new()
        .protocol("mqtt")
        .extension("permessage-deflate")
        .max_frame_size(512)
        .max_message_size(2048)
        .max_pending_write_bytes(1024)
        .ping_interval(Some(Duration::from_secs(15)))
        .close_timeout(Duration::from_secs(5));

    assert_eq!(acceptor.config.max_frame_size, 512);
    assert_eq!(acceptor.config.max_message_size, 2048);
    assert_eq!(acceptor.config.max_pending_write_bytes, 1024);
    assert_eq!(acceptor.config.ping_interval, Some(Duration::from_secs(15)));
    assert_eq!(
        acceptor.config.close_config.close_timeout,
        Duration::from_secs(5)
    );
}

#[test]
fn acceptor_ping_interval_none() {
    let acceptor = WebSocketAcceptor::new().ping_interval(None);
    assert_eq!(acceptor.config.ping_interval, None);
}

#[test]
fn ws_accept_error_display_invalid_request() {
    let err = WsAcceptError::InvalidRequest("missing Upgrade header".into());
    let s = err.to_string();
    assert!(s.contains("invalid request"));
    assert!(s.contains("missing Upgrade header"));
}

#[test]
fn ws_accept_error_display_cancelled() {
    let err = WsAcceptError::Cancelled;
    assert_eq!(err.to_string(), "accept cancelled");
}

#[test]
fn ws_accept_error_debug() {
    let err = WsAcceptError::Cancelled;
    let dbg = format!("{err:?}");
    assert!(dbg.contains("Cancelled"));
}

#[test]
fn ws_accept_error_from_ws_error() {
    let ws_err = WsError::ProtocolViolation("bad frame");
    let accept_err = WsAcceptError::from(ws_err);
    assert!(matches!(accept_err, WsAcceptError::Protocol(_)));
}

#[test]
fn pending_pong_queue_keeps_most_recent_payloads() {
    let mut pending = std::collections::VecDeque::new();
    for n in 0u8..20 {
        enqueue_pending_pong(&mut pending, crate::bytes::Bytes::from(vec![n]));
    }

    assert_eq!(pending.len(), MAX_PENDING_PONGS);
    let kept: Vec<u8> = pending
        .into_iter()
        .map(|payload| *payload.first().expect("single-byte payload"))
        .collect();
    assert_eq!(kept, (4u8..20).collect::<Vec<_>>());
}

#[test]
fn send_close_message_initiates_close_handshake() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws =
            ServerWebSocket::from_upgraded(TestIo::new(), WebSocketConfig::default(), accept, &[]);
        let cx = Cx::for_testing();

        assert!(ws.is_open(), "connection should start open");
        ws.send(&cx, Message::Close(None))
            .await
            .expect("sending close should succeed");
        assert!(
            !ws.is_open(),
            "sending Message::Close must transition handshake out of open state"
        );

        let err = ws
            .send(&cx, Message::text("late payload"))
            .await
            .expect_err("data frames must be rejected after close initiation");
        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::NotConnected),
            "expected NotConnected after close initiation, got {err:?}"
        );
    });
}

// A Ping or Pong payload over 125 bytes made send and ping panic in
// Frame::ping / Frame::pong. They now return ControlFrameTooLarge and
// write nothing.
#[test]
fn oversized_control_payloads_are_errors_not_panics() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws =
            ServerWebSocket::from_upgraded(TestIo::new(), WebSocketConfig::default(), accept, &[]);
        let cx = Cx::for_testing();
        let big = crate::bytes::Bytes::from(vec![0_u8; 126]);
        let results = [
            ws.send(&cx, Message::Ping(big.clone())).await,
            ws.send(&cx, Message::Pong(big.clone())).await,
            ws.ping(&cx, big.clone()).await,
        ];
        for result in results {
            assert!(
                matches!(result, Err(WsError::ControlFrameTooLarge(126))),
                "unexpected result {result:?}"
            );
        }
        assert!(ws.io.written.is_empty());
        ws.ping(&cx, crate::bytes::Bytes::from(vec![0_u8; 125]))
            .await
            .expect("a 125-byte ping is allowed");
        assert_eq!(ws.io.written.len(), 2 + 125);
    });
}

#[test]
fn send_rejects_frame_larger_than_pending_write_budget_before_writing() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let config = WebSocketConfig::default()
            .max_pending_write_bytes(4)
            .slow_consumer_policy(SlowConsumerPolicy::CloseWithTryAgainLater);
        let mut ws = ServerWebSocket::from_upgraded(TestIo::new(), config, accept, &[]);
        let cx = Cx::for_testing();

        let err = ws
            .send(&cx, Message::text("hello"))
            .await
            .expect_err("oversize encoded frame must be rejected before writing");

        assert!(
            matches!(
                err,
                WsError::OutboundBufferFull {
                    pending: 0,
                    attempted,
                    max: 4,
                    action: "close-with-1013",
                } if attempted > 4
            ),
            "expected outbound buffer cap error, got {err:?}"
        );
        assert!(
            ws.io.written.is_empty(),
            "budget rejection must not commit a partial server frame"
        );
        assert!(ws.is_closed(), "close policy must close the connection");
        assert_eq!(
            ws.close_handshake
                .our_reason()
                .and_then(|reason| reason.code),
            Some(crate::net::websocket::CloseCode::TryAgainLater)
        );
    });
}

#[test]
fn recv_keeps_close_received_state_if_response_send_fails() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let io = TestIo::with_read_data(encode_client_frame(Frame::close(Some(1000), None)))
            .with_write_failure();
        let mut ws = ServerWebSocket::from_upgraded(io, WebSocketConfig::default(), accept, &[]);
        let cx = Cx::for_testing();

        let err = ws
            .recv(&cx)
            .await
            .expect_err("close response write should fail");
        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected synthetic broken-pipe write failure, got {err:?}"
        );
        assert!(
            !ws.is_closed(),
            "failed close response writes must not incorrectly finish the handshake"
        );
        assert_eq!(
            ws.close_handshake.state(),
            crate::net::websocket::CloseState::CloseReceived,
            "failed close response writes must leave the handshake waiting for a retry"
        );
    });
}

#[test]
fn send_ignores_cancel_while_masked() {
    let accept = AcceptResponse {
        accept_key: String::new(),
        protocol: None,
        extensions: Vec::new(),
    };
    let cx = Cx::for_testing();
    cx.set_cancel_requested(true);
    let _guard = Cx::set_current(Some(cx.clone()));
    let mut ws =
        ServerWebSocket::from_upgraded(TestIo::new(), WebSocketConfig::default(), accept, &[]);
    let masked = Message::text("masked");

    cx.masked(|| future::block_on(ws.send(&cx, masked.clone())))
        .expect("masked server send should defer cancellation");

    assert_eq!(
        ws.io.written,
        encode_server_frame(Frame::from(masked)),
        "masked server send should still flush the original frame"
    );
    assert!(
        cx.is_cancel_requested(),
        "masked send must not clear the pending cancellation"
    );
    assert!(
        cx.checkpoint().is_err(),
        "cancellation must still surface after the mask is released"
    );
}

#[test]
fn send_mid_write_cancel_uses_explicit_cx_without_ambient_current() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::new().with_pending_first_write(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        assert!(
            Cx::current().is_none(),
            "regression must not rely on ambient Cx::current()"
        );

        let mut send = Box::pin(ws.send(&cx, Message::text("cancelled")));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(send.as_mut().poll(&mut poll_cx), Poll::Pending),
            "first send poll should park in the transport write"
        );

        cx.set_cancel_requested(true);
        let err = match send.as_mut().poll(&mut poll_cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected cancelled send error, got {other:?}"),
        };

        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted),
            "expected interrupted send after explicit Cx cancellation, got {err:?}"
        );
        drop(send);
        assert!(
            ws.io.written.is_empty(),
            "cancelled server send must not commit bytes after a pending write"
        );
        assert!(
            ws.write_buf.is_empty(),
            "cancelled server send must not leave buffered bytes when no write committed"
        );
    });
}

#[test]
fn pre_cancelled_send_emits_close_frame_before_error() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws =
            ServerWebSocket::from_upgraded(TestIo::new(), WebSocketConfig::default(), accept, &[]);
        let cx = Cx::for_testing();
        cx.set_cancel_requested(true);

        let err = ws
            .send(&cx, Message::text("cancelled"))
            .await
            .expect_err("pre-cancelled send should fail");

        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted),
            "expected interrupted send after pre-cancelled Cx, got {err:?}"
        );
        assert_eq!(
            ws.close_handshake.state(),
            CloseState::CloseSent,
            "pre-cancelled send should initiate a close handshake"
        );
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1001), None)),
            "pre-cancelled server send should emit exactly one going-away close frame"
        );
    });
}

#[test]
fn cancellation_closes_with_the_configured_code() {
    // br-asupersync-y6naky: CloseConfig::with_cancellation_code was
    // accepted but cancellation always sent GoingAway (1001).
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let config = WebSocketConfig {
            close_config: super::super::CloseConfig::new()
                .with_cancellation_code(super::super::CloseCode::ServiceRestart),
            ..WebSocketConfig::default()
        };
        let mut ws = ServerWebSocket::from_upgraded(TestIo::new(), config, accept, &[]);
        let cx = Cx::for_testing();
        cx.set_cancel_requested(true);
        let _ = ws.send(&cx, Message::text("cancelled")).await;
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1012), None)),
            "the cancellation close frame carries the configured code"
        );
    });
}

#[test]
fn cancelled_send_does_not_flush_frame_later() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::new().with_pending_first_write(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let cancelled = Message::text("cancelled");
        let delivered = Message::text("delivered");
        let mut cancelled_send = Box::pin(ws.send(&cx, cancelled));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(cancelled_send.as_mut().poll(&mut poll_cx), Poll::Pending),
            "first send should park before any bytes are written"
        );
        drop(cancelled_send);

        assert!(
            ws.write_buf.is_empty(),
            "dropping a parked send must not leave its frame in the shared write buffer"
        );

        ws.send(&cx, delivered.clone())
            .await
            .expect("second send should succeed");

        let expected = vec![129, 9, 100, 101, 108, 105, 118, 101, 114, 101, 100];
        assert_eq!(
            ws.io.written, expected,
            "later flushes must not emit bytes from a cancelled send"
        );
    });
}

#[test]
fn cancelled_send_after_partial_write_preserves_tail_for_later_flush() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::new().with_partial_first_write(1),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let cancelled = Message::text("cancelled");
        let delivered = Message::text("delivered");
        let expected_cancelled = encode_server_frame(Frame::from(cancelled.clone()));
        let expected_delivered = encode_server_frame(Frame::from(delivered.clone()));
        let mut cancelled_send = Box::pin(ws.send(&cx, cancelled));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(cancelled_send.as_mut().poll(&mut poll_cx), Poll::Pending),
            "send should park after the first byte is written and the remainder is buffered"
        );
        drop(cancelled_send);

        assert!(
            !ws.write_buf.is_empty(),
            "after any byte hits the wire, the unwritten tail must stay durable"
        );
        assert_eq!(
            ws.io.written,
            expected_cancelled[..1].to_vec(),
            "the transport should contain only the committed prefix before retry"
        );

        ws.send(&cx, delivered)
            .await
            .expect("later sends should flush the durable tail first");

        assert_eq!(
            ws.io.written,
            [expected_cancelled, expected_delivered].concat(),
            "retrying send must finish the first server frame before appending the second"
        );
    });
}

// br-asupersync-fmw87f L4: a due Ping was refused while the tail of a partly
// written frame filled the budget, and recv returned that error before the
// flush that makes room. Every recv failed so until the Ping's deadline ended
// the connection.
#[test]
fn a_due_ping_follows_the_tail_that_an_abandoned_send_retained() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};
    use std::sync::Arc;

    const INTERVAL: Duration = Duration::from_secs(10);
    let clock = Arc::new(VirtualClock::new());
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(79, 1),
        TaskId::new_for_test(79, 1),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock))),
        None,
    );
    let from_peer =
        ["one", "two"].map(|text| encode_client_frame(Frame::from(Message::text(text))));
    let data = Message::binary(vec![7; 100]);
    let data_frame = encode_server_frame(Frame::from(data.clone()));
    let mut ws = ServerWebSocket::from_upgraded(
        TestIo::with_read_data(from_peer.concat()).with_partial_first_write(2),
        WebSocketConfig::new()
            .ping_interval(Some(INTERVAL))
            .max_pending_write_bytes(data_frame.len()),
        AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        },
        &[],
    );

    let first = future::block_on(ws.recv(&cx));
    assert!(
        matches!(&first, Ok(Some(Message::Text(text))) if text == "one"),
        "the first recv starts the heartbeat: {first:?}"
    );
    {
        let mut send = std::pin::pin!(ws.send(&cx, data));
        let mut poll_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(send.as_mut().poll(&mut poll_cx).is_pending());
    }
    assert_eq!(ws.io.written.len(), 2);
    assert_eq!(ws.write_buf.len(), data_frame.len() - 2, "the tail stays");

    clock.advance(INTERVAL.as_nanos() as u64);
    let second = future::block_on(ws.recv(&cx));
    assert!(
        matches!(&second, Ok(Some(Message::Text(text))) if text == "two"),
        "the retained tail does not refuse the Ping: {second:?}"
    );
    let payload = [b"asup-hb:".as_slice(), &1_u64.to_be_bytes()].concat();
    let ping = encode_server_frame(Frame::ping(payload));
    assert_eq!(ws.io.written, [data_frame, ping].concat());
}

#[test]
fn close_after_cancelled_recv_flushes_pending_echo_without_second_close() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let read_data = encode_client_frame(Frame::close(Some(1000), None));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(read_data).with_pending_first_write(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let mut cancelled_recv = Box::pin(ws.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(cancelled_recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "recv should park while flushing the echoed close response"
        );
        drop(cancelled_recv);

        assert_eq!(
            ws.close_handshake.state(),
            CloseState::CloseReceived,
            "cancelling recv mid-flush must leave the echoed response pending"
        );
        assert!(
            !ws.write_buf.is_empty(),
            "the echoed close response should stay buffered for a later retry"
        );

        ws.close(&cx, CloseReason::going_away())
            .await
            .expect("close should finish the pending echoed response");

        assert!(
            ws.is_closed(),
            "finishing the pending echoed response must close the handshake"
        );
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1000), None)),
            "retrying close after a cancelled recv must not append a second close frame"
        );
    });
}

// RFC 6455 section 5.5.1: the server MUST close the TCP connection once
// the close handshake is complete. Neither close() nor a recv that echoed
// the client's Close shut the transport down, so it stayed open until the
// value was dropped while the client waited for it.
#[test]
fn server_shuts_down_the_transport_after_the_close_handshake() {
    future::block_on(async {
        let accept = || AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let cx = Cx::for_testing();
        let client_close = encode_client_frame(Frame::close(Some(1000), None));

        // The client starts the close: recv echoes it, then shuts down.
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(client_close.clone()),
            WebSocketConfig::default(),
            accept(),
            &[],
        );
        let message = ws.recv(&cx).await.expect("recv the client's close");
        assert!(matches!(message, Some(Message::Close(_))), "{message:?}");
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1000), None))
        );
        assert_eq!(ws.io.shutdown_calls, 1);

        // The server starts the close: close() shuts down after the reply.
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(client_close),
            WebSocketConfig::default(),
            accept(),
            &[],
        );
        ws.close(&cx, CloseReason::normal())
            .await
            .expect("close handshake");
        assert!(ws.is_closed());
        assert_eq!(ws.io.shutdown_calls, 1);
        assert!(
            ws.recv(&cx).await.unwrap().is_none(),
            "explicit close consumes its reply"
        );
        assert_eq!(ws.io.shutdown_calls, 1);
    });
}

#[test]
fn server_recv_retains_peer_close_through_write_flush_and_shutdown() {
    use std::future::Future;
    use std::task::{Context, Waker};

    for parked_at in 0..3 {
        let peer = Frame::close(Some(4002), Some("deployment complete"));
        let mut io = TestIo::with_read_data(encode_client_frame(peer));
        io.stall_writes = parked_at == 0;
        io.stall_flush = parked_at == 1;
        io.stall_shutdown = parked_at == 2;
        let mut ws = ServerWebSocket::from_upgraded(
            io,
            WebSocketConfig::default(),
            AcceptResponse {
                accept_key: String::new(),
                protocol: None,
                extensions: Vec::new(),
            },
            &[],
        );
        let cx = Cx::for_testing();
        let mut receive = Box::pin(ws.recv(&cx));
        assert!(
            receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(receive);
        assert!(ws.close_handshake.has_pending_peer_close());
        assert_eq!(ws.io.written.is_empty(), parked_at == 0);
        assert_eq!(ws.io.shutdown_calls, usize::from(parked_at == 2));
        assert!(cx.inner.read().cancel_waker_registrations.is_empty());
        ws.io.stall_writes = false;
        ws.io.stall_flush = false;
        ws.io.stall_shutdown = false;
        let receipt = future::block_on(ws.recv(&cx)).unwrap();
        let Some(Message::Close(Some(reason))) = receipt else {
            panic!("server lost the peer Close: {receipt:?}");
        };
        assert_eq!(reason.code, None);
        assert_eq!(reason.raw_code, Some(4002));
        assert_eq!(reason.text.as_deref(), Some("deployment complete"));
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(4002), None))
        );
        assert_eq!(ws.io.shutdown_calls, if parked_at == 2 { 2 } else { 1 });
        let shutdown_calls = ws.io.shutdown_calls;
        assert!(future::block_on(ws.recv(&cx)).unwrap().is_none());
        assert_eq!(
            ws.io.shutdown_calls, shutdown_calls,
            "delivered receipt is not replayed"
        );
    }
}

#[test]
fn server_crossing_close_delivers_peer_reason_and_finishes_shutdown() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let mut io = TestIo::with_read_data(encode_client_frame(Frame::close(
        Some(1001),
        Some("peer restart"),
    )));
    io.stall_flush = true;
    let mut ws = ServerWebSocket::from_upgraded(
        io,
        WebSocketConfig::default(),
        AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        },
        &[],
    );
    let cx = Cx::for_testing();
    let mut sending = Box::pin(ws.send(&cx, Message::Close(Some(CloseReason::normal()))));
    assert!(
        sending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(sending);
    // The local buffer is empty, but the crossing Close still owes its
    // transport flush before the peer notification can be delivered.
    assert!(ws.write_buf.is_empty());
    let mut receiving = Box::pin(ws.recv(&cx));
    assert!(
        receiving
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(receiving);
    assert!(ws.close_handshake.has_pending_peer_close());
    assert_eq!(ws.io.shutdown_calls, 0);
    ws.io.stall_flush = false;
    ws.io.stall_shutdown = true;
    let mut receiving = Box::pin(ws.recv(&cx));
    assert!(
        receiving
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(receiving);
    ws.io.stall_shutdown = false;
    let receipt = future::block_on(ws.recv(&cx)).unwrap();
    assert!(matches!(receipt, Some(Message::Close(Some(reason)))
            if reason.raw_code == Some(1001) && reason.text.as_deref() == Some("peer restart")));
    assert!(future::block_on(ws.recv(&cx)).unwrap().is_none());
    assert_eq!(
        ws.io.written,
        encode_server_frame(CloseReason::normal().to_frame()),
        "the peer response must not generate a second local Close"
    );
    assert_eq!(ws.io.shutdown_calls, 2);
}

#[test]
fn server_dropped_recv_or_explicit_close_keeps_receipt_deadline_and_cancel_priority() {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId, Time};
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    for via_explicit_close in [false, true] {
        for (cancel, expire) in [(false, true), (true, false), (true, true)] {
            let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let cx = Cx::new_with_drivers(
                RegionId::new_for_test(78, 1),
                TaskId::new_for_test(78, 1),
                Budget::INFINITE,
                None,
                None,
                None,
                Some(timer.clone()),
                None,
            );
            let mut io =
                TestIo::with_read_data(encode_client_frame(Frame::close(Some(1000), None)));
            io.stall_shutdown = true;
            let mut config = WebSocketConfig::default();
            config.close_config.close_timeout = Duration::from_secs(10);
            config.ping_interval = None;
            let mut ws = ServerWebSocket::from_upgraded(
                io,
                config,
                AcceptResponse {
                    accept_key: String::new(),
                    protocol: None,
                    extensions: Vec::new(),
                },
                &[],
            );
            let counter = Arc::new(WakeCount(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut first = Box::pin(async {
                if via_explicit_close {
                    ws.close(&cx, CloseReason::going_away())
                        .await
                        .map(|()| None)
                } else {
                    ws.recv(&cx).await
                }
            });
            assert!(first.as_mut().poll(&mut task).is_pending());
            clock.set(Time::from_secs(106));
            drop(first);
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            let mut retry = Box::pin(ws.recv(&cx));
            assert!(retry.as_mut().poll(&mut task).is_pending());
            clock.set(Time::from_secs(109));
            assert_eq!(timer.process_timers(), 0);
            let before = counter.0.load(Ordering::SeqCst);
            if cancel {
                cx.set_cancel_requested(true);
            }
            if expire {
                clock.set(Time::from_secs(110));
                assert!(
                    timer.process_timers() > 0,
                    "retry retains the original close deadline"
                );
            }
            assert!(
                counter.0.load(Ordering::SeqCst) > before,
                "parked shutdown must be woken"
            );
            let result = retry.as_mut().poll(&mut task);
            if cancel {
                assert!(
                    matches!(result, Poll::Ready(Err(WsError::Io(ref error)))
                    if error.kind() == io::ErrorKind::Interrupted),
                    "{result:?}"
                );
            } else {
                assert!(matches!(result, Poll::Ready(Ok(None))), "{result:?}");
            }
            drop(retry);
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            ws.io.stall_shutdown = false;
            let receipt = future::block_on(ws.recv(&Cx::for_testing())).unwrap();
            if expire {
                assert!(
                    receipt.is_none(),
                    "a timed-out shutdown never turns into a successful peer Close receipt"
                );
            } else {
                assert!(
                    matches!(receipt, Some(Message::Close(Some(reason))) if reason == CloseReason::normal()),
                    "cancellation must leave the receipt for a later caller"
                );
                assert!(
                    future::block_on(ws.recv(&Cx::for_testing()))
                        .unwrap()
                        .is_none()
                );
            }
            assert!(!ws.close_handshake.has_pending_peer_close());
            assert_eq!(
                ws.io.written,
                encode_server_frame(Frame::close(
                    Some(if via_explicit_close { 1001 } else { 1000 }),
                    None
                ))
            );
        }
    }
}

struct ServerCloseWake(std::sync::atomic::AtomicUsize);

impl std::task::Wake for ServerCloseWake {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn server_close_clock(
    start: u64,
) -> (
    std::sync::Arc<crate::time::VirtualClock>,
    crate::time::TimerDriverHandle,
    Cx,
) {
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId, Time};
    use std::sync::Arc;

    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(start)));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(92, 1),
        TaskId::new_for_test(92, 1),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (clock, timer, cx)
}

fn server_close_socket(io: TestIo, timeout: Duration) -> ServerWebSocket<TestIo> {
    let mut config = WebSocketConfig::default();
    config.ping_interval = None;
    config.close_config.close_timeout = timeout;
    ServerWebSocket::from_upgraded(
        io,
        config,
        AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        },
        &[],
    )
}

// Poll once instead of blocking: a regression that parks a retry fails
// immediately. Making every transport operation ready also catches an
// expired connection that incorrectly resumes I/O and reports success.
fn assert_expired_server_performs_no_io(ws: &mut ServerWebSocket<TestIo>, cx: &Cx) {
    ws.io.stall_reads = false;
    ws.io.stall_writes = false;
    ws.io.stall_flush = false;
    ws.io.stall_shutdown = false;
    let before = ws.io.io_polls();
    for operation in [
        "recv",
        "close",
        "send_close",
        "ping",
        "send_ping",
        "send_pong",
    ] {
        let result = future::block_on(future::poll_once(async {
            let payload = crate::bytes::Bytes::from_static(b"late");
            match operation {
                "recv" => ws.recv(cx).await.map(|message| {
                    assert!(
                        message.is_none(),
                        "an expired close has no successful peer receipt"
                    );
                }),
                "close" => ws.close(cx, CloseReason::normal()).await,
                "send_close" => {
                    ws.send(cx, Message::Close(Some(CloseReason::normal())))
                        .await
                }
                "ping" => ws.ping(cx, payload).await,
                "send_ping" => ws.send(cx, Message::Ping(payload)).await,
                "send_pong" => ws.send(cx, Message::Pong(payload)).await,
                _ => unreachable!(),
            }
        }));
        if matches!(operation, "ping" | "send_ping" | "send_pong") {
            assert!(
                matches!(result, Some(Err(WsError::Io(ref error)))
                    if error.kind() == io::ErrorKind::TimedOut),
                "{operation}: {result:?}"
            );
        } else {
            assert!(matches!(result, Some(Ok(()))), "{operation}: {result:?}");
        }
        assert_eq!(
            ws.io.io_polls(),
            before,
            "{operation} touched an expired transport"
        );
    }
    assert!(cx.inner.read().cancel_waker_registrations.is_empty());
}

/// br-asupersync-fmw87f: send(Close), including its transport flush, owns
/// one absolute deadline even if its first waiter is dropped before completion.
#[test]
fn server_send_close_retains_deadline_across_dropped_write_and_flush() {
    use crate::types::Time;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    for park_flush in [false, true] {
        let (clock, timer, first_cx) = server_close_clock(100);
        let (_, _, later_cx) = server_close_clock(1_000_000);
        let mut io = TestIo::new();
        io.stall_writes = !park_flush;
        io.stall_flush = park_flush;
        let mut ws = server_close_socket(io, Duration::from_secs(10));
        let counter = Arc::new(ServerCloseWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut first = Box::pin(ws.send(&first_cx, Message::Close(Some(CloseReason::normal()))));
        assert!(first.as_mut().poll(&mut task).is_pending());
        drop(first);
        assert!(first_cx.inner.read().cancel_waker_registrations.is_empty());
        assert_eq!(ws.io.written.is_empty(), !park_flush);
        assert_eq!(
            ws.close_handshake.our_reason(),
            Some(&CloseReason::normal())
        );

        clock.set(Time::from_secs(106));
        let _ambient = Cx::set_current(Some(later_cx.clone()));
        let mut retry =
            Box::pin(ws.send(&later_cx, Message::Close(Some(CloseReason::going_away()))));
        assert!(
            retry.as_mut().poll(&mut task).is_pending(),
            "retry changed clock domains"
        );
        clock.set(Time::from_secs(109));
        assert_eq!(timer.process_timers(), 0);
        assert!(retry.as_mut().poll(&mut task).is_pending());
        let before = counter.0.load(Ordering::SeqCst);
        clock.set(Time::from_secs(110));
        assert!(
            timer.process_timers() > 0,
            "send(Close) must retain its first deadline"
        );
        assert!(
            counter.0.load(Ordering::SeqCst) > before,
            "the timer wakes a parked Close"
        );
        assert!(matches!(
            retry.as_mut().poll(&mut task),
            Poll::Ready(Ok(()))
        ));
        drop(retry);

        assert!(ws.is_closed());
        assert!(ws.close_handshake.timed_out());
        assert_eq!(
            ws.close_handshake.our_reason(),
            Some(&CloseReason::normal())
        );
        assert_eq!(ws.io.shutdown_calls, 0);
        if park_flush {
            assert_eq!(
                ws.io.written,
                encode_server_frame(CloseReason::normal().to_frame())
            );
        } else {
            assert!(ws.io.written.is_empty());
        }
        assert_expired_server_performs_no_io(&mut ws, &later_cx);
    }
}

/// br-asupersync-fmw87f: a successfully written Close still bounds later
/// reads and user/automatic control writes, on the initiating clock.
#[test]
fn server_send_close_bounds_later_receives_and_control_io_on_original_clock() {
    use crate::types::Time;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    for (operation, park_flush) in [
        ("recv", false),
        ("close", false),
        ("ping", false),
        ("ping", true),
        ("pong", false),
        ("pong", true),
        ("recv_pong", false),
        ("recv_pong", true),
        ("close_pong", false),
    ] {
        let (clock, timer, first_cx) = server_close_clock(100);
        let (_, _, later_cx) = server_close_clock(1_000_000);
        let peer_ping = operation.ends_with("_pong");
        let mut io = if peer_ping {
            TestIo::with_read_data(encode_client_frame(Frame::ping(
                crate::bytes::Bytes::from_static(b"peer"),
            )))
        } else {
            TestIo::new()
        };
        io.stall_reads = !peer_ping;
        let mut ws = server_close_socket(io, Duration::from_secs(10));
        let sent = future::block_on(future::poll_once(
            ws.send(&first_cx, Message::Close(Some(CloseReason::normal()))),
        ));
        assert!(matches!(sent, Some(Ok(()))), "initial Close: {sent:?}");
        if !matches!(operation, "recv" | "close") {
            ws.io.stall_writes = !park_flush;
            ws.io.stall_flush = park_flush;
        }
        clock.set(Time::from_secs(103));
        let _ambient = Cx::set_current(Some(later_cx.clone()));
        let counter = Arc::new(ServerCloseWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut waiting = Box::pin(async {
            let payload = crate::bytes::Bytes::from_static(b"control");
            match operation {
                "recv" | "recv_pong" => ws.recv(&later_cx).await.map(|message| {
                    assert!(
                        message.is_none(),
                        "a peer Ping is not a successful close receipt"
                    );
                }),
                "close" | "close_pong" => ws.close(&later_cx, CloseReason::going_away()).await,
                "ping" => ws.ping(&later_cx, payload).await,
                "pong" => ws.send(&later_cx, Message::Pong(payload)).await,
                _ => unreachable!(),
            }
        });
        assert!(
            waiting.as_mut().poll(&mut task).is_pending(),
            "{operation}, flush={park_flush}"
        );
        clock.set(Time::from_secs(109));
        assert_eq!(timer.process_timers(), 0);
        assert!(waiting.as_mut().poll(&mut task).is_pending());
        let before = counter.0.load(Ordering::SeqCst);
        clock.set(Time::from_secs(110));
        assert!(
            timer.process_timers() > 0,
            "{operation} did not retain the original deadline"
        );
        assert!(counter.0.load(Ordering::SeqCst) > before);
        let result = waiting.as_mut().poll(&mut task);
        if matches!(operation, "ping" | "pong") {
            assert!(
                matches!(result, Poll::Ready(Err(WsError::Io(ref error)))
                    if error.kind() == io::ErrorKind::TimedOut),
                "{operation}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Poll::Ready(Ok(()))),
                "{operation}: {result:?}"
            );
        }
        drop(waiting);
        assert!(ws.is_closed());
        assert!(ws.close_handshake.timed_out());
        assert_eq!(ws.io.shutdown_calls, 0);
        if peer_ping {
            assert_eq!(
                ws.io.read_pos,
                ws.io.read_data.len(),
                "the peer Ping was actually read"
            );
            assert!(
                ws.io.write_calls >= 2,
                "the automatic Pong reached transport I/O"
            );
        }
        assert_expired_server_performs_no_io(&mut ws, &later_cx);
    }
}

/// br-asupersync-fmw87f: cancellation on the waiting caller wins over a
/// simultaneous expiry, without replacing or restarting the Close budget.
#[test]
fn server_close_waiters_preserve_cancellation_priority_at_expiry() {
    use crate::types::Time;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    for operation in ["recv", "close", "send_close", "pong"] {
        for expire in [false, true] {
            let (clock, timer, first_cx) = server_close_clock(100);
            let (_, _, later_cx) = server_close_clock(1_000_000);
            let mut io = TestIo::new();
            io.stall_reads = true;
            let mut ws = server_close_socket(io, Duration::from_secs(10));
            assert!(matches!(
                future::block_on(future::poll_once(
                    ws.send(&first_cx, Message::Close(Some(CloseReason::normal())))
                )),
                Some(Ok(()))
            ));
            ws.io.stall_flush = operation == "send_close";
            ws.io.stall_writes = operation == "pong";
            clock.set(Time::from_secs(106));
            let counter = Arc::new(ServerCloseWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut waiting = Box::pin(async {
                match operation {
                    "recv" => ws.recv(&later_cx).await.map(|_| ()),
                    "close" => ws.close(&later_cx, CloseReason::normal()).await,
                    "send_close" => {
                        ws.send(&later_cx, Message::Close(Some(CloseReason::normal())))
                            .await
                    }
                    "pong" => {
                        ws.send(
                            &later_cx,
                            Message::Pong(crate::bytes::Bytes::from_static(b"control")),
                        )
                        .await
                    }
                    _ => unreachable!(),
                }
            });
            assert!(waiting.as_mut().poll(&mut task).is_pending());
            if expire {
                clock.set(Time::from_secs(110));
                assert!(timer.process_timers() > 0);
            }
            let before = counter.0.load(Ordering::SeqCst);
            later_cx.set_cancel_requested(true);
            assert!(
                counter.0.load(Ordering::SeqCst) > before,
                "{operation} did not register cancellation"
            );
            let result = waiting.as_mut().poll(&mut task);
            assert!(
                matches!(result, Poll::Ready(Err(WsError::Io(ref error)))
                if error.kind() == io::ErrorKind::Interrupted),
                "{operation}, expire={expire}: {result:?}"
            );
            drop(waiting);
            assert!(later_cx.inner.read().cancel_waker_registrations.is_empty());
            assert!(
                !ws.close_handshake.timed_out(),
                "cancellation must win over expiry"
            );

            clock.set(Time::from_secs(110));
            assert_expired_server_performs_no_io(&mut ws, &Cx::for_testing());
        }
    }
}

#[test]
fn server_close_retry_before_deadline_preserves_frame_and_peer_reason() {
    use crate::types::Time;
    use std::future::Future;
    use std::task::{Context, Waker};

    for park_flush in [false, true] {
        let (clock, _, first_cx) = server_close_clock(100);
        let (_, _, later_cx) = server_close_clock(1_000_000);
        let mut io = TestIo::with_read_data(encode_client_frame(Frame::close(
            Some(4002),
            Some("peer drained"),
        )));
        if park_flush {
            io.stall_flush = true;
        } else {
            io = io.with_partial_first_write(1);
        }
        let mut ws = server_close_socket(io, Duration::from_secs(10));
        let mut first = Box::pin(ws.send(&first_cx, Message::Close(Some(CloseReason::normal()))));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(first);
        clock.set(Time::from_secs(106));
        ws.io.stall_flush = false;
        let _ambient = Cx::set_current(Some(later_cx.clone()));
        let received = future::block_on(future::poll_once(ws.recv(&later_cx)));
        assert!(
            matches!(received, Some(Ok(Some(Message::Close(Some(ref reason)))))
                if reason.raw_code == Some(4002) && reason.text.as_deref() == Some("peer drained")),
            "{received:?}"
        );
        assert!(ws.is_closed());
        assert!(!ws.close_handshake.timed_out());
        assert_eq!(
            ws.io.written,
            encode_server_frame(CloseReason::normal().to_frame())
        );
        assert_eq!(ws.io.shutdown_calls, 1);
        let polls = ws.io.io_polls();
        assert!(matches!(
            future::block_on(future::poll_once(ws.recv(&later_cx))),
            Some(Ok(None))
        ));
        assert_eq!(
            ws.io.io_polls(),
            polls,
            "a consumed peer Close must not repeat shutdown"
        );
    }
}

#[test]
fn server_zero_close_budget_never_polls_transport() {
    let (_, _, cx) = server_close_clock(100);
    let mut ws = server_close_socket(TestIo::new(), Duration::ZERO);
    let sent = future::block_on(future::poll_once(
        ws.send(&cx, Message::Close(Some(CloseReason::normal()))),
    ));
    assert!(matches!(sent, Some(Ok(()))), "{sent:?}");
    assert_eq!(ws.io.io_polls(), (0, 0, 0, 0));
    assert!(ws.is_closed());
    assert!(ws.close_handshake.timed_out());
    assert_expired_server_performs_no_io(&mut ws, &cx);
}

#[test]
fn recv_mid_read_cancel_uses_explicit_cx_without_ambient_current() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let read_data = encode_client_frame(Frame::binary(vec![1, 2, 3]));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(read_data).with_pending_first_read(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        assert!(
            Cx::current().is_none(),
            "regression must not rely on ambient Cx::current()"
        );

        let mut recv = Box::pin(ws.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "first receive poll should park in the transport read"
        );

        cx.set_cancel_requested(true);
        let err = match recv.as_mut().poll(&mut poll_cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected cancelled receive error, got {other:?}"),
        };
        drop(recv);

        assert!(
            matches!(err, WsError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted),
            "expected interrupted receive after explicit Cx cancellation, got {err:?}"
        );
        assert_eq!(
            ws.io.read_pos, 0,
            "cancelled server recv must not consume transport bytes after pending read"
        );
        assert!(
            ws.read_buf.is_empty(),
            "cancelled server recv must not seed the websocket read buffer"
        );
    });
}

#[test]
fn close_after_cancelled_recv_retries_pending_transport_flush_without_second_close() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let read_data = encode_client_frame(Frame::close(Some(1000), None));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(read_data).with_pending_first_flush(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let mut cancelled_recv = Box::pin(ws.recv(&cx));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(cancelled_recv.as_mut().poll(&mut poll_cx), Poll::Pending),
            "recv should park while the echoed close response is waiting on poll_flush"
        );
        drop(cancelled_recv);

        assert_eq!(
            ws.close_handshake.state(),
            CloseState::CloseReceived,
            "cancelling recv during poll_flush must leave the echoed response pending"
        );
        assert!(
            ws.write_buf.is_empty(),
            "all close-response bytes should already be written before the deferred flush"
        );
        assert_eq!(
            ws.io.flush_calls, 1,
            "the cancelled recv should have attempted exactly one transport flush"
        );

        ws.close(&cx, CloseReason::going_away())
            .await
            .expect("close should retry the deferred transport flush");

        assert!(
            ws.is_closed(),
            "retrying the deferred flush must close the handshake"
        );
        assert_eq!(
            ws.io.written,
            encode_server_frame(Frame::close(Some(1000), None)),
            "retrying close after a cancelled recv must not append a second close frame"
        );
        assert_eq!(
            ws.io.flush_calls, 2,
            "close should retry the deferred transport flush once"
        );
    });
}

#[test]
fn close_retry_flushes_partially_sent_close_without_second_close() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let peer_close = encode_client_frame(Frame::close(Some(1000), None));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(peer_close).with_partial_first_write(1),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let expected = encode_server_frame(Frame::close(Some(1001), None));
        let mut cancelled_close = Box::pin(ws.close(&cx, CloseReason::going_away()));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);

        assert!(
            matches!(cancelled_close.as_mut().poll(&mut poll_cx), Poll::Pending),
            "close should park after partially writing the initiated close frame"
        );
        drop(cancelled_close);

        assert_eq!(
            ws.close_handshake.state(),
            CloseState::CloseSent,
            "cancelling close after a partial write must keep the handshake in CloseSent"
        );
        assert!(
            !ws.write_buf.is_empty(),
            "the initiated close tail must remain buffered after partial I/O"
        );
        assert_eq!(
            ws.io.written,
            expected[..1].to_vec(),
            "only the committed close-frame prefix should hit the transport before retry"
        );

        ws.close(&cx, CloseReason::going_away())
            .await
            .expect("retrying close should flush the durable close tail and finish");

        assert!(
            ws.is_closed(),
            "the peer close should complete the handshake"
        );
        assert_eq!(
            ws.io.written, expected,
            "retrying close must finish the original server close frame without appending another"
        );
    });
}

/// br-asupersync-fmw87f M2: a close() dropped before the first byte of
/// its Close frame was written still sends that Close when retried. The
/// frame sat in a local buffer, so the retry found the handshake
/// CloseSent, flushed an empty buffer and finished without ever sending
/// a Close.
#[test]
fn close_dropped_before_writing_sends_its_close_on_retry() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let peer_close = encode_client_frame(Frame::close(Some(1000), None));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(peer_close).with_pending_first_write(),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();
        let expected = encode_server_frame(Frame::close(Some(1001), None));
        let mut dropped_close = Box::pin(ws.close(&cx, CloseReason::going_away()));
        let waker = std::task::Waker::noop().clone();
        let mut poll_cx = std::task::Context::from_waker(&waker);
        assert!(
            matches!(dropped_close.as_mut().poll(&mut poll_cx), Poll::Pending),
            "close parks before its first write"
        );
        drop(dropped_close);
        assert_eq!(ws.close_handshake.state(), CloseState::CloseSent);
        assert!(ws.io.written.is_empty(), "nothing reached the transport");

        ws.close(&cx, CloseReason::going_away())
            .await
            .expect("the retried close finishes");
        assert!(ws.is_closed());
        assert_eq!(ws.io.written, expected, "the retry sent the original Close");
    });
}

/// br-asupersync-fmw87f: close_timeout bounds writing our Close as well
/// as waiting for the answer. A peer that stopped reading held close()
/// until cancellation, and without cancellation it never returned.
#[test]
fn close_on_a_stalled_peer_ends_at_the_close_timeout() {
    struct NeverWritableIo;
    impl AsyncRead for NeverWritableIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for NeverWritableIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let closer = std::thread::Builder::new()
        .name("ws-stalled-close-timeout".into())
        .spawn(move || {
            let accept = AcceptResponse {
                accept_key: String::new(),
                protocol: None,
                extensions: Vec::new(),
            };
            let mut config = WebSocketConfig::default();
            config.close_config.close_timeout = std::time::Duration::from_millis(100);
            let outcome = future::block_on(async {
                let mut ws = ServerWebSocket::from_upgraded(NeverWritableIo, config, accept, &[]);
                let result = ws.close(&Cx::for_testing(), CloseReason::normal()).await;
                (result, ws.is_closed())
            });
            let _ = done_tx.send(outcome);
        })
        .expect("spawn closer thread");

    let (result, closed) = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("close() must end at its close timeout; it never returned");
    closer.join().expect("closer thread");
    assert!(result.is_ok(), "{result:?}");
    assert!(closed, "the connection is closed after the timeout");
}

#[test]
fn close_replies_to_ping_before_finishing_handshake() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let read_data = [
            encode_client_frame(Frame::ping(crate::bytes::Bytes::from_static(b"hb"))),
            encode_client_frame(Frame::close(Some(1000), None)),
        ]
        .concat();
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(read_data),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();

        ws.close(&cx, CloseReason::going_away())
            .await
            .expect("close should answer ping and finish handshake");

        assert!(ws.is_closed(), "peer close should complete the handshake");
        assert_eq!(
            ws.io.written,
            [
                encode_server_frame(Frame::close(Some(1001), None)),
                encode_server_frame(Frame::pong(crate::bytes::Bytes::from_static(b"hb"))),
            ]
            .concat(),
            "close must still reply to ping frames received during the handshake"
        );
    });
}

#[test]
fn write_external_cancel_wakes_a_parked_write() {
    // br-asupersync-2k3o9x: the server write path (flush_write_buf_with_cx /
    // write_buf_to_io_with_cx) parked on a stalled reader — a client that
    // connects then stops reading, so its TCP receive window fills and
    // poll_write never completes — must be woken by an external cancel, not
    // hang until the OS TCP timeout. NeverWritableIo returns Pending forever
    // WITHOUT self-waking, so the CancelWakerGuard's registered Waker is the
    // only thing that can re-poll the block_on task. (The existing
    // with_pending_first_write mock calls wake_by_ref before returning
    // Pending, so it only exercises the self-poll checkpoint, never this
    // truly-parked cross-thread cancel path.) client.rs has the identical
    // write path, fixed in 8947b2263.
    struct NeverWritableIo;
    impl AsyncRead for NeverWritableIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for NeverWritableIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let cx = Cx::for_testing();
    let canceller = cx.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let writer = std::thread::Builder::new()
        .name("ws-parked-writer".into())
        .spawn(move || {
            let started = std::time::Instant::now();
            let result = future::block_on(async {
                let accept = AcceptResponse {
                    accept_key: String::new(),
                    protocol: None,
                    extensions: Vec::new(),
                };
                let mut ws = ServerWebSocket::from_upgraded(
                    NeverWritableIo,
                    WebSocketConfig::default(),
                    accept,
                    &[],
                );
                assert!(ws.is_open(), "connection should start open");
                // Buffer bytes so the flush loop must call poll_write, which
                // parks forever on NeverWritableIo.
                ws.write_buf
                    .extend_from_slice(b"a parked frame the stalled reader never drains");
                ws.flush_write_buf_with_cx(Some(&cx)).await
            });
            let _ = done_tx.send((result, started.elapsed()));
        })
        .expect("spawn writer thread");

    std::thread::sleep(std::time::Duration::from_millis(150));
    canceller.cancel_with(
        crate::types::CancelKind::User,
        Some("external cancel while ws write is parked"),
    );

    let (result, elapsed) = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("cancel must wake the parked write; the write never returned");
    writer.join().expect("writer thread");
    assert!(
        matches!(result, Err(WsError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted),
        "expected an Interrupted cancel from a parked write, got {result:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "cancel must wake the parked write promptly, took {elapsed:?}"
    );
}

/// close() whose Close frame parks on a peer that stopped reading ends
/// when its explicit Cx is cancelled (br-asupersync-fmw87f). The handshake
/// is CloseSent by then, and the write path ignored cancellation in that
/// state, so close() hung forever. NeverWritableIo never self-wakes: only
/// the registered cancel waker can re-poll the task.
#[test]
fn close_on_a_stalled_peer_ends_when_cancelled() {
    struct NeverWritableIo;
    impl AsyncRead for NeverWritableIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for NeverWritableIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let cx = Cx::for_testing();
    let canceller = cx.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let closer = std::thread::Builder::new()
        .name("ws-stalled-close".into())
        .spawn(move || {
            let result = future::block_on(async {
                let accept = AcceptResponse {
                    accept_key: String::new(),
                    protocol: None,
                    extensions: Vec::new(),
                };
                let mut ws = ServerWebSocket::from_upgraded(
                    NeverWritableIo,
                    WebSocketConfig::default(),
                    accept,
                    &[],
                );
                ws.close(&cx, CloseReason::normal()).await
            });
            let _ = done_tx.send(result);
        })
        .expect("spawn closer thread");

    std::thread::sleep(std::time::Duration::from_millis(150));
    canceller.cancel_with(
        crate::types::CancelKind::User,
        Some("external cancel while the close frame is parked"),
    );

    let result = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("cancel must end a close parked on a stalled peer; close() never returned");
    closer.join().expect("closer thread");
    assert!(
        matches!(result, Err(WsError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted),
        "expected an Interrupted cancel, got {result:?}"
    );
}

/// RFC 6455 §7.1.7: once message assembly fails the connection, `recv`
/// must not deliver the data frame buffered behind the violation.
#[test]
fn recv_processes_no_data_after_an_assembly_failure() {
    future::block_on(async {
        let accept = AcceptResponse {
            accept_key: String::new(),
            protocol: None,
            extensions: Vec::new(),
        };
        let mut wire =
            encode_client_frame(Frame::text(crate::bytes::Bytes::from_static(&[0xFF, 0xFE])));
        wire.extend(encode_client_frame(Frame::text(
            crate::bytes::Bytes::from_static(b"after-failure"),
        )));
        let mut ws = ServerWebSocket::from_upgraded(
            TestIo::with_read_data(wire),
            WebSocketConfig::default(),
            accept,
            &[],
        );
        let cx = Cx::for_testing();

        let first = ws.recv(&cx).await;
        assert!(
            first.is_err(),
            "invalid UTF-8 text must fail the connection, got {first:?}"
        );
        let second = ws.recv(&cx).await;
        assert!(
            !matches!(second, Ok(Some(Message::Text(_) | Message::Binary(_)))),
            "data after the failure must not be delivered, got {second:?}"
        );
    });
}

fn upgraded(io: TestIo, config: WebSocketConfig) -> ServerWebSocket<TestIo> {
    let accept = AcceptResponse {
        accept_key: String::new(),
        protocol: None,
        extensions: Vec::new(),
    };
    ServerWebSocket::from_upgraded(io, config, accept, &[])
}

// br-asupersync-5aioka item 5, as on the client: the peer learns why the
// server ends the connection.
#[test]
fn a_failed_receive_sends_one_close_with_its_code() {
    let cx = Cx::for_testing();
    for (wire, code) in [
        (encode_server_frame(Frame::text("unmasked")), 1002),
        (encode_client_frame(Frame::text(vec![0xFF, 0xFE])), 1007),
        (encode_client_frame(Frame::binary(vec![0; 64])), 1009),
    ] {
        let config = WebSocketConfig::default().max_frame_size(32);
        let mut ws = upgraded(TestIo::with_read_data(wire), config);
        future::block_on(ws.recv(&cx)).expect_err("the peer broke the protocol");
        assert!(ws.is_closed());
        let close = encode_server_frame(Frame::close(Some(code), None));
        assert_eq!(ws.io.written, close, "one Close with {code}");

        future::block_on(ws.recv(&cx)).expect_err("a failed connection stays failed");
        assert_eq!(ws.io.written, close, "nothing follows the Close");
    }
}

#[test]
fn a_failed_receive_does_not_wait_for_its_close() {
    let cx = Cx::for_testing();
    let bad = encode_client_frame(Frame::text(vec![0xFF]));
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    let mut stalled = TestIo::with_read_data(bad.clone());
    stalled.stall_writes = true;
    for (io, taken) in [
        (stalled, 0),
        (
            TestIo::with_read_data(bad.clone()).with_partial_first_write(3),
            3,
        ),
        (TestIo::with_read_data(bad).with_write_failure(), 0),
    ] {
        let mut ws = upgraded(io, WebSocketConfig::default());
        for attempt in 0..2 {
            let received = std::pin::pin!(ws.recv(&cx)).poll(&mut task);
            assert!(
                matches!(received, Poll::Ready(Err(_))),
                "attempt {attempt}: {received:?}"
            );
            assert_eq!(ws.io.written.len(), taken, "attempt {attempt}");
            assert!(ws.write_buf.is_empty(), "attempt {attempt}");
        }
    }
}

#[test]
fn the_close_policy_sends_its_1013() {
    let config = WebSocketConfig::default()
        .max_pending_write_bytes(64)
        .slow_consumer_policy(SlowConsumerPolicy::CloseWithTryAgainLater);
    let mut ws = upgraded(TestIo::new(), config);
    let refused = future::block_on(ws.send(&Cx::for_testing(), Message::binary(vec![0; 100])));
    assert!(matches!(refused, Err(WsError::OutboundBufferFull { .. })));
    assert!(ws.is_closed());
    let close = Frame::close(Some(1013), Some("outbound write buffer full"));
    assert_eq!(
        ws.io.written,
        encode_server_frame(close),
        "the Close alone, no byte of the refused frame"
    );
}
