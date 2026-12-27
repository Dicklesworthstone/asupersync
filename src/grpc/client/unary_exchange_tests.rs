//! Deterministic transport faults through the actual pooled unary clients.
//! Requests and responses still use the production HTTP/2 and gRPC codecs.

use super::*;
use crate::grpc::client::{
    BalancedChannel, BalancedGrpcClient, Channel, GrpcClient, NativeH2Io, NativeH2TestIo,
    lock_unpoisoned, native_now,
};
use crate::grpc::{Code, MetadataValue, Request, Response};
use crate::http::h2::connection::CLIENT_PREFACE;
use crate::http::h2::frame::{DataFrame, Frame, HeadersFrame, PingFrame, SettingsFrame};
use crate::http::h2::hpack::Encoder;
use crate::http::h2::{Connection, FrameCodec, Settings, SettingsBuilder};
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, CancelKind, Time};
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};
use std::time::{Duration, Instant};

const PATH: &str = "/test.UnaryDuplex/Apply";
const WATCHDOG: Duration = Duration::from_secs(10);
const WRITE_FAILURE: &str = "remaining unary upload failed";
type CallResult = Result<Response<Bytes>, Status>;

#[derive(Clone, Copy, Debug, Default)]
enum Fault {
    #[default]
    None,
    Pending,
    BrokenPipe,
    ConnectionReset,
}

impl Fault {
    fn poll(self) -> Poll<std::io::Result<()>> {
        match self {
            Self::None => Poll::Ready(Ok(())),
            Self::Pending => Poll::Pending,
            Self::BrokenPipe | Self::ConnectionReset => Poll::Ready(Err(std::io::Error::new(
                if matches!(self, Self::BrokenPipe) {
                    std::io::ErrorKind::BrokenPipe
                } else {
                    std::io::ErrorKind::ConnectionReset
                },
                WRITE_FAILURE,
            ))),
        }
    }
}

#[derive(Debug, Default)]
struct Evidence {
    written: Vec<u8>,
    write_polls: usize,
    flush_polls: usize,
    read_polls: usize,
    response_read_polls: usize,
    blocked_writes: usize,
    successful_flushes: usize,
    drops: usize,
}

#[derive(Debug)]
struct ScriptIo {
    evidence: Arc<Mutex<Evidence>>,
    idle_frames: BytesMut,
    replies: VecDeque<(u32, BytesMut)>,
    upload_fault: Fault,
    read_pending: bool,
    read_error: Option<std::io::ErrorKind>,
    max_read: usize,
    flush_fault: Fault,
    idle_write_fault: Fault,
    idle_flush_fault: Fault,
    idle_read_pending: bool,
    // The complete request HEADERS are accepted before this prefix of DATA
    // and the configured upload fault. The response is therefore causal.
    partial_data_prefix: usize,
    max_write: usize,
    alternate_pending: bool,
    parked_last_write: bool,
    require_request_end: bool,
    block_controls_after_read: bool,
    response_started: bool,
    cancel_on_last_read: Option<Cx>,
    cancel_on_idle_io: Option<Cx>,
}

impl ScriptIo {
    fn new(replies: Vec<(u32, BytesMut)>) -> Self {
        Self {
            evidence: Arc::new(Mutex::new(Evidence::default())),
            idle_frames: BytesMut::new(),
            replies: replies.into(),
            upload_fault: Fault::None,
            read_pending: false,
            read_error: None,
            max_read: usize::MAX,
            flush_fault: Fault::None,
            idle_write_fault: Fault::None,
            idle_flush_fault: Fault::None,
            idle_read_pending: false,
            partial_data_prefix: 0,
            max_write: usize::MAX,
            alternate_pending: false,
            parked_last_write: false,
            require_request_end: false,
            block_controls_after_read: false,
            response_started: false,
            cancel_on_last_read: None,
            cancel_on_idle_io: None,
        }
    }
}

impl NativeH2TestIo for ScriptIo {}

fn last_request_stream(wire: &[u8], ended: bool) -> u32 {
    let mut input = BytesMut::from(wire);
    let mut decoder = FrameCodec::new();
    let mut last = 0;
    while let Some(frame) = decoder.decode(&mut input).expect("accepted HTTP/2 bytes") {
        match frame {
            Frame::Headers(frame) if !ended || frame.end_stream => last = frame.stream_id,
            Frame::Data(frame) if ended && frame.end_stream => last = frame.stream_id,
            _ => {}
        }
    }
    last
}

impl AsyncRead for ScriptIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let last = {
            let mut evidence = lock_unpoisoned(&self.evidence);
            evidence.read_polls += 1;
            last_request_stream(&evidence.written, self.require_request_end)
        };
        if !self.idle_frames.is_empty() {
            let length = buffer.remaining().min(self.idle_frames.len());
            buffer.put_slice(&self.idle_frames.split_to(length));
            return if self.idle_read_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            };
        }
        let max_read = self.max_read;
        let Some((stream_id, reply)) = self.replies.front_mut() else {
            return Poll::Pending;
        };
        // refresh() sees an idle connection. A future stream's response is
        // never supplied before that request was dispatched on this transport.
        if *stream_id > last {
            return Poll::Pending;
        }
        let length = buffer.remaining().min(reply.len()).min(max_read);
        buffer.put_slice(&reply.split_to(length));
        let ended = reply.is_empty();
        self.response_started = true;
        lock_unpoisoned(&self.evidence).response_read_polls += 1;
        if ended {
            self.replies.pop_front();
            if let Some(owner) = self.cancel_on_last_read.take() {
                owner.cancel_with(CancelKind::User, Some("cancel during final response read"));
            }
        }
        if let Some(kind) = self.read_error {
            Poll::Ready(Err(std::io::Error::new(kind, "unary response read failed")))
        } else if self.read_pending {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for ScriptIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        lock_unpoisoned(&self.evidence).write_polls += 1;
        if self.block_controls_after_read && self.response_started {
            lock_unpoisoned(&self.evidence).blocked_writes += 1;
            return Poll::Pending;
        }
        let request_started =
            last_request_stream(&lock_unpoisoned(&self.evidence).written, false) != 0;
        if !request_started && !matches!(self.idle_write_fault, Fault::None) {
            if let Some(owner) = self.cancel_on_idle_io.take() {
                owner.cancel_with(CancelKind::User, Some("cancel idle control write"));
            }
            lock_unpoisoned(&self.evidence).blocked_writes += 1;
            return self.idle_write_fault.poll().map(|result| result.map(|()| bytes.len()));
        }
        if request_started && !matches!(self.upload_fault, Fault::None) {
            if self.partial_data_prefix != 0 {
                let length = self.partial_data_prefix.min(bytes.len());
                self.partial_data_prefix -= length;
                lock_unpoisoned(&self.evidence).written.extend_from_slice(&bytes[..length]);
                return Poll::Ready(Ok(length));
            }
            lock_unpoisoned(&self.evidence).blocked_writes += 1;
            return self.upload_fault.poll().map(|result| result.map(|()| bytes.len()));
        }
        if self.alternate_pending && !self.parked_last_write {
            self.parked_last_write = true;
            task.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.parked_last_write = false;
        let length = self.max_write.min(bytes.len());
        lock_unpoisoned(&self.evidence).written.extend_from_slice(&bytes[..length]);
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let request_started =
            last_request_stream(&lock_unpoisoned(&self.evidence).written, false) != 0;
        let fault = if request_started {
            self.flush_fault
        } else {
            if let Some(owner) = self.cancel_on_idle_io.take() {
                owner.cancel_with(CancelKind::User, Some("cancel idle control flush"));
            }
            self.idle_flush_fault
        };
        let mut evidence = lock_unpoisoned(&self.evidence);
        evidence.flush_polls += 1;
        if matches!(fault, Fault::None) {
            evidence.successful_flushes += 1;
        }
        fault.poll()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for ScriptIo {
    fn drop(&mut self) {
        lock_unpoisoned(&self.evidence).drops += 1;
    }
}

fn framed(payload: &[u8]) -> Bytes {
    let mut body = BytesMut::new();
    body.extend_from_slice(&[0]);
    body.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    body.extend_from_slice(payload);
    body.freeze()
}

fn headers(
    encoder: &mut Encoder,
    wire: &mut BytesMut,
    stream: u32,
    fields: &[Header],
    end: bool,
) {
    let mut block = BytesMut::new();
    encoder.encode(fields, &mut block);
    Frame::Headers(HeadersFrame::new(stream, block.freeze(), end, true))
        .encode(wire)
        .unwrap();
}

fn response(stream: u32, payload: &[u8], frame_size: usize, end_on_data: bool) -> BytesMut {
    let mut encoder = Encoder::new();
    let mut wire = BytesMut::new();
    let mut fields = vec![
        Header::new(":status", "200"),
        Header::new("content-type", "application/grpc"),
        Header::new("x-receipt", "accepted"),
    ];
    if end_on_data {
        fields.push(Header::new("grpc-status", "0"));
    }
    headers(&mut encoder, &mut wire, stream, &fields, false);
    let body = framed(payload);
    let chunks = body.chunks(frame_size);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        Frame::Data(DataFrame::new(
            stream,
            Bytes::copy_from_slice(chunk),
            end_on_data && index + 1 == count,
        ))
        .encode(&mut wire)
        .unwrap();
    }
    if !end_on_data {
        headers(
            &mut encoder,
            &mut wire,
            stream,
            &[Header::new("grpc-status", "0")],
            true,
        );
    }
    wire
}

fn rejection(stream: u32) -> BytesMut {
    let mut encoder = Encoder::new();
    let mut wire = BytesMut::new();
    headers(
        &mut encoder,
        &mut wire,
        stream,
        &[
            Header::new(":status", "200"),
            Header::new("content-type", "application/grpc"),
            Header::new("grpc-status", "7"),
            Header::new("grpc-message", "operation%20rejected"),
            Header::new("grpc-status-details-bin", "cmVjZWlwdA"),
        ],
        true,
    );
    wire
}

fn runtime(workers: usize) -> Runtime {
    if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    }
    .build()
    .unwrap()
}

async fn channel(listener: &TcpListener, limit: usize, timeout: Option<Duration>) -> Channel {
    let mut builder = Channel::builder(format!("http://{}", listener.local_addr().unwrap()))
        .max_send_message_size(1024 * 1024)
        .max_recv_message_size(limit)
        .reuse_connections(1);
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    builder.connect().await.unwrap()
}

fn seed(channel: &Channel, io: ScriptIo) -> Arc<Mutex<Evidence>> {
    let evidence = Arc::clone(&io.evidence);
    let mut connection = Connection::client(SettingsBuilder::client().build());
    connection
        .process_frame(Frame::Settings(SettingsFrame::new(Vec::new())))
        .unwrap();
    while connection.next_frame().is_some() {}
    channel.unary_pool.as_ref().unwrap().put(
        NativeH2Conn {
            io: NativeH2Io::Injected(Box::new(io)),
            connection,
            codec: FrameCodec::new(),
            inbound: BytesMut::new(),
            idle_since: native_now(),
        },
        native_now(),
    );
    evidence
}

async fn call(channel: Channel, owner: &Cx, balanced: bool, payload: Bytes) -> CallResult {
    if balanced {
        BalancedGrpcClient::new(BalancedChannel::new(vec![channel]).unwrap())
            .unary(owner, PATH, Request::new(payload))
            .await
    } else {
        GrpcClient::new(channel)
            .unary_with_cx(owner, PATH, Request::new(payload))
            .await
    }
}

// Scripted readiness is entirely local. A fixed number of polls avoids a
// hanging regression if the old write-before-read implementation is restored.
fn finish_scripted<F: Future + Send>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut task = Context::from_waker(Waker::noop());
    for _ in 0..2048 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut task) {
            return result;
        }
    }
    panic!("scripted unary exchange waited for an unrelated remaining write");
}

fn pool_len(channel: &Channel) -> usize {
    lock_unpoisoned(&channel.unary_pool.as_ref().unwrap().idle).len()
}

fn no_dial(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
}

fn complete_requests(wire: &[u8]) -> Vec<(u32, Bytes)> {
    let mut connection = Connection::server(Settings::server());
    connection
        .process_frame(Frame::Settings(SettingsFrame::new(Vec::new())))
        .unwrap();
    let mut input = BytesMut::from(wire);
    let mut decoder = FrameCodec::new();
    let mut requests = Vec::new();
    let mut body = BytesMut::new();
    while let Some(frame) = decoder.decode(&mut input).unwrap() {
        if let Some(ReceivedFrame::Data {
            stream_id,
            data,
            end_stream,
        }) = connection.process_frame(frame).unwrap()
        {
            body.extend_from_slice(&data);
            if end_stream {
                requests.push((stream_id, std::mem::take(&mut body).freeze()));
            }
        }
    }
    assert!(input.is_empty());
    assert!(body.is_empty(), "request body was truncated");
    requests
}

#[test]
fn terminal_response_survives_pending_and_failed_remaining_uploads() {
    for workers in [1, 2] {
        let runtime = runtime(workers);
        runtime.block_on(Box::pin(async {
            let owner = Cx::current().unwrap();
            for balanced in [false, true] {
                for fault in [Fault::Pending, Fault::BrokenPipe, Fault::ConnectionReset] {
                    for rejected in [false, true] {
                        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                        let channel = channel(&listener, 1024, None).await;
                        let reply = if rejected {
                            rejection(1)
                        } else {
                            response(1, b"committed once", 16_384, false)
                        };
                        let mut io = ScriptIo::new(vec![(1, reply)]);
                        io.upload_fault = fault;
                        io.partial_data_prefix = 3;
                        let evidence = seed(&channel, io);
                        let result = finish_scripted(call(
                            channel.clone(),
                            &owner,
                            balanced,
                            Bytes::from_static(b"apply mutation"),
                        ));
                        if rejected {
                            let status = result.unwrap_err();
                            assert_eq!(status.code(), Code::PermissionDenied);
                            assert_eq!(status.message(), "operation rejected");
                            assert_eq!(status.details().unwrap().as_ref(), b"receipt");
                        } else {
                            let reply = result.unwrap();
                            assert_eq!(reply.get_ref().as_ref(), b"committed once");
                            assert_eq!(
                                reply.metadata().get("x-receipt"),
                                Some(&MetadataValue::Ascii("accepted".to_owned())),
                            );
                        }
                        assert_eq!(pool_len(&channel), 0, "partial frame must never be pooled");
                        let evidence = lock_unpoisoned(&evidence);
                        assert!(evidence.blocked_writes > 0);
                        assert_eq!(last_request_stream(&evidence.written, true), 0);
                        assert_eq!(evidence.drops, 1);
                        no_dial(&listener);
                    }
                }
            }
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn terminal_response_survives_pending_or_failed_transport_flush() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for fault in [Fault::Pending, Fault::BrokenPipe] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(vec![(1, response(1, b"receipt", 16_384, false))]);
            io.flush_fault = fault;
            io.require_request_end = true;
            let evidence = seed(&channel, io);
            let result = finish_scripted(call(
                channel.clone(), &owner, false, Bytes::from_static(b"full mutation"),
            ))
            .unwrap();
            assert_eq!(result.get_ref().as_ref(), b"receipt");
            let evidence = lock_unpoisoned(&evidence);
            assert_eq!(complete_requests(&evidence.written), vec![(1, framed(b"full mutation"))]);
            assert!(evidence.flush_polls > 0);
            assert_eq!(evidence.successful_flushes, 0);
            assert_eq!(evidence.drops, 1);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn flow_control_blocked_upload_is_not_reused_after_an_early_response() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, None).await;
        let evidence = seed(&channel, ScriptIo::new(vec![(1, rejection(1))]));
        let status = finish_scripted(call(
            channel.clone(), &owner, false, Bytes::from(vec![42; 128 * 1024]),
        ))
        .unwrap_err();
        assert_eq!(status.code(), Code::PermissionDenied);
        let evidence = lock_unpoisoned(&evidence);
        assert!(evidence.successful_flushes > 0, "eligible bytes really flushed");
        assert!(evidence.written.len() > 65_535);
        assert_eq!(last_request_stream(&evidence.written, true), 0);
        assert_eq!(evidence.drops, 1, "flow-control queue still owns request bytes");
        assert_eq!(pool_len(&channel), 0);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn terminal_data_does_not_wait_for_its_connection_window_update() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 64 * 1024, None).await;
        let payload = vec![93; 40 * 1024];
        // Keep the final WINDOW_UPDATE blocked but deliver a valid gRPC
        // result in terminal trailers. The early-status variant below must
        // never be mistaken for this successful exchange.
        let mut io = ScriptIo::new(vec![(1, response(1, &payload, 16_384, false))]);
        io.require_request_end = true;
        io.block_controls_after_read = true;
        let evidence = seed(&channel, io);
        let reply = finish_scripted(call(
            channel.clone(), &owner, false, Bytes::from_static(b"get receipt"),
        ))
        .unwrap();
        assert_eq!(reply.get_ref().as_ref(), payload.as_slice());
        let evidence = lock_unpoisoned(&evidence);
        assert!(evidence.blocked_writes > 0, "response DATA queued a WINDOW_UPDATE");
        assert_eq!(complete_requests(&evidence.written), vec![(1, framed(b"get receipt"))]);
        assert_eq!(evidence.drops, 1);
        assert_eq!(pool_len(&channel), 0);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn early_status_followed_by_data_fin_never_succeeds_or_reenters_the_pool() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for balanced in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(vec![(1, response(1, b"unconfirmed", 16_384, true))]);
            io.require_request_end = true;
            let evidence = seed(&channel, io);
            let error = finish_scripted(call(
                channel.clone(),
                &owner,
                balanced,
                Bytes::from_static(b"mutation"),
            ))
            .unwrap_err();
            assert_eq!(error.code(), Code::Internal);
            assert!(error.message().contains("before terminal trailers"));
            let evidence = lock_unpoisoned(&evidence);
            assert_eq!(
                complete_requests(&evidence.written),
                vec![(1, framed(b"mutation"))]
            );
            assert_eq!(evidence.drops, 1);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn fragmented_response_keeps_reading_across_cooperative_yields_with_a_parked_writer() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, None).await;
        let payload = vec![7; 128];
        let mut io = ScriptIo::new(vec![(1, response(1, &payload, 1, false))]);
        io.upload_fault = Fault::Pending;
        let evidence = seed(&channel, io);
        let reply = finish_scripted(call(
            channel.clone(), &owner, false, Bytes::from_static(b"unfinished"),
        ))
        .unwrap();
        assert_eq!(reply.get_ref().as_ref(), payload.as_slice());
        assert!(lock_unpoisoned(&evidence).blocked_writes > POLL_STEPS);
        assert_eq!(pool_len(&channel), 0);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn partial_write_cursor_resumes_exactly_and_clean_exchange_reuses_one_transport() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, None).await;
        let mut io = ScriptIo::new(vec![
            (1, response(1, b"first", 16_384, false)),
            (3, response(3, b"second", 16_384, false)),
        ]);
        io.max_write = 3;
        io.alternate_pending = true;
        io.require_request_end = true;
        let evidence = seed(&channel, io);
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let reply = finish_scripted(call(
                channel.clone(), &owner, false, Bytes::copy_from_slice(payload),
            ))
            .unwrap();
            assert_eq!(reply.get_ref().as_ref(), payload);
            assert_eq!(pool_len(&channel), 1);
            assert_eq!(lock_unpoisoned(&evidence).drops, 0);
        }
        let requests = complete_requests(&lock_unpoisoned(&evidence).written);
        assert_eq!(requests, vec![(1, framed(b"first")), (3, framed(b"second"))]);
        drop(channel);
        assert_eq!(lock_unpoisoned(&evidence).drops, 1);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn failed_upload_without_a_terminal_response_is_reported_without_replay() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for balanced in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(Vec::new());
            io.upload_fault = Fault::BrokenPipe;
            io.partial_data_prefix = 3;
            let evidence = seed(&channel, io);
            let status = finish_scripted(call(
                channel.clone(), &owner, balanced, Bytes::from_static(b"ambiguous mutation"),
            ))
            .unwrap_err();
            assert_eq!(status.code(), Code::Unavailable);
            assert!(status.message().contains(WRITE_FAILURE));
            assert_eq!(lock_unpoisoned(&evidence).drops, 1);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn early_response_retains_receive_message_limits() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 16, None).await;
        let mut io = ScriptIo::new(vec![(1, response(1, &[1; 64], 16_384, false))]);
        io.upload_fault = Fault::Pending;
        let evidence = seed(&channel, io);
        let status = finish_scripted(call(
            channel.clone(), &owner, false, Bytes::from_static(b"request"),
        ))
        .unwrap_err();
        assert_eq!(status.code(), Code::ResourceExhausted);
        assert_eq!(lock_unpoisoned(&evidence).drops, 1);
        assert_eq!(pool_len(&channel), 0);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn parked_upload_cancellation_wakes_the_call_and_drop_releases_its_registration() {
    for cancel in [false, true] {
        let runtime = runtime(1);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on(Box::pin(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(Vec::new());
            io.upload_fault = Fault::Pending;
            let evidence = seed(&channel, io);
            let mut future = Box::pin(call(
                channel.clone(), &owner, false, Bytes::from_static(b"parked"),
            ));
            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            assert!(future.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            assert!(!owner.inner.read().cancel_waker_registrations.is_empty());
            if cancel {
                let before = wakes.0.load(Ordering::SeqCst);
                owner.cancel_with(CancelKind::User, Some("stop parked unary upload"));
                assert!(wakes.0.load(Ordering::SeqCst) > before);
                let status = finish_scripted(future.as_mut()).unwrap_err();
                assert_eq!(status.code(), Code::Cancelled);
            }
            drop(future);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert_eq!(lock_unpoisoned(&evidence).drops, 1);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn cancellation_on_final_read_wins_before_terminal_response_publication() {
    let runtime = runtime(1);
    let owner = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(Box::pin(async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, None).await;
        let mut io = ScriptIo::new(vec![(1, response(1, b"late receipt", 16_384, false))]);
        io.cancel_on_last_read = Some(owner.clone());
        let evidence = seed(&channel, io);
        let status = finish_scripted(call(
            channel.clone(), &owner, false, Bytes::from_static(b"mutation"),
        ))
        .unwrap_err();
        assert_eq!(status.code(), Code::Cancelled);
        assert_eq!(lock_unpoisoned(&evidence).drops, 1);
        assert_eq!(pool_len(&channel), 0);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn parked_upload_still_observes_the_original_call_deadline() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
    let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = RuntimeBuilder::current_thread()
        .with_timer_driver(driver.clone())
        .build()
        .unwrap();
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, Some(Duration::from_secs(2))).await;
        let mut io = ScriptIo::new(Vec::new());
        io.upload_fault = Fault::Pending;
        let evidence = seed(&channel, io);
        // `block_on` keeps a cancel waker of its own on its context.
        let runtime_wakers = owner.inner.read().cancel_waker_registrations.len();
        let mut future = Box::pin(call(
            channel.clone(), &owner, false, Bytes::from_static(b"deadline-bound"),
        ));
        assert!(future.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        clock.advance(2_000_000_000);
        let _ = driver.process_timers();
        let status = finish_scripted(future.as_mut()).unwrap_err();
        assert_eq!(status.code(), Code::DeadlineExceeded);
        drop(future);
        assert_eq!(lock_unpoisoned(&evidence).drops, 1);
        assert_eq!(pool_len(&channel), 0);
        assert_eq!(
            owner.inner.read().cancel_waker_registrations.len(),
            runtime_wakers
        );
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

fn idle_ping(io: &mut ScriptIo) {
    Frame::Ping(PingFrame::new(*b"idlepool"))
        .encode(&mut io.idle_frames)
        .unwrap();
}

// A real fresh transport proves that preflight fallback admits the request
// exactly once, after abandoning the idle connection with blocked controls.
fn one_request_peer(listener: &TcpListener) -> std::thread::JoinHandle<(u32, Bytes)> {
    listener.set_nonblocking(true).unwrap();
    let listener = listener.try_clone().unwrap();
    std::thread::spawn(move || {
        let until = Instant::now() + WATCHDOG;
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => panic!("fresh unary connection was not admitted: {other:?}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WATCHDOG)).unwrap();
        socket.set_write_timeout(Some(WATCHDOG)).unwrap();
        // This thread drops the socket while the client's SETTINGS acknowledgement may lie
        // unread in it. That close is a reset and discards what Nagle still holds back.
        socket.set_nodelay(true).unwrap();
        let mut preface = [0; CLIENT_PREFACE.len()];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, CLIENT_PREFACE);
        let mut connection = Connection::server(Settings::server());
        connection.queue_initial_settings();
        let mut decoder = FrameCodec::new();
        let mut input = BytesMut::new();
        let mut body = BytesMut::new();
        let stream_id = 'request: loop {
            while let Some(frame) = decoder.decode(&mut input).unwrap() {
                if let Some(ReceivedFrame::Data {
                    stream_id,
                    data,
                    end_stream,
                }) = connection.process_frame(frame).unwrap()
                {
                    body.extend_from_slice(&data);
                    if end_stream {
                        break 'request stream_id;
                    }
                }
            }
            let mut output = BytesMut::new();
            while let Some(frame) = connection.next_frame() {
                frame.encode(&mut output).unwrap();
            }
            socket.write_all(&output).unwrap();
            let mut bytes = [0; 4096];
            let length = socket.read(&mut bytes).unwrap();
            assert_ne!(length, 0, "request must finish on the fresh connection");
            input.extend_from_slice(&bytes[..length]);
        };
        let body = body.freeze();
        connection
            .send_headers(
                stream_id,
                vec![
                    Header::new(":status", "200"),
                    Header::new("content-type", "application/grpc"),
                ],
                false,
            )
            .unwrap();
        connection.send_data(stream_id, body.clone(), false).unwrap();
        connection
            .send_headers(stream_id, vec![Header::new("grpc-status", "0")], true)
            .unwrap();
        let mut output = BytesMut::new();
        while let Some(frame) = connection.next_frame() {
            frame.encode(&mut output).unwrap();
        }
        socket.write_all(&output).unwrap();
        (stream_id, body)
    })
}

#[test]
fn blocked_idle_control_output_is_retired_before_one_fresh_request() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for blocked_flush in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(Vec::new());
            idle_ping(&mut io);
            if blocked_flush {
                io.idle_flush_fault = Fault::Pending;
            } else {
                io.idle_write_fault = Fault::Pending;
            }
            let evidence = seed(&channel, io);
            let peer = one_request_peer(&listener);
            let reply = crate::time::timeout(
                owner.now(),
                WATCHDOG,
                call(channel.clone(), &owner, false, Bytes::from_static(b"exactly once")),
            )
            .await
            .expect("idle preflight must not wait for blocked output")
            .unwrap();
            assert_eq!(reply.get_ref().as_ref(), b"exactly once");
            assert_eq!(peer.join().unwrap(), (1, framed(b"exactly once")));
            let evidence = lock_unpoisoned(&evidence);
            assert_eq!(evidence.drops, 1);
            assert_eq!(last_request_stream(&evidence.written, false), 0);
            assert!(evidence.write_polls > 0, "idle PING really required an ACK");
            if blocked_flush {
                assert_eq!(evidence.flush_polls, 1);
            } else {
                assert_eq!(evidence.blocked_writes, 1);
            }
            no_dial(&listener);
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn cancellation_during_idle_control_output_does_not_redial() {
    for blocked_flush in [false, true] {
        let runtime = runtime(1);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on(Box::pin(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(Vec::new());
            idle_ping(&mut io);
            io.cancel_on_idle_io = Some(owner.clone());
            if blocked_flush {
                io.idle_flush_fault = Fault::Pending;
            } else {
                io.idle_write_fault = Fault::Pending;
            }
            let evidence = seed(&channel, io);
            let status = finish_scripted(call(
                channel.clone(), &owner, false, Bytes::from_static(b"must not dispatch"),
            ))
            .unwrap_err();
            assert_eq!(status.code(), Code::Cancelled);
            let evidence = lock_unpoisoned(&evidence);
            assert_eq!(evidence.drops, 1);
            assert_eq!(last_request_stream(&evidence.written, false), 0);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn response_progress_survives_pending_and_interrupted_reads() {
    for workers in [1, 2] {
        let runtime = runtime(workers);
        runtime.block_on(Box::pin(async {
            let owner = Cx::current().unwrap();
            for balanced in [false, true] {
                for interrupted in [false, true] {
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    let channel = channel(&listener, 1024, None).await;
                    let payload = vec![73; 128];
                    let mut io = ScriptIo::new(vec![(1, response(1, &payload, 1, false))]);
                    io.max_read = 7;
                    io.read_pending = !interrupted;
                    io.read_error = interrupted.then_some(std::io::ErrorKind::Interrupted);
                    io.require_request_end = true;
                    let evidence = seed(&channel, io);
                    let reply = finish_scripted(call(
                        channel.clone(),
                        &owner,
                        balanced,
                        Bytes::from_static(b"one mutation"),
                    ))
                    .unwrap();
                    assert_eq!(reply.get_ref().as_ref(), payload.as_slice());
                    assert!(lock_unpoisoned(&evidence).response_read_polls > POLL_STEPS);
                    assert_eq!(
                        complete_requests(&lock_unpoisoned(&evidence).written),
                        vec![(1, framed(b"one mutation"))]
                    );
                    assert_eq!(pool_len(&channel), 1);
                    no_dial(&listener);
                }
            }
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn terminal_response_precedes_same_read_failure_but_retires_connection() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for balanced in [false, true] {
            for rejected in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let channel = channel(&listener, 1024, None).await;
                let wire = if rejected {
                    rejection(1)
                } else {
                    response(1, b"committed", 16_384, false)
                };
                let mut io = ScriptIo::new(vec![(1, wire)]);
                io.read_error = Some(std::io::ErrorKind::ConnectionReset);
                io.require_request_end = true;
                let evidence = seed(&channel, io);
                let reply = finish_scripted(call(
                    channel.clone(),
                    &owner,
                    balanced,
                    Bytes::from_static(b"mutation"),
                ));
                if rejected {
                    let status = reply.unwrap_err();
                    assert_eq!(status.code(), Code::PermissionDenied);
                    assert_eq!(status.message(), "operation rejected");
                } else {
                    assert_eq!(reply.unwrap().get_ref().as_ref(), b"committed");
                }
                assert_eq!(lock_unpoisoned(&evidence).response_read_polls, 1);
                assert_eq!(lock_unpoisoned(&evidence).drops, 1);
                assert_eq!(pool_len(&channel), 0);
                no_dial(&listener);
            }
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn incomplete_response_read_failure_is_terminal_without_another_read_or_retry() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        for balanced in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let channel = channel(&listener, 1024, None).await;
            let mut io = ScriptIo::new(vec![(1, response(1, b"committed", 16_384, false))]);
            io.max_read = 1;
            io.read_error = Some(std::io::ErrorKind::ConnectionReset);
            io.require_request_end = true;
            let evidence = seed(&channel, io);
            let status = finish_scripted(call(
                channel.clone(),
                &owner,
                balanced,
                Bytes::from_static(b"mutation"),
            ))
            .unwrap_err();
            assert_eq!(status.code(), Code::Unavailable);
            assert!(status.message().contains("unary response read failed"));
            assert_eq!(lock_unpoisoned(&evidence).response_read_polls, 1);
            assert_eq!(lock_unpoisoned(&evidence).drops, 1);
            assert_eq!(pool_len(&channel), 0);
            no_dial(&listener);
        }
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn pooled_control_read_progress_is_processed_before_admitting_the_next_call() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let owner = Cx::current().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let channel = channel(&listener, 1024, None).await;
        let mut io = ScriptIo::new(vec![(1, response(1, b"response", 16_384, false))]);
        idle_ping(&mut io);
        io.idle_read_pending = true;
        let evidence = seed(&channel, io);
        let reply = finish_scripted(call(
            channel.clone(),
            &owner,
            false,
            Bytes::from_static(b"request"),
        ))
        .unwrap();
        assert_eq!(reply.get_ref().as_ref(), b"response");
        let mut accepted = BytesMut::from(lock_unpoisoned(&evidence).written.as_slice());
        let Some(Frame::Ping(ping)) = FrameCodec::new().decode(&mut accepted).unwrap() else {
            panic!("the idle PING must be answered before opening the next stream");
        };
        assert!(ping.ack);
        assert_eq!(ping.opaque_data, *b"idlepool");
        assert_eq!(pool_len(&channel), 1);
        no_dial(&listener);
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}
