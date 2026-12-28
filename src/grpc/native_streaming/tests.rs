//! Fixed wire fixtures supplement (not replace) native-runtime integration.
//! br-asupersync-server-stack-hardening-eeexl1.10.

use super::*;
use crate::grpc::codec::IdentityCodec;
use crate::time::VirtualClock;
use crate::types::{Budget, RegionId, TaskId};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};

enum ReadFinish {
    Ready,
    Pending,
    Error(io::ErrorKind),
    Cancel(Cx),
}

#[derive(Clone)]
struct OutputFailure {
    flush: bool,
    after_reads: usize,
    kind: io::ErrorKind,
    cancel: Option<Cx>,
}

#[derive(Default)]
struct Wire {
    input: Mutex<VecDeque<u8>>,
    read_steps: Mutex<VecDeque<(usize, ReadFinish)>>,
    output_failure: Mutex<Option<OutputFailure>>,
    output: Mutex<Vec<u8>>,
    reader: Mutex<Option<Waker>>,
    writer: Mutex<Option<Waker>>,
    eof: AtomicBool,
    flush_blocked: AtomicBool,
    write_credit: AtomicUsize,
    reads: AtomicUsize,
    output_polls: AtomicUsize,
    failed_output: AtomicUsize,
    drops: AtomicUsize,
}

impl Wire {
    fn new(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            input: Mutex::new(bytes.into()),
            write_credit: AtomicUsize::new(usize::MAX),
            ..Self::default()
        })
    }

    fn append(&self, bytes: &[u8]) {
        self.input.lock().unwrap().extend(bytes);
        let wake = self.reader.lock().unwrap().take();
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn allow_writes(&self) {
        self.write_credit.store(usize::MAX, Ordering::SeqCst);
        let wake = self.writer.lock().unwrap().take();
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn fail_output(&self, flush: bool, after_reads: usize, kind: io::ErrorKind) {
        *self.output_failure.lock().unwrap() = Some(OutputFailure {
            flush,
            after_reads,
            kind,
            cancel: None,
        });
    }

    fn output_error(&self, flush: bool) -> Option<io::Error> {
        self.output_polls.fetch_add(1, Ordering::SeqCst);
        let failure = self.output_failure.lock().unwrap().clone()?;
        if failure.flush != flush || self.reads.load(Ordering::SeqCst) < failure.after_reads {
            return None;
        }
        self.failed_output.fetch_add(1, Ordering::SeqCst);
        if let Some(owner) = failure.cancel {
            owner.cancel_with(CancelKind::User, Some("cancel inside transport output"));
        }
        Some(io::Error::new(failure.kind, "scripted output error"))
    }
}

struct ScriptIo(Arc<Wire>);
impl Drop for ScriptIo {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::SeqCst);
    }
}
impl AsyncRead for ScriptIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        let mut input = self.0.input.lock().unwrap();
        let step = self.0.read_steps.lock().unwrap().pop_front();
        if step.is_none() && input.is_empty() && !self.0.eof.load(Ordering::SeqCst) {
            *self.0.reader.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let limit = step
            .as_ref()
            .map_or(buf.remaining(), |(limit, _)| *limit)
            .min(buf.remaining());
        for _ in 0..limit {
            let Some(byte) = input.pop_front() else {
                break;
            };
            buf.put_slice(&[byte]);
        }
        drop(input);
        match step.map_or(ReadFinish::Ready, |(_, finish)| finish) {
            ReadFinish::Ready => Poll::Ready(Ok(())),
            ReadFinish::Pending => Poll::Pending,
            ReadFinish::Error(kind) => Poll::Ready(Err(io::Error::new(kind, "scripted read error"))),
            ReadFinish::Cancel(owner) => {
                owner.cancel_with(CancelKind::User, Some("cancel inside transport read"));
                Poll::Ready(Ok(()))
            }
        }
    }
}
impl AsyncWrite for ScriptIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.0.output_error(false) {
            return Poll::Ready(Err(error));
        }
        let credit = self.0.write_credit.load(Ordering::SeqCst);
        if credit == 0 {
            *self.0.writer.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = bytes.len().min(credit);
        self.0.output.lock().unwrap().extend_from_slice(&bytes[..n]);
        self.0.write_credit.fetch_sub(n, Ordering::SeqCst);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.0.output_error(true) {
            return Poll::Ready(Err(error));
        }
        if self.0.flush_blocked.load(Ordering::SeqCst) {
            *self.0.writer.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn complete<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut task = Context::from_waker(Waker::noop());
    // Only immediate fixed-fixture I/O: bounded polling accommodates the
    // production cooperative yield, never substitutes for a native wake test.
    for _ in 0..128 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut task) {
            return value;
        }
    }
    panic!("fixture unexpectedly parked");
}

fn context(clock: &Arc<VirtualClock>) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(1, 0),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(Arc::clone(clock))),
        None,
    )
}

fn channel() -> Channel {
    complete(Channel::connect("http://localhost:50051")).unwrap()
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn header_block(pairs: &[(&str, &str)], end: bool) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in pairs {
        assert!(name.len() < 128 && value.len() < 128);
        block.extend_from_slice(&[0, u8::try_from(name.len()).unwrap()]);
        block.extend_from_slice(name.as_bytes());
        block.push(u8::try_from(value.len()).unwrap());
        block.extend_from_slice(value.as_bytes());
    }
    frame(1, 4 | u8::from(end), 1, &block)
}

fn initial() -> Vec<u8> {
    let mut bytes = frame(4, 0, 0, &[]);
    bytes.extend(header_block(
        &[
            (":status", "200"),
            ("content-type", "application/grpc"),
            ("x-origin", "initial"),
        ],
        false,
    ));
    bytes
}

fn envelope(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

type Client = NativeServerStream<ScriptIo, IdentityCodec>;

fn open(wire: &Arc<Wire>, cx: &Cx) -> Client {
    complete(channel().server_streaming_on(
        cx,
        ScriptIo(Arc::clone(wire)),
        "/test.Service/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ))
    .unwrap()
}

fn keepalive_channel_with_policy(progress_aware: bool) -> Channel {
    let channel = complete(
        Channel::builder("http://localhost:50051")
            .keepalive_interval(Duration::from_secs(1))
            .keepalive_timeout(Duration::from_secs(2))
            .connect(),
    )
    .unwrap();
    if progress_aware {
        channel.with_progress_aware_keepalive()
    } else {
        channel
    }
}

fn written_frames(wire: &Wire) -> Vec<Frame> {
    let output = wire.output.lock().unwrap();
    let mut bytes = BytesMut::from(
        output
            .strip_prefix(CLIENT_PREFACE)
            .expect("H2 preface written first"),
    );
    let mut codec = FrameCodec::new();
    let mut frames = Vec::new();
    while let Some(frame) = crate::codec::Decoder::decode(&mut codec, &mut bytes).unwrap() {
        frames.push(frame);
    }
    assert!(
        bytes.is_empty(),
        "every observed outbound frame is complete"
    );
    frames
}

fn poll_client(client: &mut Client, waker: &Waker) -> Poll<Option<Result<Bytes, Status>>> {
    Pin::new(client).poll_next(&mut Context::from_waker(waker))
}

#[test]
fn channel_keepalive_timer_wakes_a_parked_read_and_matching_ack_rearms_it() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let mut client = open_on(&keepalive_channel_with_policy(false), &wire, &cx);
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&count));
    assert!(poll_client(&mut client, &waker).is_pending());
    assert!(sent_probes(&wire).is_empty());

    clock.advance_to(Time::from_secs(1));
    let before = count.0.load(Ordering::SeqCst);
    assert!(cx.timer_driver().unwrap().process_timers() > 0);
    assert!(
        count.0.load(Ordering::SeqCst) > before,
        "no socket event supplied the wake"
    );
    assert!(poll_client(&mut client, &waker).is_pending());
    assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);
    wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
    assert!(poll_client(&mut client, &waker).is_pending());

    clock.advance_to(Time::from_secs(2));
    assert!(poll_client(&mut client, &waker).is_pending());
    assert_eq!(
        sent_probes(&wire),
        vec![1_u64.to_be_bytes(), 2_u64.to_be_bytes()]
    );
    wire.append(&frame(6, 1, 0, &2_u64.to_be_bytes()));
    wire.append(&frame(0, 0, 1, &envelope(b"live")));
    wire.append(&header_block(&[("grpc-status", "0")], true));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"live"
    );
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn channel_keepalive_ready_noise_has_a_bounded_recovery_pass() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let mut client = open_on(&keepalive_channel_with_policy(true), &wire, &cx);
    clock.advance_to(Time::from_secs(1));
    assert!(poll_client(&mut client, Waker::noop()).is_pending());
    for _ in 0..BLOCKED_WRITE_EVENTS {
        wire.append(&frame(6, 1, 0, &99_u64.to_be_bytes()));
    }
    wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
    clock.advance_to(Time::from_secs(4));
    assert_eq!(
        complete(client.message()).unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn channel_keepalive_deadline_retires_partial_writes_and_parked_flushes() {
    for progress_aware in [false, true] {
        for block_flush in [false, true] {
            let clock = Arc::new(VirtualClock::new());
            let cx = context(&clock);
            let wire = Wire::new(initial());
            let mut client = open_on(&keepalive_channel_with_policy(progress_aware), &wire, &cx);
            let before = wire.output.lock().unwrap().len();
            if block_flush {
                wire.flush_blocked.store(true, Ordering::SeqCst);
            } else {
                wire.write_credit.store(3, Ordering::SeqCst);
            }
            let count = Arc::new(CountWake::default());
            let waker = Waker::from(Arc::clone(&count));
            clock.advance_to(Time::from_secs(1));
            assert!(poll_client(&mut client, &waker).is_pending());
            if block_flush {
                assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);
            } else {
                assert_eq!(wire.output.lock().unwrap().len(), before + 3);
            }
            let wakes = count.0.load(Ordering::SeqCst);
            assert!(poll_client(&mut client, &waker).is_pending());
            assert_eq!(
                count.0.load(Ordering::SeqCst),
                wakes,
                "a parked writer must not spin"
            );
            clock.advance_to(Time::from_secs(3));
            assert!(cx.timer_driver().unwrap().process_timers() > 0);
            assert!(count.0.load(Ordering::SeqCst) > wakes);
            assert_eq!(
                complete(client.message()).unwrap_err().code(),
                Code::Unavailable
            );
            assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
            assert!(!cx.is_cancel_requested());
        }
    }
}

#[test]
fn channel_keepalive_probe_never_splits_a_fragmented_header_block() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(Vec::new());
    let mut request = Request::new(Bytes::new());
    assert!(
        request
            .metadata_mut()
            .insert("x-large", "0123456789abcdef".repeat(3000))
    );
    let mut client = NativeServerStream::prepare(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        &keepalive_channel_with_policy(true),
        "/s/Watch",
        request,
        IdentityCodec,
    )
    .unwrap();
    let mut started_headers = false;
    for _ in 0..1024 {
        wire.write_credit.store(1, Ordering::SeqCst);
        assert!(poll_client(&mut client, Waker::noop()).is_pending());
        if client.outbound.get(3) == Some(&1) && client.written > 0 {
            assert_eq!(
                client.outbound[4] & 4,
                0,
                "fixture must require CONTINUATION"
            );
            started_headers = true;
            break;
        }
    }
    assert!(
        started_headers,
        "partial HEADERS must be witnessed before queueing a probe"
    );
    clock.advance_to(Time::from_secs(1));
    assert!(poll_client(&mut client, Waker::noop()).is_pending());
    wire.allow_writes();
    for _ in 0..8 {
        assert!(poll_client(&mut client, Waker::noop()).is_pending());
    }
    let frames = written_frames(&wire);
    assert!(matches!(frames.first(), Some(Frame::Settings(settings)) if !settings.ack));
    let mut in_headers = false;
    let mut probes = 0;
    for frame in frames {
        match frame {
            Frame::Headers(headers) => {
                assert!(!in_headers);
                in_headers = !headers.end_headers;
            }
            Frame::Continuation(continuation) => {
                assert!(in_headers);
                in_headers = !continuation.end_headers;
            }
            Frame::Ping(ping) if !ping.ack => {
                assert!(!in_headers, "PING cannot interrupt a header block");
                probes += 1;
            }
            _ => assert!(!in_headers),
        }
    }
    assert!(!in_headers);
    assert_eq!(probes, 1);
}

#[test]
fn channel_keepalive_cancellation_retires_its_timer_and_owned_transport() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let mut client = open_on(&keepalive_channel_with_policy(true), &wire, &cx);
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&count));
    clock.advance_to(Time::from_secs(1));
    assert!(poll_client(&mut client, &waker).is_pending());
    assert_eq!(sent_probes(&wire).len(), 1);
    cx.cancel_with(CancelKind::User, Some("cancel an actual keepalive wait"));
    assert_eq!(
        complete(client.message()).unwrap_err().code(),
        Code::Cancelled
    );
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    let wakes = count.0.load(Ordering::SeqCst);
    clock.advance_to(Time::from_secs(5));
    assert_eq!(cx.timer_driver().unwrap().process_timers(), 0);
    assert_eq!(
        count.0.load(Ordering::SeqCst),
        wakes,
        "retired keepalive must not wake its former owner"
    );
    assert!(complete(client.message()).unwrap().is_none());
}

#[test]
fn native_pull_messages_preserve_separate_metadata_and_terminal_details() {
    let wire = Wire::new(initial());
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut client = open(&wire, &cx);
    let mut data = envelope(b"first");
    data.extend(envelope(b"second"));
    wire.append(&frame(0, 0, 1, &data));
    wire.append(&header_block(
        &[
            ("grpc-status", "3"),
            ("grpc-message", "bad%20%25"),
            ("grpc-status-details-bin", "AP8="),
            ("x-origin", "trailing"),
            ("x-bin", "AQ==,Ag"),
        ],
        true,
    ));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"first"
    );
    let reads = wire.reads.load(Ordering::SeqCst);
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"second"
    );
    assert_eq!(
        wire.reads.load(Ordering::SeqCst),
        reads,
        "buffered message needs no read-ahead"
    );
    let status = complete(client.message()).unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(status.message(), "bad %");
    assert_eq!(status.details().unwrap().as_ref(), &[0, 255]);
    assert!(
        matches!(client.initial_metadata().get("x-origin"), Some(MetadataValue::Ascii(v)) if v == "initial")
    );
    let trailers = client.trailing_metadata().unwrap();
    assert!(matches!(trailers.get("x-origin"), Some(MetadataValue::Ascii(v)) if v == "trailing"));
    assert_eq!(
        trailers.iter().filter(|(key, _)| *key == "x-bin").count(),
        2
    );
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(
        client.terminal_status().unwrap().code(),
        Code::InvalidArgument
    );
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn interrupted_message_wait_preserves_fragment_and_unregisters_on_drop() {
    let wire = Wire::new(initial());
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut client = open(&wire, &cx);
    let bytes = envelope(b"fragmented");
    wire.append(&frame(0, 0, 1, &bytes[..7]));
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&count));
    {
        let mut wait = Box::pin(client.message());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    let written = wire.output.lock().unwrap().clone();
    wire.append(&frame(0, 0, 1, &bytes[7..]));
    wire.append(&header_block(&[("grpc-status", "0")], true));
    assert!(count.0.load(Ordering::SeqCst) > 0);
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"fragmented"
    );
    assert!(complete(client.message()).unwrap().is_none());
    assert!(wire.output.lock().unwrap().starts_with(&written));
    assert_eq!(
        wire.output
            .lock()
            .unwrap()
            .windows(CLIENT_PREFACE.len())
            .filter(|bytes| *bytes == CLIENT_PREFACE)
            .count(),
        1
    );
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn partial_transport_write_resumes_without_replaying_committed_prefix() {
    let wire = Wire::new(initial());
    wire.write_credit.store(5, Ordering::SeqCst);
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut client = open(&wire, &cx);
    assert_eq!(&*wire.output.lock().unwrap(), &CLIENT_PREFACE[..5]);
    {
        let mut wait = Box::pin(client.message());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    wire.allow_writes();
    wire.append(&frame(0, 0, 1, &envelope(b"resumed")));
    wire.append(&header_block(&[("grpc-status", "0")], true));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"resumed"
    );
    assert!(complete(client.message()).unwrap().is_none());
    let output = wire.output.lock().unwrap();
    assert!(output.starts_with(CLIENT_PREFACE));
    assert_eq!(
        output
            .windows(CLIENT_PREFACE.len())
            .filter(|bytes| *bytes == CLIENT_PREFACE)
            .count(),
        1
    );
}

#[test]
fn missing_status_truncation_and_early_eof_never_become_ok() {
    for (tail, eof, expected) in [
        (frame(0, 1, 1, &[]), false, Code::Internal),
        (frame(0, 1, 1, &[0, 0, 0, 0, 3, 1]), false, Code::Internal),
        (Vec::new(), true, Code::Unavailable),
    ] {
        let wire = Wire::new(initial());
        let mut client = open(&wire, &context(&Arc::new(VirtualClock::new())));
        wire.append(&tail);
        wire.eof.store(eof, Ordering::SeqCst);
        assert_eq!(complete(client.message()).unwrap_err().code(), expected);
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn oversized_declared_message_fails_before_its_payload_arrives() {
    let wire = Wire::new(initial());
    let cx = context(&Arc::new(VirtualClock::new()));
    let channel = complete(
        Channel::builder("http://localhost:50051")
            .max_recv_message_size(2)
            .connect(),
    )
    .unwrap();
    let mut client = complete(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/M",
        Request::new(Bytes::new()),
        IdentityCodec,
    ))
    .unwrap();
    wire.append(&frame(0, 0, 1, &[0, 0, 0, 0, 3]));
    assert_eq!(
        complete(client.message()).unwrap_err().code(),
        Code::ResourceExhausted
    );
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn headers_only_success_and_failure_do_not_invent_a_message() {
    for code in ["0", "16"] {
        let mut bytes = frame(4, 0, 0, &[]);
        bytes.extend(header_block(
            &[
                (":status", "200"),
                ("content-type", "application/grpc"),
                ("grpc-status", code),
            ],
            true,
        ));
        let wire = Wire::new(bytes);
        let mut client = open(&wire, &context(&Arc::new(VirtualClock::new())));
        let result = complete(client.message());
        if code == "0" {
            assert!(result.unwrap().is_none());
        } else {
            assert_eq!(result.unwrap_err().code(), Code::Unauthenticated);
        }
        assert!(complete(client.message()).unwrap().is_none());
    }
}

#[test]
fn malformed_and_unnegotiated_response_headers_fail_closed() {
    for extra in [
        vec![("content-type", "application/grpc-web")],
        vec![
            ("content-type", "application/grpc"),
            ("grpc-encoding", "gzip"),
        ],
        vec![("content-type", "application/grpc"), ("grpc-status", "0")],
        vec![
            ("content-type", "application/grpc"),
            ("content-type", "application/grpc"),
        ],
    ] {
        let mut headers = vec![(":status", "200")];
        headers.extend(extra);
        let mut bytes = frame(4, 0, 0, &[]);
        bytes.extend(header_block(&headers, false));
        let wire = Wire::new(bytes);
        let cx = context(&Arc::new(VirtualClock::new()));
        let result = complete(channel().server_streaming_on(
            &cx,
            ScriptIo(Arc::clone(&wire)),
            "/s/M",
            Request::new(Bytes::new()),
            IdentityCodec,
        ));
        assert!(result.is_err());
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

/// Review r27-e8 (br-asupersync-grpc-client-server-audit-jq0c7j): a
/// trailers-only error that names an encoding this client never negotiated
/// keeps its grpc-status; it used to fail INTERNAL "unnegotiated gRPC response
/// compression" before grpc-status was read, losing the code retries key on.
#[test]
fn trailers_only_status_wins_over_an_unnegotiated_response_encoding() {
    let headers = [
        (":status", "200"),
        ("content-type", "application/grpc"),
        ("grpc-encoding", "gzip"),
        ("grpc-status", "16"),
    ];
    let mut bytes = frame(4, 0, 0, &[]);
    bytes.extend(header_block(&headers, true));
    let wire = Wire::new(bytes);
    let cx = context(&Arc::new(VirtualClock::new()));
    let code = match complete(channel().server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/M",
        Request::new(Bytes::new()),
        IdentityCodec,
    )) {
        Ok(mut client) => complete(client.message()).unwrap_err().code(),
        Err(status) => status.code(),
    };
    assert_eq!(code, Code::Unauthenticated);
}

#[test]
fn unnegotiated_response_compression_maps_to_internal_error() {
    let headers = vec![
        (":status", "200"),
        ("content-type", "application/grpc"),
        ("grpc-encoding", "gzip"),
    ];
    let mut bytes = frame(4, 0, 0, &[]);
    bytes.extend(header_block(&headers, false));
    let wire = Wire::new(bytes);
    let cx = context(&Arc::new(VirtualClock::new()));
    let result = complete(channel().server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/M",
        Request::new(Bytes::new()),
        IdentityCodec,
    ));
    let err = result.expect_err("unnegotiated compression should fail");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(err.message(), "unnegotiated gRPC response compression");
}

#[test]
fn cancellation_wakes_a_parked_read_and_preserves_attribution() {
    for (cause, code) in [
        (CancelKind::User, Code::Cancelled),
        (CancelKind::Deadline, Code::DeadlineExceeded),
        (CancelKind::CostBudget, Code::ResourceExhausted),
    ] {
        let wire = Wire::new(initial());
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut client = open(&wire, &cx);
        let count = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut wait = Box::pin(client.message());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        cx.cancel_with(cause, Some("fixture cancellation"));
        assert!(
            count.0.load(Ordering::SeqCst) > 0,
            "no I/O event was injected"
        );
        assert!(
            matches!(wait.as_mut().poll(&mut Context::from_waker(&waker)), Poll::Ready(Err(status)) if status.code() == code)
        );
        drop(wait);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
        assert!(complete(client.message()).unwrap().is_none());
    }
}

#[test]
fn absolute_deadline_is_not_restarted_by_message_or_unrelated_ambient_clock() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let channel = complete(
        Channel::builder("http://localhost:50051")
            .timeout(Duration::from_secs(2))
            .connect(),
    )
    .unwrap();
    let mut client = complete(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/M",
        Request::new(Bytes::new()),
        IdentityCodec,
    ))
    .unwrap();
    clock.advance_to(Time::from_secs(1));
    wire.append(&frame(0, 0, 1, &envelope(b"one")));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"one"
    );
    let unrelated = context(&Arc::new(VirtualClock::starting_at(Time::from_secs(999))));
    let _guard = Cx::set_current(Some(unrelated));
    clock.advance_to(Time::from_secs(2));
    wire.append(&frame(0, 0, 1, &envelope(b"too late")));
    assert_eq!(
        complete(client.message()).unwrap_err().code(),
        Code::DeadlineExceeded
    );
    assert!(
        !cx.is_cancel_requested(),
        "local call timeout must not cancel caller"
    );
}

#[test]
fn header_timeout_does_not_limit_an_unbounded_stream_after_headers() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let mut client = open(&wire, &cx);
    assert!(client.header_timer.is_none());
    clock.advance_to(Time::from_secs(600));
    wire.append(&frame(0, 0, 1, &envelope(b"still alive")));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"still alive"
    );
    client.cancel();
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    assert_eq!(client.terminal_status().unwrap().code(), Code::Cancelled);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn path_metadata_and_window_admission_happen_before_any_transport_write() {
    let cx = context(&Arc::new(VirtualClock::new()));
    for path in ["missing", "/s", "/s/M/extra", "/s/M?query"] {
        let wire = Wire::new(Vec::new());
        assert!(
            complete(channel().server_streaming_on(
                &cx,
                ScriptIo(Arc::clone(&wire)),
                path,
                Request::new(Bytes::new()),
                IdentityCodec
            ))
            .is_err()
        );
        assert!(wire.output.lock().unwrap().is_empty());
    }
    for name in ["content-length", "grpc-status", "authorization"] {
        let wire = Wire::new(initial());
        let mut request = Request::new(Bytes::new());
        assert!(request.metadata_mut().insert(name, "private"));
        let result = complete(channel().server_streaming_on(
            &cx,
            ScriptIo(Arc::clone(&wire)),
            "/s/M",
            request,
            IdentityCodec,
        ));
        if name == "authorization" {
            let client = result.unwrap();
            assert!(!format!("{client:?}").contains("private"));
        } else {
            assert!(result.is_err());
            assert!(wire.output.lock().unwrap().is_empty());
        }
    }
    let mut config = ChannelConfig::default();
    config.initial_stream_window_size = 0;
    assert!(validate_config(&config).is_err());
    config.initial_stream_window_size = u32::MAX;
    assert!(validate_config(&config).is_err());
}

#[test]
fn deadline_meets_channel_request_and_parent_without_using_connect_timeout() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut metadata = Metadata::new();
    let mut config = ChannelConfig::default();
    assert_eq!(
        call_deadline(&cx, &metadata, &config, Time::ZERO).unwrap(),
        None
    );
    config.timeout = Some(Duration::from_secs(4));
    assert!(metadata.insert("grpc-timeout", "9S"));
    assert_eq!(
        call_deadline(&cx, &metadata, &config, Time::ZERO).unwrap(),
        Some(Time::from_secs(4))
    );
    assert!(metadata.insert("grpc-timeout", "1S"));
    assert_eq!(
        call_deadline(&cx, &metadata, &config, Time::ZERO)
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
}

fn connect_timeout_channel(timeout: Duration) -> Channel {
    complete(
        Channel::builder("http://localhost:50051")
            .connect_timeout(timeout)
            .connect(),
    )
    .unwrap()
}

/// br-asupersync-grpc-client-server-audit-jq0c7j item 10(a): connect_timeout
/// bounded the wait for the response HEADERS. grpc-go and grpc-java send them
/// lazily, with the first message, so a Watch whose first event came after
/// connect_timeout failed with DEADLINE_EXCEEDED. It now bounds only the
/// HTTP/2 handshake.
#[test]
fn connect_timeout_bounds_the_handshake_not_a_lazy_first_response() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    // The server's SETTINGS arrive at once; its headers come with the first event.
    let wire = Wire::new(frame(4, 0, 0, &[]));
    let channel = connect_timeout_channel(Duration::from_secs(1));
    let mut open = Box::pin(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(open.as_mut().poll(&mut task).is_pending());

    clock.advance_to(Time::from_secs(3));
    wire.append(&header_block(
        &[(":status", "200"), ("content-type", "application/grpc")],
        false,
    ));
    wire.append(&frame(0, 0, 1, &envelope(b"first event")));
    let Poll::Ready(result) = open.as_mut().poll(&mut task) else {
        panic!("the response headers were buffered");
    };
    let mut client =
        result.expect("headers after connect_timeout are accepted once SETTINGS arrived");
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"first event"
    );
}

/// The handshake itself stays bounded: a peer that never sends SETTINGS
/// fails at connect_timeout.
#[test]
fn connect_timeout_still_bounds_a_peer_that_never_sends_settings() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(Vec::new());
    let channel = connect_timeout_channel(Duration::from_secs(1));
    let mut open = Box::pin(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(open.as_mut().poll(&mut task).is_pending());

    clock.advance_to(Time::from_secs(1));
    match open.as_mut().poll(&mut task) {
        Poll::Ready(Err(status)) => assert_eq!(status.code(), Code::DeadlineExceeded),
        Poll::Ready(Ok(_)) => panic!("a stream opened without a handshake"),
        Poll::Pending => panic!("the handshake wait outlived connect_timeout"),
    }
}

/// mu5yhv finding 5: `Channel::connect` accepts `unix:` targets (45bf3826f),
/// but `server_streaming_on` parsed the channel URI as `scheme://authority`
/// and refused every one with INVALID_ARGUMENT before any I/O.
#[test]
fn unix_channel_targets_use_the_localhost_authority() {
    for uri in [
        "unix:///run/app.sock",
        "unix:/run/app.sock",
        "unix:app.sock",
        "UNIX:///run/app.sock",
        "Unix:app.sock",
    ] {
        assert_eq!(authority(uri).expect(uri), ("http", "localhost"));
    }
    assert_eq!(
        authority("http://h:50051").expect("http"),
        ("http", "h:50051")
    );
    assert!(authority("ftp://h").is_err());
}

fn keepalive_channel() -> Channel {
    complete(
        Channel::builder("http://localhost:50051")
            .keepalive_interval(Duration::from_secs(2))
            .keepalive_timeout(Duration::from_secs(1))
            .connect(),
    )
    .unwrap()
}

fn open_on(channel: &Channel, wire: &Arc<Wire>, cx: &Cx) -> Client {
    complete(channel.server_streaming_on(
        cx,
        ScriptIo(Arc::clone(wire)),
        "/test.Service/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ))
    .unwrap()
}

fn sent_probes(wire: &Wire) -> Vec<[u8; 8]> {
    let output = wire.output.lock().unwrap();
    assert!(output.starts_with(CLIENT_PREFACE));
    let mut bytes = BytesMut::from(&output[CLIENT_PREFACE.len()..]);
    let mut codec = FrameCodec::new();
    let mut probes = Vec::new();
    while let Some(frame) = codec.decode(&mut bytes).unwrap() {
        if let Frame::Ping(ping) = frame {
            if !ping.ack {
                probes.push(ping.opaque_data);
            }
        }
    }
    assert!(bytes.is_empty(), "complete outbound frames");
    probes
}

/// br-asupersync-ymueix: supplied transports honor the channel's liveness
/// policy, correlate ACKs, and retire an unanswered call exactly once.
#[test]
fn supplied_stream_keepalive_correlates_ack_and_rearms() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let mut client = open_on(&keepalive_channel(), &wire, &cx);
    let mut task = Context::from_waker(Waker::noop());
    assert!(sent_probes(&wire).is_empty());

    clock.advance_to(Time::from_secs(2));
    assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
    assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);
    wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
    assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());

    clock.advance_to(Time::from_secs(4));
    assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
    assert_eq!(
        sent_probes(&wire),
        vec![1_u64.to_be_bytes(), 2_u64.to_be_bytes()]
    );
    wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
    assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
    clock.advance_to(Time::from_secs(5));
    let error = complete(client.message()).unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert!(error.message().contains("acknowledgement timed out"));
    assert!(complete(client.message()).unwrap().is_none());
    assert!(client.keepalive.is_none() && client.io.is_none());
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn supplied_stream_keepalive_bounds_a_parked_probe_write() {
    for progress_aware in [false, true] {
        let clock = Arc::new(VirtualClock::new());
        let cx = context(&clock);
        let wire = Wire::new(initial());
        let channel = keepalive_channel();
        let channel = if progress_aware {
            channel.with_progress_aware_keepalive()
        } else {
            channel
        };
        let mut client = open_on(&channel, &wire, &cx);
        wire.write_credit.store(0, Ordering::SeqCst);
        clock.advance_to(Time::from_secs(2));
        let mut task = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
        assert!(
            wire.writer.lock().unwrap().is_some(),
            "probe write is parked"
        );
        assert!(
            sent_probes(&wire).is_empty(),
            "no probe byte reached the peer"
        );
        clock.advance_to(Time::from_secs(3));
        assert_eq!(
            complete(client.message()).unwrap_err().code(),
            Code::Unavailable
        );
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
        assert!(!cx.is_cancel_requested());
    }
}

#[test]
fn supplied_stream_progress_keepalive_preserves_slow_consumer_and_ready_ack() {
    let clock = Arc::new(VirtualClock::new());
    let cx = context(&clock);
    let wire = Wire::new(initial());
    let channel = keepalive_channel().with_progress_aware_keepalive();
    let mut client = open_on(&channel, &wire, &cx);
    let mut messages = envelope(b"first");
    messages.extend(envelope(b"buffered"));
    wire.append(&frame(0, 0, 1, &messages));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"first"
    );
    clock.advance_to(Time::from_secs(2));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"buffered"
    );
    assert!(
        sent_probes(&wire).is_empty(),
        "buffered reads do not admit a PING"
    );

    clock.advance_to(Time::from_secs(20));
    let mut task = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
    assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);
    wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
    wire.append(&frame(0, 0, 1, &envelope(b"after pause")));
    clock.advance_to(Time::from_secs(30));
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"after pause"
    );
    assert!(client.terminal_status().is_none());
    assert!(client.keepalive.as_ref().unwrap().is_idle());
    client.cancel();
}

#[test]
fn supplied_stream_terminal_trailers_win_over_expired_keepalive() {
    for progress_aware in [false, true] {
        let clock = Arc::new(VirtualClock::new());
        let cx = context(&clock);
        let wire = Wire::new(initial());
        let channel = keepalive_channel();
        let channel = if progress_aware {
            channel.with_progress_aware_keepalive()
        } else {
            channel
        };
        let mut client = open_on(&channel, &wire, &cx);
        clock.advance_to(Time::from_secs(2));
        let mut task = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
        wire.append(&header_block(&[("grpc-status", "0")], true));
        clock.advance_to(Time::from_secs(30));
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
        assert!(client.keepalive.is_none());
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_terminal_recovery_does_not_wait_for_control_writes() {
    for progress_aware in [false, true] {
        for (wire_status, expected) in [("0", Code::Ok), ("7", Code::PermissionDenied)] {
            let clock = Arc::new(VirtualClock::new());
            let cx = context(&clock);
            let wire = Wire::new(initial());
            let channel = keepalive_channel();
            let channel = if progress_aware {
                channel.with_progress_aware_keepalive()
            } else {
                channel
            };
            let mut client = open_on(&channel, &wire, &cx);
            let mut task = Context::from_waker(Waker::noop());
            clock.advance_to(Time::from_secs(2));
            assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
            assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);

            // An unrelated peer probe queues an ACK, but the peer has already
            // ended the RPC and closed its transport without reading that ACK.
            wire.write_credit.store(0, Ordering::SeqCst);
            wire.append(&frame(6, 0, 0, &99_u64.to_be_bytes()));
            wire.append(&header_block(&[("grpc-status", wire_status)], true));
            wire.eof.store(true, Ordering::SeqCst);
            clock.advance_to(Time::from_secs(30));

            // Exercise the inner driver: a message decoder can use time after
            // poll_next's outer gate, so expiry may be observed here first.
            assert!(matches!(
                client.poll_progress(&mut task, false),
                Poll::Ready(Ok(()))
            ));
            assert!(
                wire.writer.lock().unwrap().is_none(),
                "terminal status needs no ACK write"
            );
            if expected == Code::Ok {
                assert!(complete(client.message()).unwrap().is_none());
            } else {
                assert_eq!(complete(client.message()).unwrap_err().code(), expected);
            }
            assert_eq!(client.terminal_status().unwrap().code(), expected);
            assert!(complete(client.message()).unwrap().is_none());
            assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
            assert!(!cx.is_cancel_requested());
        }
    }
}

#[test]
fn supplied_stream_keepalive_rejects_invalid_policy_before_io() {
    let cx = context(&Arc::new(VirtualClock::new()));
    for (interval, timeout) in [
        (None, Some(Duration::from_secs(1))),
        (Some(Duration::ZERO), None),
        (Some(Duration::from_secs(1)), Some(Duration::ZERO)),
    ] {
        let config = ChannelConfig {
            keepalive_interval: interval,
            keepalive_timeout: timeout,
            ..ChannelConfig::default()
        };
        let channel = complete(Channel::connect_with_config(
            "http://localhost:50051",
            config,
        ))
        .unwrap();
        let wire = Wire::new(initial());
        let status = complete(channel.server_streaming_on(
            &cx,
            ScriptIo(Arc::clone(&wire)),
            "/s/M",
            Request::new(Bytes::new()),
            IdentityCodec,
        ))
        .unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(wire.output.lock().unwrap().is_empty());
        assert_eq!(wire.reads.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn supplied_stream_recovery_yields_data_before_a_matching_ack_without_spinning() {
    for fragmented in [false, true] {
        let clock = Arc::new(VirtualClock::new());
        let cx = context(&clock);
        let wire = Wire::new(initial());
        let channel = keepalive_channel().with_progress_aware_keepalive();
        let mut client = open_on(&channel, &wire, &cx);
        let count = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut task = Context::from_waker(&waker);
        clock.advance_to(Time::from_secs(2));
        assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
        assert_eq!(sent_probes(&wire), vec![1_u64.to_be_bytes()]);

        let message = envelope(b"recovered before ack");
        let received = if fragmented { 7 } else { message.len() };
        wire.append(&frame(0, 0, 1, &message[..received]));
        wire.append(&frame(6, 1, 0, &1_u64.to_be_bytes()));
        clock.advance_to(Time::from_secs(30));

        // Expiry can first become visible in the inner driver, after the
        // outer check. DATA read before the recovered ACK must reach the
        // decoder now, even if no further socket event ever arrives.
        assert!(matches!(
            client.poll_progress(&mut task, false),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(client.body.as_ref(), &message[..received]);
        assert!(client.keepalive.as_ref().unwrap().is_idle());
        if fragmented {
            let wakes = count.0.load(Ordering::SeqCst);
            assert!(Pin::new(&mut client).poll_next(&mut task).is_pending());
            assert_eq!(
                count.0.load(Ordering::SeqCst),
                wakes,
                "old partial DATA must park without spinning"
            );
            assert!(wire.reader.lock().unwrap().is_some());
            wire.append(&frame(0, 0, 1, &message[received..]));
        }
        assert_eq!(
            complete(client.message()).unwrap().unwrap().as_ref(),
            b"recovered before ack"
        );
        wire.append(&header_block(&[("grpc-status", "0")], true));
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
        assert!(!cx.is_cancel_requested());
    }
}

// The supplied-transport lane must preserve the same read progress as the
// native endpoint (br-asupersync-grpc-client-server-audit-jq0c7j follow-up).
#[test]
fn supplied_stream_preserves_order_across_partial_pending_reads() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut bytes = initial();
    bytes.extend(frame(0, 0, 1, &envelope(b"first")));
    bytes.extend(frame(0, 0, 1, &envelope(b"second")));
    bytes.extend(header_block(&[("grpc-status", "0")], true));
    let wire = Wire::new(bytes);
    wire.read_steps.lock().unwrap().extend([
        (1, ReadFinish::Pending),
        (2, ReadFinish::Pending),
        (7, ReadFinish::Pending),
        (usize::MAX, ReadFinish::Pending),
    ]);

    let mut client = open(&wire, &cx);
    for expected in [b"first".as_slice(), b"second".as_slice()] {
        assert_eq!(
            complete(client.message()).unwrap().unwrap().as_ref(),
            expected
        );
    }
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
    assert_eq!(wire.reads.load(Ordering::SeqCst), 4);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn supplied_stream_preserves_partial_interrupted_reads() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut bytes = initial();
    bytes.extend(frame(0, 0, 1, &envelope(b"retry without loss")));
    bytes.extend(header_block(&[("grpc-status", "0")], true));
    let wire = Wire::new(bytes);
    wire.read_steps.lock().unwrap().extend([
        (0, ReadFinish::Error(io::ErrorKind::Interrupted)),
        (1, ReadFinish::Error(io::ErrorKind::Interrupted)),
        (5, ReadFinish::Error(io::ErrorKind::Interrupted)),
    ]);

    let mut client = open(&wire, &cx);
    assert_eq!(
        complete(client.message()).unwrap().unwrap().as_ref(),
        b"retry without loss"
    );
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
    assert_eq!(wire.reads.load(Ordering::SeqCst), 4);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn supplied_stream_read_error_delivers_messages_then_received_status() {
    for (terminal, expected) in [
        (Some("0"), Code::Ok),
        (Some("7"), Code::PermissionDenied),
        (None, Code::Unavailable),
    ] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = initial();
        let mut messages = envelope(b"first");
        messages.extend(envelope(b"second"));
        bytes.extend(frame(0, 0, 1, &messages));
        if let Some(code) = terminal {
            bytes.extend(header_block(&[("grpc-status", code)], true));
        }
        let wire = Wire::new(bytes);
        wire.read_steps.lock().unwrap().push_back((
            usize::MAX,
            ReadFinish::Error(io::ErrorKind::ConnectionReset),
        ));

        let mut client = open(&wire, &cx);
        assert_eq!(
            wire.drops.load(Ordering::SeqCst),
            1,
            "failed transport retires while its received bytes remain owned"
        );
        let written = wire.output.lock().unwrap().len();
        for message in [b"first".as_slice(), b"second".as_slice()] {
            assert_eq!(
                complete(client.message()).unwrap().unwrap().as_ref(),
                message
            );
        }
        if expected == Code::Ok {
            assert!(complete(client.message()).unwrap().is_none());
        } else {
            assert_eq!(complete(client.message()).unwrap_err().code(), expected);
        }
        assert_eq!(client.terminal_status().unwrap().code(), expected);
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.reads.load(Ordering::SeqCst), 1);
        assert_eq!(wire.output.lock().unwrap().len(), written);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_interrupted_retries_yield_with_a_wake() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut bytes = initial();
    bytes.extend(header_block(&[("grpc-status", "0")], true));
    let wire = Wire::new(bytes);
    wire.read_steps.lock().unwrap().extend(
        (0..=POLL_STEPS).map(|_| (0, ReadFinish::Error(io::ErrorKind::Interrupted))),
    );
    let channel = channel();
    let mut opening = Box::pin(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ));
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&count));

    assert!(
        opening
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(wire.reads.load(Ordering::SeqCst), POLL_STEPS);
    assert!(count.0.load(Ordering::SeqCst) > 0);
    let mut client = complete(opening).unwrap();
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
}

#[test]
fn supplied_stream_read_callback_cancellation_prevents_header_delivery() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let wire = Wire::new(frame(4, 0, 0, &[]));
    let channel = channel();
    let mut opening = Box::pin(channel.server_streaming_on(
        &cx,
        ScriptIo(Arc::clone(&wire)),
        "/s/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
    ));
    assert!(
        opening
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    wire.append(&header_block(
        &[(":status", "200"), ("content-type", "application/grpc")],
        false,
    ));
    wire
        .read_steps
        .lock()
        .unwrap()
        .push_back((usize::MAX, ReadFinish::Cancel(cx.clone())));
    let before = wire.reads.load(Ordering::SeqCst);
    assert_eq!(complete(opening).unwrap_err().code(), Code::Cancelled);
    assert_eq!(wire.reads.load(Ordering::SeqCst), before + 1);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn supplied_stream_read_error_drains_control_frames_before_terminal_status() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let wire = Wire::new(initial());
    let mut client = open(&wire, &cx);
    for _ in 0..BLOCKED_WRITE_EVENTS + POLL_STEPS {
        wire.append(&frame(6, 0, 0, &7_u64.to_be_bytes()));
    }
    wire.append(&header_block(&[("grpc-status", "0")], true));
    wire.read_steps.lock().unwrap().push_back((
        usize::MAX,
        ReadFinish::Error(io::ErrorKind::ConnectionReset),
    ));
    let before = wire.reads.load(Ordering::SeqCst);

    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
    assert_eq!(wire.reads.load(Ordering::SeqCst), before + 1);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn supplied_stream_keepalive_recovery_delivers_data_before_read_failure() {
    for eof in [false, true] {
        let clock = Arc::new(VirtualClock::new());
        let cx = context(&clock);
        let wire = Wire::new(initial());
        let mut client = open_on(&keepalive_channel(), &wire, &cx);
        clock.advance_to(Time::from_secs(2));
        assert!(poll_client(&mut client, Waker::noop()).is_pending());
        assert_eq!(sent_probes(&wire).len(), 1);
        wire.append(&frame(0, 0, 1, &envelope(b"arrived before close")));
        wire.read_steps.lock().unwrap().extend([
            (usize::MAX, ReadFinish::Ready),
            (
                0,
                if eof {
                    ReadFinish::Ready
                } else {
                    ReadFinish::Error(io::ErrorKind::ConnectionReset)
                },
            ),
        ]);
        clock.advance_to(Time::from_secs(30));

        assert_eq!(
            complete(client.message()).unwrap().unwrap().as_ref(),
            b"arrived before close"
        );
        let error = complete(client.message()).unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert!(!error.message().contains("acknowledgement timed out"));
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

// br-asupersync-244ump: the supplied-transport lane must also observe a
// response sent before the peer closed the connection and failed our output.
#[test]
fn supplied_stream_peer_closed_output_preserves_messages_and_terminal_status() {
    for flush in [false, true] {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            for (terminal, expected) in [("0", Code::Ok), ("7", Code::PermissionDenied)] {
                let clock = Arc::new(VirtualClock::new());
                let cx = context(&clock);
                let mut bytes = initial();
                let mut messages = envelope(b"first");
                messages.extend(envelope(b"second"));
                bytes.extend(frame(0, 0, 1, &messages));
                bytes.extend(header_block(&[("grpc-status", terminal)], true));
                let wire = Wire::new(bytes);
                // Fail the SETTINGS acknowledgement write/flush after the
                // first read supplied all the peer's response bytes.
                wire.fail_output(flush, 1, kind);
                let mut client = open_on(&keepalive_channel(), &wire, &cx);
                assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
                let output_polls = wire.output_polls.load(Ordering::SeqCst);
                clock.advance_to(Time::from_secs(30));

                for message in [b"first".as_slice(), b"second".as_slice()] {
                    assert_eq!(
                        complete(client.message()).unwrap().unwrap().as_ref(),
                        message
                    );
                }
                if expected == Code::Ok {
                    assert!(complete(client.message()).unwrap().is_none());
                } else {
                    assert_eq!(complete(client.message()).unwrap_err().code(), expected);
                }
                assert_eq!(client.terminal_status().unwrap().code(), expected);
                assert!(complete(client.message()).unwrap().is_none());
                assert_eq!(wire.reads.load(Ordering::SeqCst), 1);
                assert_eq!(wire.output_polls.load(Ordering::SeqCst), output_polls);
                assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[test]
fn supplied_stream_trailers_only_response_survives_failed_setup_flush() {
    for (terminal, expected) in [("0", Code::Ok), ("7", Code::PermissionDenied)] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = frame(4, 0, 0, &[]);
        bytes.extend(header_block(
            &[
                (":status", "200"),
                ("content-type", "application/grpc"),
                ("grpc-status", terminal),
            ],
            true,
        ));
        let wire = Wire::new(bytes);
        wire.fail_output(true, 1, io::ErrorKind::BrokenPipe);
        let mut client = open(&wire, &cx);
        if expected == Code::Ok {
            assert!(complete(client.message()).unwrap().is_none());
        } else {
            assert_eq!(complete(client.message()).unwrap_err().code(), expected);
        }
        assert_eq!(client.terminal_status().unwrap().code(), expected);
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_failed_output_reports_original_error_after_complete_messages() {
    for finish in ["pending", "eof", "read-error", "interrupted"] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = initial();
        let mut messages = envelope(b"received");
        messages.extend_from_slice(&envelope(b"incomplete")[..7]);
        bytes.extend(frame(0, 0, 1, &messages));
        let wire = Wire::new(bytes);
        wire.fail_output(false, 1, io::ErrorKind::BrokenPipe);
        let mut client = open(&wire, &cx);
        assert_eq!(
            complete(client.message()).unwrap().unwrap().as_ref(),
            b"received"
        );
        let next = match finish {
            "pending" => ReadFinish::Pending,
            "eof" => ReadFinish::Ready,
            "read-error" => ReadFinish::Error(io::ErrorKind::TimedOut),
            _ => ReadFinish::Error(io::ErrorKind::Interrupted),
        };
        wire.read_steps.lock().unwrap().push_back((0, next));
        if finish == "interrupted" {
            wire.read_steps.lock().unwrap().extend(
                (1..POLL_STEPS).map(|_| (0, ReadFinish::Error(io::ErrorKind::Interrupted))),
            );
        }
        let before = wire.reads.load(Ordering::SeqCst);
        let output_polls = wire.output_polls.load(Ordering::SeqCst);
        let count = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&count));
        let Poll::Ready(Some(Err(error))) = poll_client(&mut client, &waker) else {
            panic!("a known failed write must not park on {finish}");
        };
        let expected = io_status(io::ErrorKind::BrokenPipe.into());
        assert_eq!(error.code(), expected.code());
        assert_eq!(error.message(), expected.message());
        assert_eq!(
            wire.reads.load(Ordering::SeqCst) - before,
            if finish == "interrupted" { POLL_STEPS } else { 1 }
        );
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.output_polls.load(Ordering::SeqCst), output_polls);
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_failed_output_preserves_fragments_at_the_poll_limit() {
    for one_byte_reads in [false, true] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let wire = Wire::new(initial());
        wire.fail_output(false, 1, io::ErrorKind::BrokenPipe);
        let mut client = open(&wire, &cx);
        let terminal = header_block(&[("grpc-status", "0")], true);
        assert!(terminal.len() > POLL_STEPS);
        wire.append(&terminal);
        let first = if one_byte_reads {
            1
        } else {
            terminal.len() - (POLL_STEPS - 1)
        };
        wire.read_steps
            .lock()
            .unwrap()
            .push_back((first, ReadFinish::Ready));
        wire.read_steps
            .lock()
            .unwrap()
            .extend((first..terminal.len()).map(|_| (1, ReadFinish::Ready)));
        let count = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&count));
        let before = wire.reads.load(Ordering::SeqCst);

        assert!(poll_client(&mut client, &waker).is_pending());
        assert_eq!(wire.reads.load(Ordering::SeqCst) - before, POLL_STEPS);
        assert!(count.0.load(Ordering::SeqCst) > 0);
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_failed_output_drains_buffered_controls_but_bounds_further_reads() {
    for buffered in [false, true] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = initial();
        let initial_bytes = bytes.len();
        let ping = frame(6, 0, 0, &7_u64.to_be_bytes());
        for _ in 0..BLOCKED_WRITE_EVENTS + POLL_STEPS {
            bytes.extend_from_slice(&ping);
        }
        bytes.extend(header_block(&[("grpc-status", "0")], true));
        let wire = Wire::new(bytes);
        wire.fail_output(false, 1, io::ErrorKind::BrokenPipe);
        if !buffered {
            wire.read_steps
                .lock()
                .unwrap()
                .push_back((initial_bytes, ReadFinish::Ready));
            wire.read_steps.lock().unwrap().extend(
                (0..BLOCKED_WRITE_EVENTS + POLL_STEPS).map(|_| (ping.len(), ReadFinish::Ready)),
            );
        }
        let mut client = open(&wire, &cx);
        let output_polls = wire.output_polls.load(Ordering::SeqCst);
        if buffered {
            assert!(complete(client.message()).unwrap().is_none());
            assert_eq!(client.terminal_status().unwrap().code(), Code::Ok);
            assert_eq!(wire.reads.load(Ordering::SeqCst), 1);
        } else {
            let error = complete(client.message()).unwrap_err();
            let expected = io_status(io::ErrorKind::BrokenPipe.into());
            assert_eq!(error.code(), expected.code());
            assert_eq!(error.message(), expected.message());
            assert!(wire.reads.load(Ordering::SeqCst) <= BLOCKED_WRITE_EVENTS);
            assert!(!wire.input.lock().unwrap().is_empty());
        }
        assert!(complete(client.message()).unwrap().is_none());
        assert_eq!(wire.output_polls.load(Ordering::SeqCst), output_polls);
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_output_callback_cancellation_wins_over_buffered_response() {
    for flush in [false, true] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = initial();
        bytes.extend(header_block(&[("grpc-status", "0")], true));
        let wire = Wire::new(bytes);
        wire.fail_output(flush, 1, io::ErrorKind::BrokenPipe);
        wire.output_failure.lock().unwrap().as_mut().unwrap().cancel = Some(cx.clone());
        let error = complete(channel().server_streaming_on(
            &cx,
            ScriptIo(Arc::clone(&wire)),
            "/s/Watch",
            Request::new(Bytes::new()),
            IdentityCodec,
        ))
        .unwrap_err();
        assert_eq!(error.code(), Code::Cancelled);
        assert_eq!(wire.reads.load(Ordering::SeqCst), 1);
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_other_output_errors_do_not_enter_response_drain() {
    for flush in [false, true] {
        let cx = context(&Arc::new(VirtualClock::new()));
        let mut bytes = initial();
        bytes.extend(header_block(&[("grpc-status", "0")], true));
        let wire = Wire::new(bytes);
        wire.fail_output(flush, 1, io::ErrorKind::TimedOut);
        let error = complete(channel().server_streaming_on(
            &cx,
            ScriptIo(Arc::clone(&wire)),
            "/s/Watch",
            Request::new(Bytes::new()),
            IdentityCodec,
        ))
        .unwrap_err();
        assert_eq!(error.code(), Code::DeadlineExceeded);
        assert_eq!(wire.reads.load(Ordering::SeqCst), 1);
        assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
        assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supplied_stream_failed_output_still_observes_peer_keepalive_backoff() {
    let cx = context(&Arc::new(VirtualClock::new()));
    let channel = keepalive_channel().with_keepalive_backoff();
    let mut bytes = initial();
    let mut rejection = 1_u32.to_be_bytes().to_vec();
    rejection.extend_from_slice(&u32::from(ErrorCode::EnhanceYourCalm).to_be_bytes());
    rejection.extend_from_slice(b"too_many_pings");
    bytes.extend(frame(7, 0, 0, &rejection));
    let wire = Wire::new(bytes);
    wire.fail_output(false, 1, io::ErrorKind::BrokenPipe);
    let mut client = open_on(&channel, &wire, &cx);

    let error = complete(client.message()).unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert!(error.message().contains("GOAWAY"));
    assert_eq!(
        channel.effective_keepalive_interval(),
        Some(Duration::from_secs(4))
    );
    assert!(complete(client.message()).unwrap().is_none());
    assert_eq!(
        channel.effective_keepalive_interval(),
        Some(Duration::from_secs(4))
    );
    assert_eq!(wire.failed_output.load(Ordering::SeqCst), 1);
    assert_eq!(wire.drops.load(Ordering::SeqCst), 1);
}

/// br-asupersync-grpc-client-server-audit-jq0c7j item 5.
#[test]
fn native_pull_badly_encoded_message_keeps_the_status_of_the_server() {
    let wire = Wire::new(initial());
    let cx = context(&Arc::new(VirtualClock::new()));
    let mut client = open(&wire, &cx);
    wire.append(&header_block(
        &[("grpc-status", "5"), ("grpc-message", "50% off")],
        true,
    ));
    let status = complete(client.message()).unwrap_err();
    assert_eq!(status.code(), Code::NotFound);
    assert_eq!(status.message(), "50% off");
}
