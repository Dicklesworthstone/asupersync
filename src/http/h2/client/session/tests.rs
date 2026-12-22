use super::*;
use crate::bytes::BytesMut;
use crate::codec::Decoder;
use crate::http::h2::connection::CLIENT_PREFACE;
use crate::http::h2::frame::{GoAwayFrame, SettingsFrame};
use crate::http::h2::{Connection, FrameCodec, Setting, Settings};
use crate::io::ReadBuf;
use crate::time::TimerDriverHandle;
use crate::types::Time;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
}

#[derive(Default)]
struct Wire {
    incoming: BytesMut,
    outgoing: BytesMut,
    reader: Option<Waker>,
    failure: Option<io::ErrorKind>,
    eof: bool,
    block_writes: bool,
    block_shutdown: bool,
    drops: usize,
    shutdowns: usize,
}

struct TestIo(Arc<Mutex<Wire>>);
impl AsyncRead for TestIo {
    fn poll_read(self: Pin<&mut Self>, task: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.0.lock();
        if let Some(error) = wire.failure.take() { return Poll::Ready(Err(error.into())); }
        if !wire.incoming.is_empty() {
            let count = buf.remaining().min(wire.incoming.len());
            buf.put_slice(&wire.incoming.split_to(count));
            return Poll::Ready(Ok(()));
        }
        if wire.eof { return Poll::Ready(Ok(())); }
        wire.reader = Some(task.waker().clone());
        Poll::Pending
    }
}
impl AsyncWrite for TestIo {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if self.0.lock().block_writes { return Poll::Pending; }
        self.0.lock().outgoing.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.0.lock();
        wire.shutdowns += 1;
        if wire.block_shutdown { return Poll::Pending; }
        Poll::Ready(Ok(()))
    }
}
impl Drop for TestIo {
    fn drop(&mut self) { self.0.lock().drops += 1; }
}

struct Peer {
    wire: Arc<Mutex<Wire>>,
    connection: Connection,
    codec: FrameCodec,
    received: BytesMut,
    preface: bool,
    events: Vec<ReceivedFrame>,
}
impl Peer {
    fn new(max_streams: u32, window: u32) -> (Self, TestIo) {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let mut connection = Connection::server(Settings {
            max_concurrent_streams: max_streams, initial_window_size: window,
            ..Settings::default()
        });
        connection.queue_initial_settings();
        let mut peer = Self { wire: Arc::clone(&wire), connection, codec: FrameCodec::new(),
            received: BytesMut::new(), preface: false, events: Vec::new() };
        peer.flush();
        (peer, TestIo(wire))
    }
    fn flush(&mut self) {
        let mut bytes = BytesMut::new();
        while let Some(frame) = self.connection.next_frame() { frame.encode(&mut bytes).unwrap(); }
        self.inject(&bytes);
    }
    fn inject(&self, bytes: &[u8]) {
        let wake = { let mut wire = self.wire.lock(); wire.incoming.extend_from_slice(bytes); wire.reader.take() };
        if let Some(wake) = wake { wake.wake(); }
    }
    fn frame(&self, frame: Frame) {
        let mut bytes = BytesMut::new(); frame.encode(&mut bytes).unwrap(); self.inject(&bytes);
    }
    fn collect(&mut self) {
        self.received.extend_from_slice(&std::mem::take(&mut self.wire.lock().outgoing));
        if !self.preface {
            assert!(self.received.len() >= CLIENT_PREFACE.len());
            assert_eq!(&self.received[..CLIENT_PREFACE.len()], CLIENT_PREFACE);
            let _ = self.received.split_to(CLIENT_PREFACE.len()); self.preface = true;
        }
        while let Some(frame) = self.codec.decode(&mut self.received).unwrap() {
            if let Some(event) = self.connection.process_frame(frame).unwrap() { self.events.push(event); }
        }
        self.flush();
    }
    fn streams(&self) -> Vec<u32> {
        self.events.iter().filter_map(|event| match event {
            ReceivedFrame::Headers { stream_id, .. } => Some(*stream_id), _ => None,
        }).collect()
    }
    fn response(&mut self, id: u32, body: &[u8]) {
        self.connection.send_headers(id, vec![Header::new(":status", "200")], body.is_empty()).unwrap();
        if !body.is_empty() { self.connection.send_data(id, Bytes::copy_from_slice(body), true).unwrap(); }
        self.flush();
    }
    fn reset(&self, id: u32) -> bool {
        self.events.iter().any(|event| matches!(event, ReceivedFrame::Reset { stream_id, error_code: ErrorCode::Cancel } if *stream_id == id))
    }
}

fn config(concurrent: usize, admitted: usize) -> Http2SessionConfig {
    Http2SessionConfig { max_concurrent_streams: NonZeroUsize::new(concurrent).unwrap(),
        max_admitted_requests: NonZeroUsize::new(admitted).unwrap() }
}
fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}
fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    for _ in 0..128 { if let Poll::Ready(value) = poll(future.as_mut()) { return value; } }
    panic!("ready operation parked");
}
fn turn(driver: &mut Pin<Box<Http2SessionDriver<TestIo>>>) {
    assert!(poll(driver.as_mut()).is_pending());
}
fn start(client: &Http2Client, config: Http2SessionConfig, max_streams: u32, window: u32)
    -> (Http2Session, Pin<Box<Http2SessionDriver<TestIo>>>, Peer) {
    let (peer, io) = Peer::new(max_streams, window);
    let (session, driver) = ready(client.session_on(&Cx::for_testing(), "http://example.test/", io, config)).unwrap();
    (session, Box::pin(driver), peer)
}

#[test]
fn multiplexes_out_of_order_responses_on_one_connection() {
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 2, 65_535);
    let first_cx = Cx::for_testing(); let second_cx = Cx::for_testing();
    let mut first = Box::pin(session.get("http://example.test/first").send(&first_cx));
    let clone = session.clone();
    let mut second = Box::pin(clone.get("http://example.test/second").send(&second_cx));
    assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
    turn(&mut driver); peer.collect();
    assert_eq!(peer.streams(), vec![1, 3]);
    peer.response(3, b"second"); peer.response(1, b"first"); turn(&mut driver);
    assert_eq!(ready(second).unwrap().body.as_ref(), b"second");
    assert_eq!(ready(first).unwrap().body.as_ref(), b"first");
    session.close(); assert!(ready(driver).is_ok());
    assert_eq!(peer.wire.lock().shutdowns, 1); assert_eq!(peer.wire.lock().drops, 1);
}

#[test]
fn cancelled_and_dropped_requests_reset_only_their_stream() {
    for cancel in [false, true] {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 2, 65_535);
        let first_cx = Cx::for_testing(); let second_cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/first").send(&first_cx));
        let mut second = Box::pin(session.get("http://example.test/second").send(&second_cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
        let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
        assert!(driver.as_mut().poll(&mut Context::from_waker(&waker)).is_pending()); peer.collect();
        let before = wake.0.load(Ordering::SeqCst);
        if cancel { first_cx.cancel_with_reason(CancelReason::user("stop first")); } else { drop(first); }
        assert!(wake.0.load(Ordering::SeqCst) > before, "driver owns the cancellation/drop wake");
        turn(&mut driver); peer.collect(); assert!(peer.reset(1));
        peer.response(3, b"survives"); turn(&mut driver);
        assert_eq!(ready(second).unwrap().body.as_ref(), b"survives");
        assert!(!session.is_closed());
    }
}

#[test]
fn cancellation_never_resets_a_peer_idle_stream_behind_blocked_headers() {
    for cancel_started in [false, true] {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
        let first_cx = Cx::for_testing(); let second_cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/first")
            .header("x-large", "a".repeat(50_000)).send(&first_cx));
        let mut second = Box::pin(session.get("http://example.test/second").send(&second_cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
        peer.wire.lock().block_writes = true;
        turn(&mut driver);
        assert!(driver.active.contains_key(&1));
        assert!(!driver.active.contains_key(&3), "no stream is allocated behind Framed backpressure");
        assert_eq!(driver.pending.len(), 1);
        if cancel_started { first_cx.cancel_with_reason(CancelReason::user("cancel encoded headers")); }
        else { second_cx.cancel_with_reason(CancelReason::user("cancel unencoded headers")); }
        turn(&mut driver);
        peer.wire.lock().block_writes = false;
        turn(&mut driver);
        // The actual server connection rejects RST_STREAM on a peer-idle
        // stream and interleaving before a required CONTINUATION completes.
        peer.collect();
        if cancel_started {
            assert!(peer.reset(1)); assert_eq!(peer.streams(), vec![1, 3]);
            peer.response(3, b"survives"); turn(&mut driver);
            assert!(ready(first).is_err()); assert!(ready(second).is_ok());
        } else {
            assert!(!peer.reset(3)); assert_eq!(peer.streams(), vec![1]);
            peer.response(1, b"survives"); turn(&mut driver);
            assert!(ready(first).is_ok()); assert!(ready(second).is_err());
        }
    }
}

#[test]
fn local_and_peer_limits_queue_streams_and_zero_credit_can_recover() {
    for (local, remote) in [(1, 2), (2, 1)] {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(local, 2), remote, 65_535);
        let cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/first").send(&cx));
        let mut second = Box::pin(session.get("http://example.test/second").send(&cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
        turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1]);
        peer.response(1, b"done"); turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1, 3]);
        peer.response(3, b"done"); turn(&mut driver);
        assert!(ready(first).is_ok()); assert!(ready(second).is_ok());
    }
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(1, 1), 0, 65_535);
    let cx = Cx::for_testing(); let mut request = Box::pin(session.get("http://example.test/").send(&cx));
    assert!(poll(request.as_mut()).is_pending()); turn(&mut driver); peer.collect(); assert!(peer.streams().is_empty());
    // The raw settings update also updates the scripted server's local stream
    // allowance, so it can accept the newly admitted request.
    peer.connection = Connection::server(Settings::default());
    peer.connection.process_frame(Frame::Settings(SettingsFrame::new(Vec::new()))).unwrap();
    peer.frame(Frame::Settings(SettingsFrame::new(vec![Setting::MaxConcurrentStreams(1)])));
    turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1]);
}

#[test]
fn unobserved_completed_response_retains_admission_credit() {
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
    let cx = Cx::for_testing();
    let mut first = Box::pin(session.get("http://example.test/first").send(&cx));
    let mut second = Box::pin(session.get("http://example.test/second").send(&cx));
    assert!(poll(first.as_mut()).is_pending()); turn(&mut driver); peer.collect();
    peer.response(1, b"retained"); turn(&mut driver);
    assert_eq!(session.shared.admission.available_permits(), 0);
    assert!(poll(second.as_mut()).is_pending()); turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1]);
    drop(first);
    assert_eq!(session.shared.admission.available_permits(), 1);
    assert!(poll(second.as_mut()).is_pending()); turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1, 3]);
}

#[test]
fn goaway_drains_accepted_stream_and_refuses_queued_or_excluded_calls() {
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 3), 4, 65_535);
    let cx = Cx::for_testing();
    let mut first = Box::pin(session.get("http://example.test/1").send(&cx));
    let mut second = Box::pin(session.get("http://example.test/2").send(&cx));
    let mut third = Box::pin(session.get("http://example.test/3").send(&cx));
    assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending()); assert!(poll(third.as_mut()).is_pending());
    turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1, 3]);
    peer.frame(Frame::GoAway(GoAwayFrame { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: Bytes::new() }));
    turn(&mut driver);
    for result in [ready(second), ready(third)] { assert!(matches!(result, Err(Http2ClientError::GoAway { last_stream_id: 1, .. }))); }
    assert!(session.is_closed());
    assert!(matches!(ready(session.get("http://example.test/4").send(&cx)), Err(Http2ClientError::GoAway { .. })));
    peer.response(1, b"accepted"); assert!(ready(driver).is_ok());
    assert_eq!(ready(first).unwrap().body.as_ref(), b"accepted");
}

#[test]
fn response_limit_and_malformed_response_are_stream_local() {
    for malformed in [false, true] {
        let (session, mut driver, mut peer) = start(&Http2Client::new().max_response_body(4), config(2, 2), 4, 65_535);
        let cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/1").send(&cx));
        let mut second = Box::pin(session.get("http://example.test/2").send(&cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending()); turn(&mut driver); peer.collect();
        if malformed {
            peer.connection.send_headers(1, vec![Header::new(":status", "099")], true).unwrap(); peer.flush();
        } else { peer.response(1, b"excess"); }
        peer.response(3, b"fine"); turn(&mut driver);
        assert!(ready(first).is_err()); assert_eq!(ready(second).unwrap().body.as_ref(), b"fine");
        assert!(!session.is_closed());
    }
}

#[test]
fn driver_drop_and_connection_failure_wake_all_waiters() {
    for failure in [false, true] {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
        let cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/1").send(&cx));
        let mut second = Box::pin(session.get("http://example.test/2").send(&cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        if failure {
            peer.wire.lock().failure = Some(io::ErrorKind::ConnectionReset);
            assert!(matches!(poll(driver.as_mut()), Poll::Ready(Err(Http2ClientError::Io(_)))));
        } else { drop(driver); }
        assert!(matches!(ready(first), Err(Http2ClientError::Io(_))));
        assert!(matches!(ready(second), Err(Http2ClientError::Io(_))));
        assert!(session.is_closed()); assert_eq!(peer.wire.lock().drops, 1);
    }
    let (session, driver, peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
    let cx = Cx::for_testing(); let mut queued = Box::pin(session.get("http://example.test/").send(&cx));
    assert!(poll(queued.as_mut()).is_pending()); drop(driver);
    assert!(ready(queued).is_err()); assert_eq!(peer.wire.lock().drops, 1);
}

#[test]
fn request_response_limit_rejects_headers_or_data_without_affecting_siblings() {
    for advertised in [false, true] {
        let client = Http2Client::new().max_response_body(8);
        let (session, mut driver, mut peer) = start(&client, config(2, 2), 4, 65_535);
        let cx = Cx::for_testing();
        let mut limited = Box::pin(session.get("http://example.test/limited")
            .max_response_body(2).send(&cx));
        let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
        assert!(poll(limited.as_mut()).is_pending());
        assert!(poll(sibling.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        assert_eq!(peer.streams(), vec![1, 3]);
        let mut headers = vec![Header::new(":status", "200")];
        if advertised { headers.push(Header::new("content-length", "3")); }
        peer.connection.send_headers(1, headers, false).unwrap();
        if !advertised {
            peer.connection.send_data(1, Bytes::from_static(b"abc"), false).unwrap();
        }
        peer.flush(); peer.response(3, b"survives"); turn(&mut driver);
        assert!(matches!(ready(limited), Err(Http2ClientError::BodyTooLarge {
            request: false, limit: 2,
        })));
        assert_eq!(ready(sibling).unwrap().body.as_ref(), b"survives");
        peer.collect();
        assert!(peer.reset(1));
        assert!(!peer.reset(3));
        assert!(!session.is_closed());
        assert_eq!(session.shared.admission.available_permits(), 2);
        session.close(); assert!(ready(driver).is_ok());
    }
}

#[test]
fn request_response_limit_only_tightens_and_accepts_its_exact_boundary() {
    for (requested, limit) in [(0, 0), (2, 2), (usize::MAX, 4)] {
        let client = Http2Client::new().max_response_body(4);
        let (session, mut driver, mut peer) = start(&client, config(1, 1), 4, 65_535);
        let cx = Cx::for_testing();
        let mut oversized = Box::pin(session.get("http://example.test/oversized")
            .max_response_body(requested).max_response_body(usize::MAX).send(&cx));
        assert!(poll(oversized.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        peer.response(1, &vec![b'x'; limit + 1]); turn(&mut driver);
        assert!(matches!(ready(oversized), Err(Http2ClientError::BodyTooLarge {
            request: false, limit: actual,
        }) if actual == limit));
        let mut boundary = Box::pin(session.get("http://example.test/boundary")
            .max_response_body(requested).max_response_body(usize::MAX).send(&cx));
        assert!(poll(boundary.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        assert_eq!(peer.streams(), vec![1, 3]);
        peer.response(3, &vec![b'x'; limit]); turn(&mut driver);
        assert_eq!(ready(boundary).unwrap().body.len(), limit);
        session.close(); assert!(ready(driver).is_ok());
    }
}

#[test]
fn request_deadline_wakes_driver_without_repolling_the_request() {
    use crate::types::{Budget, RegionId, TaskId};
    let clock = Arc::new(crate::time::VirtualClock::starting_at(Time::ZERO));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let timed_cx = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1), TaskId::new_for_test(86, 0), Budget::INFINITE,
        None, None, None, Some(timer.clone()), None,
    );
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
    let other_cx = Cx::for_testing();
    let mut timed = Box::pin(session.get("http://example.test/timed")
        .timeout(Duration::from_nanos(10)).send(&timed_cx));
    let mut other = Box::pin(session.get("http://example.test/other").send(&other_cx));
    assert!(poll(timed.as_mut()).is_pending()); assert!(poll(other.as_mut()).is_pending());
    let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
    assert!(driver.as_mut().poll(&mut Context::from_waker(&waker)).is_pending()); peer.collect();
    let before = wake.0.load(Ordering::SeqCst);
    clock.advance(10);
    assert!(timer.process_timers() > 0);
    assert!(wake.0.load(Ordering::SeqCst) > before);
    turn(&mut driver); peer.collect(); assert!(peer.reset(1));
    assert!(matches!(ready(timed), Err(Http2ClientError::DeadlineExceeded)));
    peer.response(3, b"still alive"); turn(&mut driver); assert!(ready(other).is_ok());
}

#[test]
fn closing_session_bounds_a_parked_transport_shutdown() {
    use crate::types::{Budget, RegionId, TaskId};
    let clock = Arc::new(crate::time::VirtualClock::starting_at(Time::ZERO));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1), TaskId::new_for_test(87, 0), Budget::INFINITE,
        None, None, None, Some(timer.clone()), None,
    );
    let (peer, io) = Peer::new(4, 65_535);
    let (session, driver) = ready(Http2Client::new().timeout(Duration::from_nanos(10))
        .session_on(&owner, "http://example.test/", io, config(1, 1))).unwrap();
    let mut driver = Box::pin(driver);
    peer.wire.lock().block_shutdown = true;
    session.close();
    let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
    assert!(driver.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    assert!(peer.wire.lock().shutdowns > 0);
    let before = wake.0.load(Ordering::SeqCst);
    clock.advance(10);
    assert!(timer.process_timers() > 0);
    assert!(wake.0.load(Ordering::SeqCst) > before);
    assert!(matches!(poll(driver.as_mut()), Poll::Ready(Err(Http2ClientError::DeadlineExceeded))));
    assert_eq!(peer.wire.lock().drops, 1);
}

#[test]
fn uploads_share_flow_control_and_sibling_responses_progress() {
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 1024);
    let cx = Cx::for_testing();
    let mut upload = Box::pin(session.post("http://example.test/upload").body(vec![9; 100_000]).send(&cx));
    let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
    assert!(poll(upload.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
    turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1, 3]);
    let received: usize = peer.events.iter().filter_map(|event| match event { ReceivedFrame::Data { stream_id: 1, data, .. } => Some(data.len()), _ => None }).sum();
    assert!(received > 0 && received < 100_000);
    peer.response(3, b"independent"); turn(&mut driver);
    assert_eq!(ready(sibling).unwrap().body.as_ref(), b"independent");
    for _ in 0..256 {
        peer.collect(); turn(&mut driver);
        if peer.events.iter().any(|event| matches!(event, ReceivedFrame::Data { stream_id: 1, end_stream: true, .. })) { break; }
    }
    peer.collect();
    let received: usize = peer.events.iter().filter_map(|event| match event { ReceivedFrame::Data { stream_id: 1, data, .. } => Some(data.len()), _ => None }).sum();
    assert_eq!(received, 100_000);
    peer.response(1, b"uploaded"); turn(&mut driver); assert!(ready(upload).is_ok());
}

#[test]
fn graceful_close_survives_last_handle_drop_and_refuses_other_origins() {
    let (session, mut driver, mut peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
    let cx = Cx::for_testing();
    assert!(matches!(ready(session.get("http://other.test/").send(&cx)), Err(Http2ClientError::InvalidRequest(_))));
    let mut request = Box::pin(session.get("http://example.test/").send(&cx));
    assert!(poll(request.as_mut()).is_pending());
    session.close(); drop(session); turn(&mut driver); peer.collect(); assert_eq!(peer.streams(), vec![1]);
    peer.response(1, b"drained"); assert!(ready(driver).is_ok()); assert!(ready(request).is_ok());
    let (session, driver, peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
    drop(session); assert!(ready(driver).is_ok()); assert_eq!(peer.wire.lock().shutdowns, 1);
}

#[cfg(feature = "http2-streaming")]
mod streaming {
    use super::*;
    use crate::bytes::{Buf, BytesCursor};
    use crate::http::body::{Body, Frame as BodyFrame, HeaderName};

    fn next(body: &mut Http2SessionBody) -> Poll<Option<Result<BodyFrame<BytesCursor>, Http2ClientError>>> {
        Pin::new(body).poll_frame(&mut Context::from_waker(Waker::noop()))
    }

    fn data(body: &mut Http2SessionBody) -> Vec<u8> {
        match next(body) {
            Poll::Ready(Some(Ok(BodyFrame::Data(data)))) => data.chunk().to_vec(),
            other => panic!("expected response DATA, got {other:?}"),
        }
    }

    fn headers(peer: &mut Peer, id: u32) {
        peer.connection.send_headers(id, vec![Header::new(":status", "200")], false).unwrap();
        peer.flush();
    }

    #[test]
    fn request_response_limit_counts_consumed_stream_bytes_for_both_upload_modes() {
        for streaming_upload in [false, true] {
            let client = Http2Client::new().max_response_body(8);
            let (session, mut driver, mut peer) = start(&client, config(2, 2), 4, 65_535);
            let cx = Cx::for_testing();
            let builder = session.post("http://example.test/limited").max_response_body(3);
            let mut request = Box::pin(async {
                if streaming_upload {
                    let (source, state) = Producer::new(&cx, Some(0));
                    offer(&state, Vec::new(), true);
                    builder.send_with_body(&cx, source).await
                } else {
                    builder.send_streaming(&cx).await
                }
            });
            let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
            assert!(poll(request.as_mut()).is_pending());
            assert!(poll(sibling.as_mut()).is_pending());
            turn(&mut driver); peer.collect();
            headers(&mut peer, 1); turn(&mut driver);
            let mut response = ready(request).unwrap();
            peer.connection.send_data(1, Bytes::from_static(b"ab"), false).unwrap();
            peer.flush(); turn(&mut driver);
            assert_eq!(data(&mut response.body), b"ab");
            assert!(next(&mut response.body).is_pending());
            turn(&mut driver); peer.collect();
            peer.connection.send_data(1, Bytes::from_static(b"cd"), false).unwrap();
            peer.flush(); peer.response(3, b"survives"); turn(&mut driver);
            assert!(matches!(next(&mut response.body), Poll::Ready(Some(Err(
                Http2ClientError::BodyTooLarge { request: false, limit: 3 }
            )))));
            assert!(matches!(next(&mut response.body), Poll::Ready(None)));
            assert_eq!(ready(sibling).unwrap().body.as_ref(), b"survives");
            peer.collect(); assert!(peer.reset(1)); assert!(!session.is_closed());
            session.close(); assert!(ready(driver).is_ok());
        }
    }

    #[test]
    fn headers_and_incremental_data_arrive_before_eof_while_a_sibling_completes() {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
        let cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/stream").send_streaming(&cx));
        let mut second = Box::pin(session.get("http://example.test/sibling").send(&cx));
        assert!(poll(first.as_mut()).is_pending());
        assert!(poll(second.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        peer.connection.send_headers(1, vec![Header::new(":status", "103")], false).unwrap();
        peer.flush(); turn(&mut driver);
        assert!(poll(first.as_mut()).is_pending(), "informational headers are not the response");
        headers(&mut peer, 1); turn(&mut driver);
        let mut first = ready(first).unwrap();
        assert_eq!(first.status, 200);
        assert!(next(&mut first.body).is_pending(), "headers precede every DATA frame");
        peer.response(3, b"sibling"); turn(&mut driver);
        assert_eq!(ready(second).unwrap().body.as_ref(), b"sibling");
        peer.connection.send_data(1, Bytes::from_static(b"first"), false).unwrap();
        peer.flush(); turn(&mut driver);
        assert_eq!(data(&mut first.body), b"first");
        assert!(next(&mut first.body).is_pending());
        turn(&mut driver); peer.collect();
        peer.connection.send_data(1, Bytes::from_static(b"second"), false).unwrap();
        peer.connection.send_headers(1, vec![Header::new("x-complete", "yes")], true).unwrap();
        peer.flush(); turn(&mut driver);
        assert_eq!(data(&mut first.body), b"second");
        let Poll::Ready(Some(Ok(BodyFrame::Trailers(trailers)))) = next(&mut first.body) else {
            panic!("trailers are delivered separately after DATA");
        };
        assert_eq!(trailers.get(&HeaderName::from_string("x-complete")).unwrap().to_str().unwrap(), "yes");
        assert!(matches!(next(&mut first.body), Poll::Ready(None)));
        session.close(); assert!(ready(driver).is_ok());
    }

    #[test]
    fn a_slow_stream_exhausts_only_its_window_and_credit_follows_consumption() {
        let client = Http2Client::new().max_response_body(65_535);
        let (session, mut driver, mut peer) = start(&client, config(2, 2), 4, 65_535);
        let cx = Cx::for_testing();
        let mut first = Box::pin(session.get("http://example.test/slow").send_streaming(&cx));
        let mut sibling = Box::pin(session.get("http://example.test/fast").send(&cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        headers(&mut peer, 1); turn(&mut driver);
        let mut first = ready(first).unwrap();
        peer.connection.send_data(1, Bytes::from(vec![b'x'; 65_535]), false).unwrap();
        peer.flush(); turn(&mut driver); peer.collect();
        assert_eq!(peer.connection.available_send_capacity(1), 0, "unread bytes return no stream credit");
        peer.response(3, b"fast"); turn(&mut driver); peer.collect();
        assert_eq!(ready(sibling).unwrap().body.as_ref(), b"fast", "connection credit remains independent");
        assert_eq!(data(&mut first.body).len(), DATA_CHUNK);
        turn(&mut driver); peer.collect();
        assert_eq!(peer.connection.available_send_capacity(1), 0, "delivered chunk stays outstanding until the next poll");
        assert_eq!(data(&mut first.body).len(), DATA_CHUNK);
        turn(&mut driver); peer.collect();
        assert_eq!(peer.connection.available_send_capacity(1), DATA_CHUNK);
        peer.connection.send_data(1, Bytes::new(), true).unwrap();
        peer.flush(); turn(&mut driver);
        let mut received = 2 * DATA_CHUNK;
        loop {
            match next(&mut first.body) {
                Poll::Ready(Some(Ok(BodyFrame::Data(bytes)))) => received += bytes.remaining(),
                Poll::Ready(None) => break,
                other => panic!("fully received response cannot park: {other:?}"),
            }
        }
        assert_eq!(received, 65_535);
    }

    #[test]
    fn cancel_drop_and_unobserved_headers_reset_only_the_owned_stream() {
        for action in 0..3 {
            let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
            let first_cx = Cx::for_testing(); let other_cx = Cx::for_testing();
            let mut first = Box::pin(session.get("http://example.test/first").send_streaming(&first_cx));
            let mut other = Box::pin(session.get("http://example.test/other").send(&other_cx));
            assert!(poll(first.as_mut()).is_pending()); assert!(poll(other.as_mut()).is_pending());
            turn(&mut driver); peer.collect(); headers(&mut peer, 1); turn(&mut driver);
            let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
            assert!(driver.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            let before = wake.0.load(Ordering::SeqCst);
            let mut body = if action == 2 { drop(first); None } else { Some(ready(first).unwrap().body) };
            if action == 0 { first_cx.cancel_with_reason(CancelReason::user("cancel streamed response")); }
            if action == 1 { drop(body.take()); }
            assert!(wake.0.load(Ordering::SeqCst) > before, "cancellation or receiver/body drop wakes the owner");
            turn(&mut driver); peer.collect(); assert!(peer.reset(1));
            if let Some(body) = &mut body {
                assert!(matches!(next(body), Poll::Ready(Some(Err(Http2ClientError::Cancelled(_))))));
                assert!(matches!(next(body), Poll::Ready(None)));
            }
            peer.response(3, b"survives"); turn(&mut driver);
            assert_eq!(ready(other).unwrap().body.as_ref(), b"survives");
            assert!(!session.is_closed());
        }
    }

    #[test]
    fn a_completed_unconsumed_body_and_an_unobserved_failure_retain_admission() {
        for failure in [false, true] {
            let (session, mut driver, mut peer) = start(&Http2Client::new().max_response_body(4), config(1, 1), 4, 65_535);
            let cx = Cx::for_testing();
            let mut first = Box::pin(session.get("http://example.test/first").send_streaming(&cx));
            let mut second = Box::pin(session.get("http://example.test/second").send(&cx));
            assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
            turn(&mut driver); peer.collect();
            if failure {
                peer.connection.send_headers(1, vec![Header::new(":status", "200"), Header::new("content-length", "5")], false).unwrap();
                peer.flush();
            } else { peer.response(1, b"done"); }
            turn(&mut driver);
            assert!(poll(second.as_mut()).is_pending()); turn(&mut driver); peer.collect();
            assert_eq!(peer.streams(), vec![1]);
            if failure {
                assert!(matches!(ready(first), Err(Http2ClientError::BodyTooLarge { .. })));
            } else {
                let mut response = ready(first).unwrap();
                assert!(poll(second.as_mut()).is_pending(), "receiving headers does not free retained DATA");
                assert_eq!(data(&mut response.body), b"done");
                assert!(matches!(next(&mut response.body), Poll::Ready(None)));
            }
            assert!(poll(second.as_mut()).is_pending()); turn(&mut driver); peer.collect();
            assert_eq!(peer.streams(), vec![1, 3]);
            peer.response(3, b"next"); turn(&mut driver); assert!(ready(second).is_ok());
        }
    }

    #[test]
    fn body_errors_and_driver_loss_cannot_look_like_successful_eof() {
        for driver_loss in [false, true] {
            let (session, mut driver, mut peer) = start(&Http2Client::new().max_response_body(4), config(2, 2), 4, 65_535);
            let cx = Cx::for_testing();
            let mut request = Box::pin(session.get("http://example.test/stream").send_streaming(&cx));
            assert!(poll(request.as_mut()).is_pending()); turn(&mut driver); peer.collect();
            headers(&mut peer, 1); turn(&mut driver);
            let mut response = ready(request).unwrap();
            let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
            assert!(Pin::new(&mut response.body).poll_frame(&mut Context::from_waker(&waker)).is_pending());
            if driver_loss { drop(driver); } else {
                peer.connection.send_data(1, Bytes::from_static(b"too large"), true).unwrap();
                peer.flush(); turn(&mut driver);
            }
            assert!(wake.0.load(Ordering::SeqCst) > 0);
            match next(&mut response.body) {
                Poll::Ready(Some(Err(Http2ClientError::Io(_)))) if driver_loss => {}
                Poll::Ready(Some(Err(Http2ClientError::BodyTooLarge { .. }))) if !driver_loss => {}
                other => panic!("terminal body cause was lost: {other:?}"),
            }
            assert!(matches!(next(&mut response.body), Poll::Ready(None)));
        }
    }

    #[test]
    fn the_original_deadline_remains_armed_after_headers_are_returned() {
        use crate::types::{Budget, RegionId, TaskId};
        let clock = Arc::new(crate::time::VirtualClock::starting_at(Time::ZERO));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(RegionId::new_for_test(0, 1), TaskId::new_for_test(88, 0),
            Budget::INFINITE, None, None, None, Some(timer.clone()), None);
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
        let mut request = Box::pin(session.get("http://example.test/timed")
            .timeout(Duration::from_nanos(10)).send_streaming(&cx));
        assert!(poll(request.as_mut()).is_pending()); turn(&mut driver); peer.collect();
        headers(&mut peer, 1); turn(&mut driver);
        let mut response = ready(request).unwrap();
        let wake = Arc::new(WakeCount::default()); let waker = Waker::from(Arc::clone(&wake));
        assert!(driver.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        let before = wake.0.load(Ordering::SeqCst);
        clock.advance(10);
        assert!(timer.process_timers() > 0);
        assert!(wake.0.load(Ordering::SeqCst) > before);
        turn(&mut driver); peer.collect(); assert!(peer.reset(1));
        assert!(matches!(next(&mut response.body), Poll::Ready(Some(Err(Http2ClientError::DeadlineExceeded)))));
        assert!(!session.is_closed());
    }

    #[derive(Default)]
    struct ProducerState {
        frames: VecDeque<Result<BodyFrame<BytesCursor>, io::Error>>,
        eof: bool,
        panic: bool,
        panic_on_drop: bool,
        polls: usize,
        drops: usize,
        wake: Option<Waker>,
    }

    struct Producer {
        state: Arc<Mutex<ProducerState>>,
        owner: crate::types::TaskId,
        exact: Option<u64>,
        _pinned: std::marker::PhantomPinned,
    }

    impl Producer {
        fn new(cx: &Cx, exact: Option<u64>) -> (Self, Arc<Mutex<ProducerState>>) {
            let state = Arc::new(Mutex::new(ProducerState::default()));
            (Self { state: Arc::clone(&state), owner: cx.task_id(), exact,
                _pinned: std::marker::PhantomPinned }, state)
        }
    }

    impl Body for Producer {
        type Data = BytesCursor;
        type Error = io::Error;

        fn poll_frame(self: Pin<&mut Self>, task: &mut Context<'_>)
            -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
            let this = self.as_ref().get_ref();
            assert_eq!(Cx::current().unwrap().task_id(), this.owner);
            let mut state = this.state.lock();
            state.polls += 1;
            assert!(!state.panic, "producer panic sentinel");
            if let Some(frame) = state.frames.pop_front() { return Poll::Ready(Some(frame)); }
            if state.eof { return Poll::Ready(None); }
            state.wake = Some(task.waker().clone());
            Poll::Pending
        }

        fn size_hint(&self) -> crate::http::body::SizeHint {
            assert_eq!(Cx::current().unwrap().task_id(), self.owner);
            self.exact.map_or_else(crate::http::body::SizeHint::new,
                crate::http::body::SizeHint::with_exact)
        }
    }

    impl Drop for Producer {
        fn drop(&mut self) {
            assert_eq!(Cx::current().unwrap().task_id(), self.owner);
            let panic = {
                let mut state = self.state.lock(); state.drops += 1; state.panic_on_drop
            };
            assert!(!panic, "producer destruction panic sentinel");
        }
    }

    fn upload_data(bytes: &'static [u8]) -> Result<BodyFrame<BytesCursor>, io::Error> {
        Ok(BodyFrame::Data(BytesCursor::new(Bytes::from_static(bytes))))
    }

    fn upload_trailers() -> Result<BodyFrame<BytesCursor>, io::Error> {
        let mut fields = crate::http::body::HeaderMap::new();
        fields.append(HeaderName::from_string("x-upload-done"),
            crate::http::body::HeaderValue::from_string("yes".to_owned()));
        Ok(BodyFrame::Trailers(fields))
    }

    fn offer(state: &Arc<Mutex<ProducerState>>, frames: Vec<Result<BodyFrame<BytesCursor>, io::Error>>, eof: bool) {
        let wake = {
            let mut state = state.lock();
            state.frames.extend(frames); state.eof = eof; state.wake.take()
        };
        if let Some(wake) = wake { wake.wake(); }
    }

    fn uploaded(peer: &Peer, id: u32) -> Vec<u8> {
        peer.events.iter().filter_map(|event| match event {
            ReceivedFrame::Data { stream_id, data, .. } if *stream_id == id => Some(data.as_ref()),
            _ => None,
        }).flatten().copied().collect()
    }

    #[test]
    fn streaming_upload_parks_independently_then_sends_data_and_trailers() {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
        let cx = Cx::for_testing();
        let (source, state) = Producer::new(&cx, Some(3));
        let mut request = Box::pin(session.post("http://example.test/upload").send_with_body(&cx, source));
        let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
        assert!(poll(request.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        assert!(state.lock().polls > 0); assert!(uploaded(&peer, 1).is_empty());
        assert!(peer.events.iter().any(|event| matches!(event,
            ReceivedFrame::Headers { stream_id: 1, headers, end_stream: false }
                if headers.iter().any(|header| header.name == "content-length" && header.value == "3"))));
        headers(&mut peer, 1); peer.response(3, b"sibling"); turn(&mut driver);
        let mut response = ready(request).unwrap();
        assert_eq!(ready(sibling).unwrap().body.as_ref(), b"sibling");
        assert!(next(&mut response.body).is_pending());
        offer(&state, vec![upload_data(b"abc"), upload_trailers()], true);
        turn(&mut driver); peer.collect();
        assert_eq!(uploaded(&peer, 1), b"abc");
        assert!(peer.events.iter().any(|event| matches!(event,
            ReceivedFrame::Headers { stream_id: 1, headers, end_stream: true }
                if headers.iter().any(|header| header.name == "x-upload-done" && header.value == "yes"))));
        peer.connection.send_data(1, Bytes::from_static(b"done"), true).unwrap(); peer.flush(); turn(&mut driver);
        assert_eq!(data(&mut response.body), b"done"); assert!(matches!(next(&mut response.body), Poll::Ready(None)));
        assert_eq!(state.lock().drops, 1);
        session.close(); assert!(ready(driver).is_ok());
    }

    #[test]
    fn streaming_upload_retains_one_frame_while_its_window_is_exhausted() {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 2);
        let cx = Cx::for_testing();
        let (source, state) = Producer::new(&cx, None);
        let mut request = Box::pin(session.post("http://example.test/upload").send_with_body(&cx, source));
        let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
        assert!(poll(request.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
        turn(&mut driver); peer.collect();
        peer.connection.defer_stream_receive_window(1).unwrap();
        offer(&state, vec![upload_data(b"abc"), upload_data(b"def")], true);
        turn(&mut driver); peer.collect();
        assert_eq!(uploaded(&peer, 1), b"ab");
        assert_eq!(state.lock().frames.len(), 1, "do not poll the next DATA while retaining the first");
        peer.response(3, b"ok"); turn(&mut driver);
        assert_eq!(ready(sibling).unwrap().body.as_ref(), b"ok");
        for expected in [b"abcd".as_slice(), b"abcdef".as_slice()] {
            peer.connection.release_stream_receive_capacity(1, 2).unwrap(); peer.flush();
            turn(&mut driver); peer.collect(); assert_eq!(uploaded(&peer, 1), expected);
        }
        assert!(peer.events.iter().any(|event| matches!(event,
            ReceivedFrame::Data { stream_id: 1, data, end_stream: true } if data.is_empty())));
        peer.response(1, b"ok"); turn(&mut driver);
        let mut response = ready(request).unwrap(); assert_eq!(data(&mut response.body), b"ok");
        assert!(matches!(next(&mut response.body), Poll::Ready(None)));
        session.close(); assert!(ready(driver).is_ok());
    }

    #[test]
    fn streaming_upload_errors_reset_only_the_failed_stream() {
        for case in 0..6 {
            let (session, mut driver, mut peer) = start(&Http2Client::new().max_request_body(4), config(2, 2), 4, 65_535);
            let cx = Cx::for_testing();
            let (source, state) = Producer::new(&cx, None);
            let mut builder = session.post("http://example.test/upload");
            if case == 1 { builder = builder.header("content-length", "3"); }
            if case == 2 { builder = builder.header("content-length", "1"); }
            let frames = match case {
                0 => vec![upload_data(b"12345")],
                1 | 2 => vec![upload_data(b"ab")],
                3 => vec![upload_trailers(), upload_data(b"a")],
                4 => vec![upload_trailers(), upload_trailers()],
                _ => vec![Err(io::Error::other("source failed"))],
            };
            offer(&state, frames, true);
            let mut request = Box::pin(builder.send_with_body(&cx, source));
            let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&cx));
            assert!(poll(request.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
            turn(&mut driver); peer.collect();
            match ready(request) {
                Err(Http2ClientError::BodyTooLarge { request: true, limit: 4 }) if case == 0 => {}
                Err(Http2ClientError::InvalidRequest(message)) if case == 1 => assert!(message.contains("ends before content-length")),
                Err(Http2ClientError::InvalidRequest(message)) if case == 2 => assert!(message.contains("exceeds content-length")),
                Err(Http2ClientError::InvalidRequest(message)) if case == 3 => assert!(message.contains("DATA follows trailers")),
                Err(Http2ClientError::InvalidRequest(message)) if case == 4 => assert!(message.contains("multiple request trailer")),
                Err(Http2ClientError::Io(error)) if case == 5 => assert!(error.to_string().contains("source failed")),
                other => panic!("unexpected upload result for case {case}: {other:?}"),
            }
            assert!(peer.reset(1)); assert_eq!(state.lock().drops, 1); assert!(!session.is_closed());
            peer.response(3, b"survives"); turn(&mut driver);
            assert_eq!(ready(sibling).unwrap().body.as_ref(), b"survives");
            session.close(); assert!(ready(driver).is_ok());
        }
    }

    #[test]
    fn streaming_upload_is_retired_on_cancel_drop_and_early_final_response() {
        for action in 0..3 {
            let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
            let cx = Cx::for_testing(); let other = Cx::for_testing();
            let (source, state) = Producer::new(&cx, None);
            let mut request = Box::pin(session.post("http://example.test/upload").send_with_body(&cx, source));
            let mut sibling = Box::pin(session.get("http://example.test/sibling").send(&other));
            assert!(poll(request.as_mut()).is_pending()); assert!(poll(sibling.as_mut()).is_pending());
            turn(&mut driver); peer.collect(); assert!(state.lock().polls > 0);
            let mut request = Some(request);
            if action == 0 { cx.cancel_with_reason(CancelReason::user("stop producer")); }
            if action == 1 { drop(request.take()); }
            if action == 2 { peer.response(1, b"early"); }
            turn(&mut driver); peer.collect();
            assert!(peer.reset(1)); assert_eq!(state.lock().drops, 1);
            if let Some(request) = request {
                if action == 0 { assert!(matches!(ready(request), Err(Http2ClientError::Cancelled(_)))); }
                else {
                    let mut response = ready(request).unwrap(); assert_eq!(data(&mut response.body), b"early");
                    assert!(matches!(next(&mut response.body), Poll::Ready(None)));
                }
            }
            peer.response(3, b"survives"); turn(&mut driver);
            assert_eq!(ready(sibling).unwrap().body.as_ref(), b"survives");
            assert!(!session.is_closed()); session.close(); assert!(ready(driver).is_ok());
        }
    }

    #[test]
    fn streaming_upload_preflight_and_unpolled_drop_keep_producer_authority() {
        use crate::types::{Budget, RegionId, TaskId};
        let cx = Cx::new_with_drivers(RegionId::new_for_test(0, 1), TaskId::new_for_test(99, 0),
            Budget::INFINITE, None, None, None, None, None);
        let (session, driver, peer) = start(&Http2Client::new().max_request_body(4), config(1, 1), 4, 65_535);
        let initial_bytes = peer.wire.lock().outgoing.len();
        for action in 0..3 {
            let (source, state) = Producer::new(&cx, if action == 1 { Some(5) } else { None });
            let mut builder = session.post("http://example.test/upload");
            if action == 2 { builder = builder.body(Bytes::from_static(b"buffered")); }
            let request = builder.send_with_body(&cx, source);
            if action == 0 { drop(request); }
            else if action == 1 { assert!(matches!(ready(request), Err(Http2ClientError::BodyTooLarge { request: true, limit: 4 }))); }
            else { assert!(matches!(ready(request), Err(Http2ClientError::InvalidRequest(_)))); }
            assert_eq!(state.lock().polls, 0); assert_eq!(state.lock().drops, 1);
        }
        assert_eq!(peer.wire.lock().outgoing.len(), initial_bytes, "preflight never enqueues a stream");
        session.close(); assert!(ready(driver).is_ok());
    }

    #[test]
    fn streaming_upload_panic_cannot_resume_a_partially_advanced_driver() {
        let (session, mut driver, peer) = start(&Http2Client::new(), config(1, 1), 4, 65_535);
        let cx = Cx::for_testing(); let (source, state) = Producer::new(&cx, None);
        state.lock().panic = true;
        let mut request = Box::pin(session.post("http://example.test/upload").send_with_body(&cx, source));
        assert!(poll(request.as_mut()).is_pending());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| turn(&mut driver))).is_err());
        assert!(matches!(ready(driver), Err(Http2ClientError::Protocol(_))));
        assert!(matches!(ready(request), Err(Http2ClientError::Protocol(_))));
        assert!(session.is_closed()); assert_eq!(state.lock().drops, 1); assert_eq!(peer.wire.lock().drops, 1);
    }

    #[test]
    fn streaming_upload_destructor_panic_cannot_strand_sibling_response_bodies() {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
        let cx = Cx::for_testing(); let (source, state) = Producer::new(&cx, None);
        let mut first = Box::pin(session.post("http://example.test/upload").send_with_body(&cx, source));
        let mut second = Box::pin(session.get("http://example.test/sibling").send_streaming(&cx));
        assert!(poll(first.as_mut()).is_pending()); assert!(poll(second.as_mut()).is_pending());
        turn(&mut driver); peer.collect(); headers(&mut peer, 1); headers(&mut peer, 3); turn(&mut driver);
        let mut first = ready(first).unwrap(); let mut second = ready(second).unwrap();
        assert!(next(&mut first.body).is_pending()); assert!(next(&mut second.body).is_pending());
        state.lock().panic_on_drop = true;
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(driver))).is_err());
        assert!(matches!(next(&mut first.body), Poll::Ready(Some(Err(Http2ClientError::Io(_))))));
        assert!(matches!(next(&mut second.body), Poll::Ready(Some(Err(Http2ClientError::Io(_))))));
        assert!(session.is_closed()); assert_eq!(peer.wire.lock().drops, 1);
    }
}

mod bi2462_269_close_race_tests {
    use super::*;
    use std::mem::ManuallyDrop;
    use std::task::{RawWaker, RawWakerVTable};

    struct CloneTriggerWaker {
        target_clone: usize,
        clones: AtomicUsize,
        wakes: AtomicUsize,
        hook: Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>,
    }

    impl CloneTriggerWaker {
        fn new(target_clone: usize, hook: Option<Box<dyn FnOnce() + Send + 'static>>) -> Arc<Self> {
            Arc::new(Self {
                target_clone,
                clones: AtomicUsize::new(0),
                wakes: AtomicUsize::new(0),
                hook: Mutex::new(hook),
            })
        }

        #[allow(unsafe_code)]
        fn waker(self: &Arc<Self>) -> Waker {
            let data = Arc::into_raw(Arc::clone(self)).cast();
            let raw = RawWaker::new(data, &VTABLE);
            // SAFETY: `data` owns one strong `Arc<CloneTriggerWaker>` and every
            // vtable operation below preserves or consumes ownership per
            // `RawWaker` contract.
            unsafe { Waker::from_raw(raw) }
        }

        fn clones(&self) -> usize {
            self.clones.load(Ordering::SeqCst)
        }

        fn wakes(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }
    }

    #[allow(unsafe_code)]
    unsafe fn raw_clone(data: *const ()) -> RawWaker {
        let probe = ManuallyDrop::new(unsafe {
            Arc::<CloneTriggerWaker>::from_raw(data.cast::<CloneTriggerWaker>())
        });
        let nth = probe.clones.fetch_add(1, Ordering::SeqCst) + 1;
        if probe.target_clone != 0 && nth == probe.target_clone {
            if let Some(hook) = probe.hook.lock().take() {
                hook();
            }
        }
        let cloned = Arc::clone(&*probe);
        RawWaker::new(Arc::into_raw(cloned).cast(), &VTABLE)
    }

    #[allow(unsafe_code)]
    unsafe fn raw_wake(data: *const ()) {
        let probe = unsafe { Arc::<CloneTriggerWaker>::from_raw(data.cast::<CloneTriggerWaker>()) };
        probe.wakes.fetch_add(1, Ordering::SeqCst);
    }

    #[allow(unsafe_code)]
    unsafe fn raw_wake_by_ref(data: *const ()) {
        let probe = ManuallyDrop::new(unsafe {
            Arc::<CloneTriggerWaker>::from_raw(data.cast::<CloneTriggerWaker>())
        });
        probe.wakes.fetch_add(1, Ordering::SeqCst);
    }

    #[allow(unsafe_code)]
    unsafe fn raw_drop(data: *const ()) {
        let _ = unsafe { Arc::<CloneTriggerWaker>::from_raw(data.cast::<CloneTriggerWaker>()) };
    }

    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(raw_clone, raw_wake, raw_wake_by_ref, raw_drop);

    fn start_parked_idle_session() -> (Http2Session, Pin<Box<Http2SessionDriver<TestIo>>>, Peer) {
        let (session, mut driver, mut peer) = start(&Http2Client::new(), config(2, 2), 4, 65_535);
        // Complete initial SETTINGS handshake and drain all initial outbound frames
        // with a first waker until the driver is genuinely idle and parked.
        for _ in 0..4 {
            turn(&mut driver);
            peer.collect();
        }
        assert!(peer.wire.lock().outgoing.is_empty());
        assert!(peer.wire.lock().incoming.is_empty());
        (session, driver, peer)
    }

    #[test]
    fn bi2462_269_raw_waker_close_on_every_clone_never_parks_driver() {
        let (probe_session, mut probe_driver, _probe_peer) = start_parked_idle_session();
        let counter = CloneTriggerWaker::new(0, None);
        let waker = counter.waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(probe_driver.as_mut().poll(&mut task_cx).is_pending());
        let total_clones = counter.clones();
        assert!(
            total_clones >= 2,
            "expected parked driver poll to clone waker at least twice, got {total_clones}"
        );
        probe_session.close();
        assert!(ready(probe_driver).is_ok());

        for target_clone in 1..=total_clones {
            let (session, mut driver, _peer) = start_parked_idle_session();
            let close_session = session.clone();
            let probe = CloneTriggerWaker::new(
                target_clone,
                Some(Box::new(move || {
                    close_session.close();
                })),
            );
            let waker = probe.waker();
            let mut task_cx = Context::from_waker(&waker);
            let poll_result = driver.as_mut().poll(&mut task_cx);
            let wakes = probe.wakes();
            let finishing = driver.finishing;
            eprintln!(
                "bi2462_269_raw_waker target_clone={target_clone}/{total_clones} clones={} wakes={wakes} finishing={finishing} drain_started={} pending={}",
                probe.clones(),
                driver.drain_started,
                poll_result.is_pending()
            );
            if poll_result.is_pending() {
                assert!(
                    wakes > 0 || finishing,
                    "close() on clone {target_clone}/{total_clones} parked driver without waking second waker (wakes={wakes}, finishing={finishing}, drain_started={})",
                    driver.drain_started
                );
            }
            assert!(ready(driver).is_ok());
        }
    }

    #[test]
    fn bi2462_269_close_between_seal_check_and_poll_recv_idle_and_active() {
        // Case A: Idle driver — queue one GET whose caller is already cancelled
        // so pass 0 receives and completes it leaving zero active streams, then
        // call close() inside the hold between seal_input() and poll_recv() on
        // pass 1. Without `progress = true`, poll_inner returns Pending with
        // finishing=false and wakes=0 and parks until drain_timeout.
        {
            let (session, mut driver, _peer) = start_parked_idle_session();
            let caller_cx = Cx::for_testing();
            let mut cancelled_req =
                Box::pin(session.get("http://example.test/cancelled").send(&caller_cx));
            assert!(poll(cancelled_req.as_mut()).is_pending());
            caller_cx.cancel_fast(crate::types::CancelKind::User);

            let pass_counter = Arc::new(AtomicUsize::new(0));
            let close_session = session.clone();
            let pass_for_hook = Arc::clone(&pass_counter);
            driver.as_mut().get_mut().set_between_seal_and_poll_recv_hook(move || {
                let pass = pass_for_hook.fetch_add(1, Ordering::SeqCst);
                if pass == 1 {
                    close_session.close();
                }
            });

            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut task_cx = Context::from_waker(&waker);
            let poll_result = driver.as_mut().poll(&mut task_cx);
            let wake_count = wakes.0.load(Ordering::SeqCst);
            let finishing = driver.finishing;
            let drain_started = driver.drain_started;
            eprintln!(
                "bi2462_269_hold_idle passes={} wakes={wake_count} finishing={finishing} drain_started={} pending={}",
                pass_counter.load(Ordering::SeqCst),
                drain_started,
                poll_result.is_pending()
            );
            assert!(
                pass_counter.load(Ordering::SeqCst) >= 2,
                "hold hook must reach pass 1 after receiving cancelled GET"
            );
            assert!(matches!(
                poll(cancelled_req.as_mut()),
                Poll::Ready(Err(Http2ClientError::Cancelled(_)))
            ));
            if poll_result.is_pending() {
                assert!(
                    finishing || wake_count > 0,
                    "idle driver parked after close() between seal_input() and poll_recv() (finishing={finishing}, wakes={wake_count}, drain_started={drain_started})"
                );
            }
            driver.as_mut().get_mut().clear_between_seal_and_poll_recv_hook();
            assert!(ready(driver).is_ok());
        }

        // Case B: One active stream — close() between seal_input() and poll_recv()
        // starts graceful drain, keeps the active stream alive until its
        // response arrives, then emits GOAWAY and completes cleanly.
        {
            let (session, mut driver, mut peer) = start_parked_idle_session();
            let live_cx = Cx::for_testing();
            let mut live_req = Box::pin(session.get("http://example.test/live").send(&live_cx));
            assert!(poll(live_req.as_mut()).is_pending());
            turn(&mut driver);
            peer.collect();
            assert_eq!(peer.streams(), vec![1]);

            let cancelled_cx = Cx::for_testing();
            let mut cancelled_req =
                Box::pin(session.get("http://example.test/cancelled").send(&cancelled_cx));
            assert!(poll(cancelled_req.as_mut()).is_pending());
            cancelled_cx.cancel_fast(crate::types::CancelKind::User);

            let pass_counter = Arc::new(AtomicUsize::new(0));
            let close_session = session.clone();
            let pass_for_hook = Arc::clone(&pass_counter);
            driver.as_mut().get_mut().set_between_seal_and_poll_recv_hook(move || {
                let pass = pass_for_hook.fetch_add(1, Ordering::SeqCst);
                if pass == 1 {
                    close_session.close();
                }
            });

            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut task_cx = Context::from_waker(&waker);
            let poll_result = driver.as_mut().poll(&mut task_cx);
            assert!(poll_result.is_pending(), "active stream must keep session open");
            assert!(driver.drain_started, "drain must have started");
            assert!(driver.incoming_closed, "re-poll must observe closed incoming channel");
            assert!(!driver.finishing, "must not send GOAWAY while stream 1 is active");
            assert!(matches!(
                poll(cancelled_req.as_mut()),
                Poll::Ready(Err(Http2ClientError::Cancelled(_)))
            ));

            driver.as_mut().get_mut().clear_between_seal_and_poll_recv_hook();
            peer.response(1, b"ok");
            assert!(ready(driver).is_ok());
            let resp = ready(live_req).expect("active stream should finish during drain");
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body.as_ref(), b"ok");
        }
    }

    #[test]
    fn bi2462_269_native_socket_close_from_another_thread_ends_idle_driver() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::mpsc as std_mpsc;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (handshake_tx, handshake_rx) = std_mpsc::channel();
        let (goaway_tx, goaway_rx) = std_mpsc::channel();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut preface = [0u8; 24];
            sock.read_exact(&mut preface).expect("client preface");
            assert_eq!(&preface, CLIENT_PREFACE);

            // Send server SETTINGS immediately.
            let mut server_conn = Connection::server(Settings::default());
            server_conn.queue_initial_settings();
            let mut out = BytesMut::new();
            while let Some(frame) = server_conn.next_frame() {
                frame.encode(&mut out).expect("encode server settings");
            }
            sock.write_all(&out).expect("write server settings");
            sock.flush().expect("flush server settings");

            let mut codec = FrameCodec::new();
            let mut buf = BytesMut::new();
            let mut tmp = [0u8; 4096];
            let mut saw_settings = false;
            let mut saw_goaway = false;
            while !saw_goaway {
                match sock.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(frame) = codec.decode(&mut buf).expect("decode client frame")
                        {
                            if matches!(frame, Frame::Settings(ref s) if !s.ack) {
                                saw_settings = true;
                            }
                            if let Frame::GoAway(ref g) = frame {
                                saw_goaway = g.error_code == ErrorCode::NoError;
                            }
                            let _ = server_conn.process_frame(frame);
                            out.clear();
                            while let Some(resp) = server_conn.next_frame() {
                                resp.encode(&mut out).expect("encode response frame");
                            }
                            if !out.is_empty() {
                                sock.write_all(&out).expect("write ack");
                                sock.flush().expect("flush ack");
                            }
                            if saw_settings {
                                let _ = handshake_tx.send(());
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(e) => panic!("server read error: {e}"),
                }
            }
            let _ = goaway_tx.send(saw_goaway);
        });

        let runtime = crate::runtime::RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("native runtime");
        let handle = runtime.handle();
        let (driver_done_tx, driver_done_rx) = std_mpsc::channel();

        let (session, start_time) = runtime.block_on(async move {
            let cx = Cx::current().expect("current runtime cx");
            let stream = crate::net::TcpStream::connect(addr)
                .await
                .expect("connect loopback");
            let client = Http2Client::new().timeout(Duration::from_secs(5));
            let (session, driver) = client
                .session_on(
                    &cx,
                    format!("http://{addr}"),
                    stream,
                    Http2SessionConfig::default(),
                )
                .await
                .expect("start h2 session");
            let _driver_handle = handle.spawn(async move {
                let res = driver.await;
                let _ = driver_done_tx.send(res);
            });
            // Wait for handshake completion plus a brief settle so driver parks idle.
            handshake_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("h2 settings handshake");
            std::thread::sleep(Duration::from_millis(30));
            let close_session = session.clone();
            let t0 = Instant::now();
            let closer = std::thread::spawn(move || {
                close_session.close();
            });
            closer.join().expect("closer thread");
            (session, t0)
        });
        let driver_result = driver_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("idle driver must end promptly after cross-thread close(), not wait for 5s drain_timeout");
        let elapsed = start_time.elapsed();
        eprintln!("bi2462_269_native_close elapsed_ms={}", elapsed.as_millis());
        assert!(driver_result.is_ok(), "driver returned error: {driver_result:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "idle driver took too long to drain: {elapsed:?}"
        );
        assert!(session.is_closed());
        assert!(
            goaway_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("server goaway status"),
            "peer must observe GOAWAY(NoError)"
        );
        server.join().expect("server thread");
        drop(runtime);
    }
}
