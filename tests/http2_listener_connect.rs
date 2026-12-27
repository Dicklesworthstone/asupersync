//! Ordinary CONNECT over the native streaming-produced HTTP/2 listener.
//! Wire observations and explicit owner gates establish duplex and retirement
//! ordering; the watchdog only bounds failures to make progress.

#![cfg(all(not(target_arch = "wasm32"), feature = "http2-streaming"))]

use std::future::{Future, poll_fn};
use std::num::{NonZeroU64, NonZeroUsize};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use asupersync::bytes::{Buf, Bytes, BytesCursor};
use asupersync::channel::oneshot;
use asupersync::codec::Framed;
use asupersync::cx::Cx;
use asupersync::http::body::{Body, Frame as BodyFrame, HeaderMap};
use asupersync::http::h1::HttpError;
use asupersync::http::h1::server::HostPolicy;
use asupersync::http::h1::stream::{
    IncomingBodyError, IncomingRequestBody, StreamingServerRequest,
};
use asupersync::http::h1::types::{Method, Response};
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use asupersync::http::h2::listener::{
    Http2Listener, Http2ProducedResponse, Http2StreamingListenerConfig,
};
use asupersync::http::h2::{Connection, ConnectionState, ErrorCode, FrameCodec, Header, Settings};
use asupersync::io::AsyncWriteExt as _;
use asupersync::net::TcpStream;
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
use asupersync::stream::StreamExt as _;
use asupersync::types::CancelKind;

const TARGET: &str = "destination.example:443";
const FRAME_BYTES: usize = 16 * 1024;
const WATCHDOG: Duration = Duration::from_secs(10);

fn native<F, Fut>(scenario: F)
where
    F: Fn(Cx) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    native_with_workers(move |owner, _workers| scenario(owner));
}

fn native_with_workers<F, Fut>(scenario: F)
where
    F: Fn(Cx, usize) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(|| {
            for workers in [1, 2, 4] {
                let builder = if workers == 1 {
                    RuntimeBuilder::current_thread()
                } else {
                    RuntimeBuilder::new().worker_threads(workers)
                };
                let runtime = builder.build().unwrap();
                runtime.block_on(async {
                    let root = Cx::current().unwrap();
                    let mut task = root.spawn(move |cx| scenario(cx, workers)).unwrap();
                    task.join(&root).await.unwrap();
                });
                let report = runtime.shutdown_drained(WATCHDOG);
                assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                assert_eq!(report.live_tasks, 0);
                assert_eq!(report.pending_spawns, 0);
                assert_eq!(report.pending_obligations, 0);
            }
        }));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(30))
        .expect("native CONNECT workflow must finish and quiesce");
    worker.join().unwrap();
    if let Err(payload) = result {
        resume_unwind(payload);
    }
}

fn config(limit: Option<u64>) -> Http2StreamingListenerConfig {
    let mut config = Http2StreamingListenerConfig::default();
    config.listener = config
        .listener
        .host_policy(HostPolicy::allow_list(vec!["proxy.example".to_owned()]))
        .max_body_size(8)
        .drain_timeout(Duration::from_secs(2))
        .hard_drain_timeout(Duration::from_secs(5));
    if let Some(limit) = limit {
        config = config.with_connect_tunnels(NonZeroU64::new(limit).unwrap());
    }
    config
}

struct Controls {
    owner: Cx,
    server: Cx,
    in_flight: Arc<AtomicUsize>,
}

async fn exercise<H, HFut, F, Fut>(
    owner: Cx,
    handler: H,
    config: Http2StreamingListenerConfig,
    workflow: F,
) where
    H: Fn(StreamingServerRequest) -> HFut + Send + Sync + 'static,
    HFut: Future<Output = Http2ProducedResponse> + Send + 'static,
    F: FnOnce(Peer, Controls) -> Fut + Send,
    Fut: Future<Output = Peer> + Send,
{
    let listener =
        Http2Listener::bind_streaming_produced_with_config("127.0.0.1:0", handler, config)
            .await
            .unwrap()
            .flow_control_progress_timeout(WATCHDOG);
    let address = listener.local_addr().unwrap();
    let manager = listener.connection_manager().clone();
    let in_flight = listener.in_flight_requests();
    let (started, mut starting) = oneshot::channel();
    let mut service = owner
        .spawn(move |server| async move {
            started.send_blocking(server.clone()).unwrap();
            listener.run_streaming_produced_in(&server).await
        })
        .unwrap();
    let server = starting.recv(&owner).await.unwrap();
    let peer = Peer::connect(address).await;
    drop(
        workflow(
            peer,
            Controls {
                owner: owner.clone(),
                server,
                in_flight: Arc::clone(&in_flight),
            },
        )
        .await,
    );
    if !manager.shutdown_signal().is_shutting_down() {
        assert!(manager.begin_drain(Duration::from_secs(2)));
    }
    let stats = service.join(&owner).await.unwrap().unwrap();
    let report = stats.drain_report.expect("request-aware drain");
    assert!(report.reached_quiescence, "{report}");
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(manager.active_count(), 0);
}

struct Peer {
    wire: Framed<TcpStream, FrameCodec>,
    connection: Connection,
}

impl Peer {
    async fn connect(address: std::net::SocketAddr) -> Self {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(CLIENT_PREFACE).await.unwrap();
        let mut peer = Self {
            wire: Framed::new(socket, FrameCodec::new()),
            connection: Connection::client(Settings::client()),
        };
        peer.connection.queue_initial_settings();
        peer.flush().await;
        while peer.connection.state() == ConnectionState::Handshaking {
            assert!(peer.receive().await.is_none());
        }
        peer
    }

    async fn flush(&mut self) {
        while let Some(frame) = self.connection.next_frame() {
            poll_fn(|cx| self.wire.poll_ready(cx)).await.unwrap();
            self.wire.start_send(frame).unwrap();
        }
        poll_fn(|cx| self.wire.poll_flush(cx)).await.unwrap();
    }

    async fn receive(&mut self) -> Option<ReceivedFrame> {
        let frame = self
            .wire
            .next()
            .await
            .expect("live peer transport")
            .unwrap();
        let event = self.connection.process_frame(frame).unwrap();
        self.flush().await;
        event
    }

    async fn open(&mut self, headers: Vec<Header>, end: bool) -> u32 {
        let stream = self.connection.open_stream(headers, end).unwrap();
        self.flush().await;
        stream
    }

    async fn tunnel(&mut self, authority: &str, extra: Vec<Header>, end: bool) -> u32 {
        let mut headers = vec![
            Header::new(":method", "CONNECT"),
            Header::new(":authority", authority),
        ];
        headers.extend(extra);
        self.open(headers, end).await
    }

    async fn data(&mut self, stream: u32, bytes: Bytes, end: bool) {
        self.connection.send_data(stream, bytes, end).unwrap();
        self.flush().await;
    }

    async fn head(&mut self, stream: u32, status: &str) {
        loop {
            match self.receive().await {
                Some(ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(!end_stream, "accepted tunnel keeps its output open");
                    assert_eq!(header(&headers, ":status"), Some(status));
                    for name in ["content-length", "transfer-encoding", "trailer", "te"] {
                        assert!(header(&headers, name).is_none(), "unexpected {name}");
                    }
                    return;
                }
                None => {}
                event => panic!("expected tunnel acceptance: {event:?}"),
            }
        }
    }

    async fn output(&mut self, stream: u32, expected: &[u8]) {
        let mut bytes = Vec::new();
        loop {
            match self.receive().await {
                Some(ReceivedFrame::Data {
                    stream_id,
                    data,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    bytes.extend_from_slice(&data);
                    if end_stream {
                        assert_eq!(bytes, expected);
                        return;
                    }
                }
                None => {}
                event => panic!("expected tunnel DATA and clean half-close: {event:?}"),
            }
        }
    }

    async fn reset(&mut self, stream: u32, expected: ErrorCode, allow_head: bool) {
        loop {
            match self.receive().await {
                Some(ReceivedFrame::Reset {
                    stream_id,
                    error_code,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert_eq!(error_code, expected);
                    return;
                }
                Some(ReceivedFrame::Headers {
                    stream_id,
                    end_stream,
                    ..
                }) if allow_head => {
                    assert_eq!(stream_id, stream);
                    assert!(!end_stream);
                }
                None => {}
                event => panic!("expected scoped refusal, never successful EOF: {event:?}"),
            }
        }
    }

    async fn buffered(&mut self, stream: u32, status: &str) {
        let mut seen = false;
        loop {
            match self.receive().await {
                Some(ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(!seen);
                    assert_eq!(header(&headers, ":status"), Some(status));
                    seen = true;
                    if end_stream {
                        return;
                    }
                }
                Some(ReceivedFrame::Data {
                    stream_id,
                    end_stream,
                    ..
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(seen);
                    if end_stream {
                        return;
                    }
                }
                None => {}
                event => panic!("expected buffered response: {event:?}"),
            }
        }
    }

    async fn survivor(&mut self) {
        let stream = self
            .open(
                vec![
                    Header::new(":method", "GET"),
                    Header::new(":scheme", "http"),
                    Header::new(":authority", "proxy.example"),
                    Header::new(":path", "/survivor"),
                ],
                true,
            )
            .await;
        self.buffered(stream, "200").await;
    }
}

fn header<'a>(headers: &'a [Header], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name == name)
        .map(|h| h.value.as_str())
}

fn survivor(request: &StreamingServerRequest) -> Option<Http2ProducedResponse> {
    if request.head.method != Method::Connect {
        assert!(request.connect_authority().is_none());
        Some(Http2ProducedResponse::buffered(Response::new(
            200,
            "OK",
            Vec::new(),
        )))
    } else {
        None
    }
}

async fn next_input(
    body: &mut IncomingRequestBody,
) -> Option<Result<BodyFrame<BytesCursor>, IncomingBodyError>> {
    poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

async fn retired(in_flight: &AtomicUsize) {
    while in_flight.load(Ordering::SeqCst) != 0 {
        futures_lite::future::yield_now().await;
    }
}

/// One line of E2E-HTTP-04 (`asupersync-bi2462.294.2`). The case has already checked the exact reset or
/// echo, the in-flight count and a further request on the same connection. The time is checked here.
fn row(case: &str, workers: usize, outcome: &str, started: Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let elapsed = started.elapsed();
    let in_time = elapsed < Duration::from_secs(5);
    let observed = if in_time { "in time" } else { "late" };
    println!(
        "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.202\",\
         \"scenario_id\":\"E2E-HTTP-04\",\"step\":\"{case}, workers: {workers}\",\
         \"commit\":\"{commit}\",\"expected_outcome\":\"{outcome}, in time\",\
         \"observed_outcome\":\"{outcome}, {observed}\",\"duration_ms\":{}}}",
        elapsed.as_millis()
    );
    assert!(
        in_time,
        "case={case} workers={workers} took {elapsed:?} (>= 5s budget)"
    );
}

#[test]
fn ordinary_connect_is_default_off_and_separate_from_extended_connect() {
    native(|owner| async move {
        for extended in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let handler = move |request: StreamingServerRequest| {
                let calls = Arc::clone(&handler_calls);
                async move {
                    if let Some(response) = survivor(&request) {
                        return response;
                    }
                    calls.fetch_add(1, Ordering::SeqCst);
                    Http2ProducedResponse::buffered(Response::new(403, "Forbidden", Vec::new()))
                }
            };
            let mut settings = config(None);
            if extended {
                settings = settings.with_extended_connect(NonZeroU64::new(100).unwrap());
            }
            exercise(
                owner.clone(),
                handler,
                settings,
                move |mut peer, _| async move {
                    let stream = peer.tunnel(TARGET, Vec::new(), false).await;
                    peer.reset(stream, ErrorCode::ProtocolError, false).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 0);
                    peer.survivor().await;
                    peer
                },
            )
            .await;
        }

        exercise(
            owner,
            |request| async move {
                survivor(&request).expect("ordinary tunnel opt-in must not enable extended CONNECT")
            },
            config(Some(100)),
            |mut peer, _| async move {
                let stream = peer
                    .open(
                        vec![
                            Header::new(":method", "CONNECT"),
                            Header::new(":protocol", "websocket"),
                            Header::new(":scheme", "http"),
                            Header::new(":authority", "proxy.example"),
                            Header::new(":path", "/socket"),
                        ],
                        false,
                    )
                    .await;
                peer.reset(stream, ErrorCode::ProtocolError, false).await;
                peer.survivor().await;
                peer
            },
        )
        .await;
    });
}

#[test]
fn malformed_destinations_host_conflicts_and_http_framing_never_reach_handler() {
    native(|owner| async move {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        exercise(
            owner,
            move |request| {
                let calls = Arc::clone(&handler_calls);
                async move {
                    if let Some(response) = survivor(&request) {
                        return response;
                    }
                    calls.fetch_add(1, Ordering::SeqCst);
                    Http2ProducedResponse::buffered(Response::new(403, "Forbidden", Vec::new()))
                }
            },
            config(Some(100)),
            move |mut peer, control| async move {
                for target in [
                    "missing-port.example",
                    "host:0",
                    "host:65536",
                    "127.1:443",
                    "0177.0.0.1:443",
                    "0x7f000001:443",
                    "user@host:443",
                    "host:443/path",
                    "[::1]",
                    "[::1%lo]:443",
                    "::1:443",
                    "-host:443",
                ] {
                    let stream = peer.tunnel(target, Vec::new(), false).await;
                    peer.reset(stream, ErrorCode::ProtocolError, false).await;
                }
                for fields in [
                    vec![Header::new("host", "other.example:443")],
                    vec![Header::new("host", TARGET), Header::new("host", TARGET)],
                    vec![Header::new("content-length", "0")],
                    vec![Header::new("te", "trailers")],
                    vec![Header::new("trailer", "x-end")],
                    vec![Header::new("transfer-encoding", "chunked")],
                ] {
                    let stream = peer.tunnel(TARGET, fields, false).await;
                    peer.reset(stream, ErrorCode::ProtocolError, false).await;
                }
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(control.in_flight.load(Ordering::SeqCst), 0);
                peer.survivor().await;
                peer
            },
        )
        .await;
    });
}

#[test]
fn validated_target_bypasses_service_host_policy_and_echoes_across_flow_windows() {
    native_with_workers(|owner, workers| async move {
        const TOTAL: usize = 4 * 65_535 + 37;
        let started = Instant::now();
        exercise(
            owner,
            |mut request| async move {
                if let Some(response) = survivor(&request) {
                    return response;
                }
                assert_eq!(request.connect_authority(), Some(TARGET));
                assert!(request.extended_connect_protocol().is_none());
                assert_eq!(request.head.uri, TARGET);
                // Application mutation cannot alter the driver's admitted tunnel.
                request.head.uri = "/application-local-name".to_owned();
                assert_eq!(request.connect_authority(), Some(TARGET));
                let mut body = request.body;
                Http2ProducedResponse::streaming(
                    Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(FRAME_BYTES).unwrap(),
                    move |cx, mut sender| async move {
                        while let Some(frame) = next_input(&mut body).await {
                            match frame.map_err(|_| HttpError::BodyChannelClosed)? {
                                BodyFrame::Data(data) => {
                                    sender.send_chunk(&cx, data.chunk()).await?
                                }
                                BodyFrame::Trailers(_) => {
                                    return Err(HttpError::TrailersNotAllowed);
                                }
                            }
                        }
                        assert_eq!(sender.total_bytes(), TOTAL as u64);
                        sender.finish(&cx)?;
                        Ok(sender)
                    },
                )
            },
            config(Some(TOTAL as u64)),
            |mut peer, control| async move {
                let stream = peer
                    .tunnel(
                        TARGET,
                        vec![Header::new("host", "DESTINATION.EXAMPLE:443")],
                        false,
                    )
                    .await;
                peer.head(stream, "200").await;
                let input = vec![b'x'; TOTAL];
                peer.data(stream, Bytes::from(input.clone()), true).await;
                peer.output(stream, &input).await;
                retired(&control.in_flight).await;
                peer.survivor().await;
                peer
            },
        )
        .await;
        row("an accepted tunnel", workers, "echo", started);
    });
}

#[test]
fn output_half_close_keeps_input_and_admission_until_request_owner_completes() {
    native(|owner| async move {
        let (started, mut starting) = oneshot::channel();
        let started = Arc::new(Mutex::new(Some(started)));
        let (drained, mut draining) = oneshot::channel();
        let drained = Arc::new(Mutex::new(Some(drained)));
        let (release, released) = oneshot::channel();
        let released = Arc::new(Mutex::new(Some(released)));
        let mut settings = config(Some(128));
        settings.connection_request_body_buffer_bytes =
            NonZeroUsize::new(2 * 65_535 + FRAME_BYTES).unwrap();
        exercise(
            owner,
            move |request| {
                let started = Arc::clone(&started);
                let drained = Arc::clone(&drained);
                let released = Arc::clone(&released);
                async move {
                    if let Some(response) = survivor(&request) {
                        return response;
                    }
                    let started = started.lock().unwrap().take().unwrap();
                    let drained = drained.lock().unwrap().take().unwrap();
                    let mut released = released.lock().unwrap().take().unwrap();
                    let mut body = request.body;
                    Http2ProducedResponse::streaming(
                        Response::new(205, "Reset Content", Vec::new()),
                        NonZeroUsize::new(1).unwrap(),
                        NonZeroUsize::new(FRAME_BYTES).unwrap(),
                        move |cx, mut sender| async move {
                            started.send_blocking(cx.clone()).unwrap();
                            sender.send_chunk(&cx, b"finished output").await?;
                            sender.finish(&cx)?;
                            let mut bytes = Vec::new();
                            while let Some(frame) = next_input(&mut body).await {
                                match frame.map_err(|_| HttpError::BodyChannelClosed)? {
                                    BodyFrame::Data(data) => bytes.extend_from_slice(data.chunk()),
                                    BodyFrame::Trailers(_) => {
                                        return Err(HttpError::TrailersNotAllowed);
                                    }
                                }
                            }
                            assert_eq!(bytes, b"late input");
                            drained.send_blocking(()).unwrap();
                            released
                                .recv(&cx)
                                .await
                                .map_err(|_| HttpError::BodyCancelled)?;
                            Ok(sender)
                        },
                    )
                }
            },
            settings,
            move |mut peer, control| async move {
                let stream = peer.tunnel(TARGET, Vec::new(), false).await;
                peer.head(stream, "205").await;
                peer.output(stream, b"finished output").await;
                let request_cx = starting.recv(&control.owner).await.unwrap();
                assert_ne!(request_cx.region_id(), control.server.region_id());
                assert!(request_cx.checkpoint().is_ok());
                assert_eq!(control.in_flight.load(Ordering::SeqCst), 1);
                peer.data(stream, Bytes::from_static(b"late input"), true)
                    .await;
                draining.recv(&control.owner).await.unwrap();
                let refused = peer.tunnel(TARGET, Vec::new(), true).await;
                peer.reset(refused, ErrorCode::RefusedStream, false).await;
                assert_eq!(control.in_flight.load(Ordering::SeqCst), 1);
                release.send_blocking(()).unwrap();
                retired(&control.in_flight).await;
                peer.survivor().await;
                peer
            },
        )
        .await;
    });
}

fn run_tunnel_refusal_case(action: &'static str) {
    let expected_code = match action {
        "input-limit" => ErrorCode::EnhanceYourCalm,
        "input-trailers" => ErrorCode::ProtocolError,
        "output-limit" | "output-trailers" => ErrorCode::Cancel,
        other => panic!("unknown refusal case: {other}"),
    };
    native_with_workers(move |owner, workers| async move {
        let started = Instant::now();
        let stream_seen = Arc::new(AtomicUsize::new(0));
        let stream_for_workflow = Arc::clone(&stream_seen);
        exercise(
            owner,
            move |request| async move {
                if let Some(response) = survivor(&request) {
                    return response;
                }
                let mut body = request.body;
                Http2ProducedResponse::streaming(
                    Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(FRAME_BYTES).unwrap(),
                    move |cx, mut sender| async move {
                        if action == "output-limit" {
                            let error = sender.send_chunk(&cx, b"ninebytes").await.unwrap_err();
                            assert!(matches!(
                                error,
                                HttpError::BodyTooLargeDetailed {
                                    actual: 9,
                                    limit: 8
                                }
                            ));
                            assert_eq!(sender.total_bytes(), 0);
                            return Err(error);
                        }
                        if action == "output-trailers" {
                            let error = sender
                                .send_trailers(&cx, HeaderMap::new())
                                .await
                                .unwrap_err();
                            assert!(matches!(error, HttpError::TrailersNotAllowed));
                            return Err(error);
                        }
                        while let Some(frame) = next_input(&mut body).await {
                            if frame.is_err() {
                                return Err(HttpError::BodyChannelClosed);
                            }
                        }
                        panic!("over-limit or trailer-bearing tunnel input cannot end cleanly")
                    },
                )
            },
            config(Some(8)),
            move |mut peer, control| async move {
                let stream = peer.tunnel(TARGET, Vec::new(), false).await;
                stream_for_workflow.store(stream as usize, Ordering::SeqCst);
                if action == "input-limit" {
                    peer.head(stream, "200").await;
                    peer.data(stream, Bytes::from_static(b"ninebytes"), true)
                        .await;
                    peer.reset(stream, expected_code, false).await;
                } else if action == "input-trailers" {
                    peer.head(stream, "200").await;
                    peer.connection
                        .send_headers(stream, vec![Header::new("x-end", "true")], true)
                        .unwrap();
                    peer.flush().await;
                    peer.reset(stream, expected_code, false).await;
                } else {
                    peer.reset(stream, expected_code, true).await;
                }
                eprintln!(
                    "bi2462.202 step=reset_seen case={action} workers={workers} stream={stream} reset={expected_code:?} in_flight={} elapsed_ms={}",
                    control.in_flight.load(Ordering::SeqCst),
                    started.elapsed().as_millis()
                );
                retired(&control.in_flight).await;
                eprintln!(
                    "bi2462.202 step=in_flight_zero case={action} workers={workers} stream={stream} reset={expected_code:?} in_flight={} elapsed_ms={}",
                    control.in_flight.load(Ordering::SeqCst),
                    started.elapsed().as_millis()
                );
                peer.survivor().await;
                eprintln!(
                    "bi2462.202 step=survivor_answered case={action} workers={workers} stream={stream} reset={expected_code:?} in_flight={} elapsed_ms={}",
                    control.in_flight.load(Ordering::SeqCst),
                    started.elapsed().as_millis()
                );
                peer
            },
        )
        .await;
        let elapsed = started.elapsed();
        eprintln!(
            "bi2462.202 step=drain_finished case={action} workers={workers} stream={} reset={expected_code:?} in_flight=0 elapsed_ms={}",
            stream_seen.load(Ordering::SeqCst),
            elapsed.as_millis()
        );
        row(action, workers, &format!("{expected_code:?}"), started);
    });
}

#[test]
fn tunnel_refusal_input_limit_is_enforced() {
    run_tunnel_refusal_case("input-limit");
}

#[test]
fn tunnel_refusal_input_trailers_is_enforced() {
    run_tunnel_refusal_case("input-trailers");
}

#[test]
fn tunnel_refusal_output_limit_is_enforced() {
    run_tunnel_refusal_case("output-limit");
}

#[test]
fn tunnel_refusal_output_trailers_is_enforced() {
    run_tunnel_refusal_case("output-trailers");
}

#[test]
fn extended_connect_input_limit_refusal_retires_owner() {
    native_with_workers(|owner, workers| async move {
        let started = Instant::now();
        let settings = config(None).with_extended_connect(NonZeroU64::new(8).unwrap());
        let stream_seen = Arc::new(AtomicUsize::new(0));
        let stream_for_workflow = Arc::clone(&stream_seen);
        exercise(
            owner,
            move |request| async move {
                if let Some(response) = survivor(&request) {
                    return response;
                }
                assert_eq!(request.extended_connect_protocol(), Some("websocket"));
                let mut body = request.body;
                Http2ProducedResponse::streaming(
                    Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(FRAME_BYTES).unwrap(),
                    move |_cx, _sender| async move {
                        while let Some(frame) = next_input(&mut body).await {
                            if frame.is_err() {
                                return Err(HttpError::BodyChannelClosed);
                            }
                        }
                        panic!("over-limit extended CONNECT tunnel input cannot end cleanly")
                    },
                )
            },
            settings,
            move |mut peer, control| async move {
                let stream = peer
                    .open(
                        vec![
                            Header::new(":method", "CONNECT"),
                            Header::new(":protocol", "websocket"),
                            Header::new(":scheme", "http"),
                            Header::new(":authority", "proxy.example"),
                            Header::new(":path", "/ws"),
                        ],
                        false,
                    )
                    .await;
                stream_for_workflow.store(stream as usize, Ordering::SeqCst);
                peer.head(stream, "200").await;
                peer.data(stream, Bytes::from_static(b"ninebytes"), true)
                    .await;
                peer.reset(stream, ErrorCode::EnhanceYourCalm, false).await;
                eprintln!(
                    "bi2462.202 step=reset_seen case=extended-input-limit workers={workers} stream={stream} reset=EnhanceYourCalm in_flight={} elapsed_ms={}",
                    control.in_flight.load(Ordering::SeqCst),
                    started.elapsed().as_millis()
                );
                retired(&control.in_flight).await;
                eprintln!(
                    "bi2462.202 step=in_flight_zero case=extended-input-limit workers={workers} stream={stream} reset=EnhanceYourCalm in_flight={} elapsed_ms={}",
                    control.in_flight.load(Ordering::SeqCst),
                    started.elapsed().as_millis()
                );
                peer.survivor().await;
                peer
            },
        )
        .await;
        let elapsed = started.elapsed();
        eprintln!(
            "bi2462.202 step=drain_finished case=extended-input-limit workers={workers} stream={} reset=EnhanceYourCalm in_flight=0 elapsed_ms={}",
            stream_seen.load(Ordering::SeqCst),
            elapsed.as_millis()
        );
        row("extended-input-limit", workers, "EnhanceYourCalm", started);
    });
}

#[test]
fn buffered_refusals_finish_without_input_eof_but_cannot_accept_tunnels() {
    native(|owner| async move {
        for (policy, status) in [(false, 200), (true, 200), (false, 403)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let mut settings = config(Some(100));
            if policy {
                settings = settings.with_request_body_policy(|head| {
                    if head.method == Method::Connect {
                        Err(Response::new(200, "OK", b"unowned tunnel".to_vec()))
                    } else {
                        Ok(None)
                    }
                });
            }
            exercise(
                owner.clone(),
                move |request| {
                    let calls = Arc::clone(&handler_calls);
                    async move {
                        if let Some(response) = survivor(&request) {
                            return response;
                        }
                        calls.fetch_add(1, Ordering::SeqCst);
                        Http2ProducedResponse::buffered(Response::new(
                            status,
                            "Response",
                            b"buffered decision".to_vec(),
                        ))
                    }
                },
                settings,
                move |mut peer, control| async move {
                    // A real tunnel opener waits for acceptance with input open.
                    // Refusal cannot wait for that peer to send its input EOF.
                    let stream = peer.tunnel(TARGET, Vec::new(), false).await;
                    peer.buffered(stream, if status == 403 { "403" } else { "500" })
                        .await;
                    peer.reset(stream, ErrorCode::NoError, false).await;
                    retired(&control.in_flight).await;
                    assert_eq!(calls.load(Ordering::SeqCst), usize::from(!policy));
                    peer.survivor().await;
                    peer
                },
            )
            .await;
        }
    });
}

struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn reset_explicit_cancellation_and_service_shutdown_retire_tunnel_owners() {
    native(|owner| async move {
        for cause in [0, 1, 2] {
            let (started, mut starting) = oneshot::channel();
            let started = Arc::new(Mutex::new(Some(started)));
            let dropped = Arc::new(AtomicBool::new(false));
            let handler_dropped = Arc::clone(&dropped);
            exercise(
                owner.clone(),
                move |request| {
                    let started = Arc::clone(&started);
                    let dropped = Arc::clone(&handler_dropped);
                    async move {
                        if let Some(response) = survivor(&request) {
                            return response;
                        }
                        let started = started.lock().unwrap().take().unwrap();
                        let mut body = request.body;
                        Http2ProducedResponse::streaming(
                            Response::new(200, "OK", Vec::new()),
                            NonZeroUsize::new(1).unwrap(),
                            NonZeroUsize::new(FRAME_BYTES).unwrap(),
                            move |cx, _sender| async move {
                                let _dropped = Dropped(dropped);
                                started.send_blocking(cx.clone()).unwrap();
                                while let Some(frame) = next_input(&mut body).await {
                                    if frame.is_err() {
                                        return Err(HttpError::BodyCancelled);
                                    }
                                }
                                Err(HttpError::BodyChannelClosed)
                            },
                        )
                    }
                },
                config(Some(100)),
                move |mut peer, control| async move {
                    let stream = peer.tunnel(TARGET, Vec::new(), false).await;
                    peer.head(stream, "200").await;
                    let request_cx = starting.recv(&control.owner).await.unwrap();
                    assert_ne!(request_cx.region_id(), control.server.region_id());
                    assert_eq!(control.in_flight.load(Ordering::SeqCst), 1);
                    match cause {
                        0 => {
                            peer.connection.reset_stream(stream, ErrorCode::Cancel);
                            peer.flush().await;
                        }
                        1 => request_cx
                            .cancel_with(CancelKind::User, Some("explicit tunnel cancellation")),
                        _ => control
                            .server
                            .cancel_with(CancelKind::User, Some("stop tunnel service")),
                    }
                    if cause != 2 {
                        if cause == 1 {
                            peer.reset(stream, ErrorCode::Cancel, false).await;
                        }
                        retired(&control.in_flight).await;
                        assert!(request_cx.checkpoint().is_err());
                        peer.survivor().await;
                    }
                    peer
                },
            )
            .await;
            assert!(dropped.load(Ordering::SeqCst));
        }
    });
}
