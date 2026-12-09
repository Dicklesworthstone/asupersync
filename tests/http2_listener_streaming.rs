//! Native HTTP/2 request streaming through the production listener and Router.
//!
//! The client uses the public HTTP/2 connection state machine over real TCP.
//! Parked-body signals and received sibling responses establish the state
//! before END_STREAM, cancellation, and capacity-release operations.

#![cfg(all(not(target_arch = "wasm32"), feature = "http2-streaming"))]

use std::future::{Future, poll_fn};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use asupersync::bytes::{Buf, Bytes};
use asupersync::channel::{mpsc, oneshot};
use asupersync::codec::Framed;
use asupersync::cx::Cx;
use asupersync::http::body::{Body, Frame as BodyFrame, HeaderMap, HeaderName, HeaderValue};
use asupersync::http::h1::codec::HttpError;
use asupersync::http::h1::server::HostPolicy;
use asupersync::http::h1::stream::{IncomingBodyError, StreamingServerRequest};
use asupersync::http::h1::types::Response as H1Response;
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use asupersync::http::h2::listener::{
    Http2Listener, Http2ProducedResponse, Http2StreamingListenerConfig,
};
use asupersync::http::h2::{
    Connection, ConnectionState, ErrorCode, Frame, FrameCodec, Header, Settings,
};
use asupersync::io::AsyncWriteExt;
use asupersync::net::TcpStream;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::stream::StreamExt;
use asupersync::types::CancelKind;
use asupersync::web::{
    AsyncCxFnHandler1, FnHandler, RequestBodyPolicy, Response, Router, StatusCode,
    StreamingRawBody, get, post,
};
use futures_lite::future::zip;

const INITIAL_WINDOW: usize = 65_535;

#[path = "http2_listener_streaming/obligation_tests.rs"]
mod obligation_tests;
#[path = "http2_listener_streaming/router_produced_tests.rs"]
mod router_produced_tests;
#[path = "http2_listener_streaming/router_connect_tests.rs"]
mod router_connect_tests;

fn run(workers: usize, future: impl Future<Output = ()> + 'static) {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    };
    let runtime = builder
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    runtime.block_on(async move {
        let cx = Cx::current().expect("native root context");
        asupersync::time::timeout(cx.now(), Duration::from_secs(30), future)
            .await
            .expect("HTTP/2 streaming workflow watchdog");
    });

    // The block_on root must finish before quiescence can be observed. These
    // waits are cleanup bounds, never witnesses for a concurrency assertion.
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "native tasks must retire: {:?}",
            runtime
                .task_inspector(Default::default())
                .list_active_tasks(),
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert_eq!(runtime.draining_region_count(), 0);
}

fn config() -> Http2StreamingListenerConfig {
    let mut config = Http2StreamingListenerConfig::default();
    config.listener = config
        .listener
        .host_policy(HostPolicy::allow_list(vec!["localhost".to_owned()]))
        .drain_timeout(Duration::from_secs(2))
        .hard_drain_timeout(Duration::from_secs(5))
        .max_body_size(4 * INITIAL_WINDOW);
    config.request_body_buffer_bytes = NonZeroUsize::new(INITIAL_WINDOW).unwrap();
    config
}

struct Client {
    wire: Framed<TcpStream, FrameCodec>,
    connection: Connection,
}

impl Client {
    async fn connect(address: std::net::SocketAddr, settings: Settings) -> Self {
        let mut tcp = TcpStream::connect(address).await.expect("connect real TCP");
        tcp.write_all(CLIENT_PREFACE).await.expect("write preface");
        let mut client = Self {
            wire: Framed::new(tcp, FrameCodec::new()),
            connection: Connection::client(settings),
        };
        client.connection.queue_initial_settings();
        client.flush().await;
        while client.connection.state() == ConnectionState::Handshaking {
            assert!(client.receive().await.0.is_none());
        }
        client
    }

    async fn flush(&mut self) {
        while let Some(frame) = self.connection.next_frame() {
            poll_fn(|cx| self.wire.poll_ready(cx)).await.unwrap();
            self.wire.start_send(frame).unwrap();
        }
        poll_fn(|cx| self.wire.poll_flush(cx)).await.unwrap();
    }

    async fn receive(&mut self) -> (Option<ReceivedFrame>, Option<(u32, u32)>) {
        let frame = self
            .wire
            .next()
            .await
            .expect("server TCP stayed open")
            .unwrap();
        let capacity = match &frame {
            Frame::WindowUpdate(update) => Some((update.stream_id, update.increment)),
            _ => None,
        };
        let received = self
            .connection
            .process_frame(frame)
            .expect("valid server frame");
        self.flush().await;
        (received, capacity)
    }

    async fn open(&mut self, method: &str, path: &str, length: Option<usize>, end: bool) -> u32 {
        let mut headers = vec![
            Header::new(":method", method),
            Header::new(":scheme", "http"),
            Header::new(":path", path),
            Header::new(":authority", "localhost"),
        ];
        if let Some(length) = length {
            headers.push(Header::new("content-length", length.to_string()));
        }
        let stream = self.connection.open_stream(headers, end).unwrap();
        self.flush().await;
        stream
    }

    async fn data(&mut self, stream: u32, data: impl Into<Bytes>, end: bool) {
        self.connection.send_data(stream, data.into(), end).unwrap();
        self.flush().await;
    }

    async fn response(&mut self, stream: u32, status: &str, expected_body: &[u8]) {
        let mut body = Vec::new();
        let mut headers_seen = false;
        loop {
            match self.receive().await.0 {
                Some(ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(!headers_seen, "unexpected trailing response HEADERS");
                    assert_eq!(
                        headers
                            .iter()
                            .find(|header| header.name == ":status")
                            .map(|header| header.value.as_str()),
                        Some(status),
                    );
                    headers_seen = true;
                    if end_stream {
                        break;
                    }
                }
                Some(ReceivedFrame::Data {
                    stream_id,
                    data,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(headers_seen);
                    body.extend_from_slice(&data);
                    if end_stream {
                        break;
                    }
                }
                None => {}
                event => panic!("unexpected response event: {event:?}"),
            }
        }
        assert!(headers_seen);
        assert_eq!(body, expected_body);
    }

    async fn reset(&mut self, stream: u32, expected: ErrorCode) {
        loop {
            match self.receive().await.0 {
                Some(ReceivedFrame::Reset {
                    stream_id,
                    error_code,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert_eq!(error_code, expected);
                    return;
                }
                None => {}
                event => panic!("failed request must reset, not return success: {event:?}"),
            }
        }
    }

    async fn survivor(&mut self) {
        let sibling = self.open("GET", "/survivor", None, true).await;
        self.response(sibling, "200", b"survived").await;
    }
}

async fn exercise<F, Fut>(router: Router, workflow: F)
where
    F: FnOnce(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = Client>,
{
    exercise_with_config(router, config(), workflow).await;
}

async fn exercise_with_config<F, Fut>(
    router: Router,
    config: Http2StreamingListenerConfig,
    workflow: F,
) where
    F: FnOnce(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = Client>,
{
    exercise_with_client_settings(router, config, Settings::client(), workflow).await;
}

async fn exercise_with_client_settings<F, Fut>(
    router: Router,
    config: Http2StreamingListenerConfig,
    client_settings: Settings,
    workflow: F,
) where
    F: FnOnce(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = Client>,
{
    let runtime = Runtime::current_handle().expect("native runtime handle");
    let (handler, config) = router
        .without_default_trace()
        .into_http2_streaming_parts(config);
    let listener = Http2Listener::bind_streaming_with_config("127.0.0.1:0", handler, config)
        .await
        .expect("bind production streaming listener");
    let address = listener.local_addr().unwrap();
    let manager = listener.connection_manager().clone();
    let in_flight = listener.in_flight_requests();
    let client_in_flight = Arc::clone(&in_flight);
    let serving = listener.run_streaming(&runtime);
    let client = async {
        let client = Client::connect(address, client_settings).await;
        let client = workflow(client, client_in_flight).await;
        drop(client);
        assert!(manager.begin_drain(Duration::from_secs(2)));
    };
    let (stats, ()) = zip(serving, client).await;
    let report = stats
        .unwrap()
        .drain_report
        .expect("request-aware drain report");
    assert!(report.reached_quiescence, "{report}");
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(manager.active_count(), 0);
}

async fn exercise_produced<H, HFut, F, Fut>(handler: H, client_settings: Settings, workflow: F)
where
    H: Fn(StreamingServerRequest) -> HFut + Send + Sync + 'static,
    HFut: Future<Output = Http2ProducedResponse> + Send + 'static,
    F: FnOnce(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = Client>,
{
    exercise_produced_with_config(handler, config(), client_settings, workflow).await;
}

async fn exercise_produced_with_config<H, HFut, F, Fut>(
    handler: H,
    config: Http2StreamingListenerConfig,
    client_settings: Settings,
    workflow: F,
) where
    H: Fn(StreamingServerRequest) -> HFut + Send + Sync + 'static,
    HFut: Future<Output = Http2ProducedResponse> + Send + 'static,
    F: FnOnce(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = Client>,
{
    let runtime = Runtime::current_handle().expect("native runtime handle");
    let listener =
        Http2Listener::bind_streaming_produced_with_config("127.0.0.1:0", handler, config)
            .await
            .expect("bind live-input produced-response listener");
    let address = listener.local_addr().unwrap();
    let manager = listener.connection_manager().clone();
    let in_flight = listener.in_flight_requests();
    let client_in_flight = Arc::clone(&in_flight);
    let serving = listener.run_streaming_produced(&runtime);
    let client = async {
        let client = Client::connect(address, client_settings).await;
        drop(workflow(client, client_in_flight).await);
        assert!(manager.begin_drain(Duration::from_secs(2)));
    };
    let (stats, ()) = zip(serving, client).await;
    let report = stats.unwrap().drain_report.expect("request drain report");
    assert!(report.reached_quiescence, "{report}");
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(manager.active_count(), 0);
}

fn with_survivor(router: Router) -> Router {
    router.route(
        "/survivor",
        get(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
    )
}

async fn next_after_pending(
    body: &mut StreamingRawBody,
    request_cx: &Cx,
    parked: oneshot::Sender<Cx>,
) -> Option<Result<BodyFrame<<StreamingRawBody as Body>::Data>, IncomingBodyError>> {
    let mut parked = Some(parked);
    let frame = poll_fn(|cx| {
        let poll = Pin::new(&mut *body).poll_frame(cx);
        if poll.is_pending() {
            assert!(!body.is_end_stream());
            if let Some(signal) = parked.take() {
                signal.send(request_cx, request_cx.clone()).unwrap();
            }
        }
        poll
    })
    .await;
    assert!(
        parked.is_none(),
        "operation must observe a parked live body"
    );
    frame
}

async fn collect(body: &mut StreamingRawBody) -> Result<Vec<u8>, IncomingBodyError> {
    let mut data = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
        match frame? {
            BodyFrame::Data(bytes) => data.extend_from_slice(bytes.chunk()),
            BodyFrame::Trailers(_) => panic!("unexpected trailers"),
        }
    }
    Ok(data)
}

async fn wait_region_closed(request_cx: &Cx) {
    let diagnostics = Runtime::current_handle().unwrap().diagnostics().unwrap();
    poll_fn(|cx| {
        if diagnostics
            .explain_region_open(request_cx.region_id())
            .region_state
            .is_none()
        {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

async fn wait_requests_drained(in_flight: &AtomicUsize) {
    poll_fn(|cx| {
        if in_flight.load(Ordering::SeqCst) == 0 {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

#[test]
fn h2_live_produced_echoes_before_upload_eof_in_the_same_request_region() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (entered_tx, mut entered_rx) = oneshot::channel();
            let entered = Arc::new(Mutex::new(Some(entered_tx)));
            let handler = move |request: StreamingServerRequest| {
                let entered = Arc::clone(&entered);
                async move {
                    if request.head.uri == "/survivor" {
                        return Http2ProducedResponse::buffered(H1Response::new(
                            200,
                            "OK",
                            b"survived".to_vec(),
                        ));
                    }
                    let handler_cx = Cx::current().unwrap();
                    entered
                        .lock()
                        .unwrap()
                        .take()
                        .unwrap()
                        .send_blocking(handler_cx.clone())
                        .unwrap();
                    Http2ProducedResponse::streaming(
                        H1Response::new(200, "OK", Vec::new()),
                        NonZeroUsize::new(1).unwrap(),
                        NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                        move |producer_cx, mut sender| async move {
                            assert_eq!(producer_cx.region_id(), handler_cx.region_id());
                            assert_eq!(producer_cx.task_id(), handler_cx.task_id());
                            assert_eq!(Cx::current().unwrap().task_id(), handler_cx.task_id());
                            let mut body = request.body;
                            while let Some(frame) =
                                poll_fn(|poll_cx| Pin::new(&mut body).poll_frame(poll_cx)).await
                            {
                                match frame.unwrap() {
                                    BodyFrame::Data(data) => {
                                        sender.send_chunk(&producer_cx, data.chunk()).await?;
                                    }
                                    BodyFrame::Trailers(_) => panic!("unexpected request trailers"),
                                }
                            }
                            sender.finish(&producer_cx)?;
                            Ok(sender)
                        },
                    )
                }
            };
            exercise_produced(
                handler,
                Settings::client(),
                move |mut client, in_flight| async move {
                    let stream = client.open("POST", "/duplex", Some(11), false).await;
                    let request_cx = entered_rx.recv(&cx).await.unwrap();
                    assert_ne!(request_cx.region_id(), cx.region_id());
                    let runtime = Runtime::current_handle().unwrap();
                    let credit = obligation_tests::pending_credit(&runtime, &request_cx).await;
                    client
                        .data(stream, Bytes::from_static(b"prefix-"), false)
                        .await;
                    let mut head_seen = false;
                    let mut prefix = Vec::new();
                    while prefix.len() < 7 {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Headers {
                                stream_id,
                                headers,
                                end_stream,
                            }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!head_seen && !end_stream);
                                assert!(headers.iter().any(|header| {
                                    header.name == ":status" && header.value == "200"
                                }));
                                head_seen = true;
                            }
                            Some(ReceivedFrame::Data {
                                stream_id,
                                data,
                                end_stream,
                            }) => {
                                assert_eq!(stream_id, stream);
                                assert!(head_seen && !end_stream);
                                prefix.extend_from_slice(&data);
                            }
                            None => {}
                            event => panic!("response must progress before upload EOF: {event:?}"),
                        }
                    }
                    assert_eq!(prefix, b"prefix-");
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                    assert!(!request_cx.is_cancel_requested());
                    client.data(stream, Bytes::from_static(b"tail"), true).await;
                    let mut tail = Vec::new();
                    loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Data {
                                stream_id,
                                data,
                                end_stream,
                            }) => {
                                assert_eq!(stream_id, stream);
                                tail.extend_from_slice(&data);
                                if end_stream {
                                    break;
                                }
                            }
                            None => {}
                            event => panic!("duplex response must finish cleanly: {event:?}"),
                        }
                    }
                    assert_eq!(tail, b"tail");
                    wait_region_closed(&request_cx).await;
                    assert_eq!(
                        obligation_tests::assert_retired(&runtime, &request_cx, None).await,
                        credit,
                    );
                    wait_requests_drained(&in_flight).await;
                    client.survivor().await;
                    client
                },
            )
            .await;
        });
    }
}

/// The opt-in stream idle timeout bounds a stalled request upload. A produced
/// response that keeps streaming after its request ended (END_STREAM on
/// HEADERS), or after the handler dropped the unread body, must complete
/// instead of being reset with CANCEL (br-asupersync-yw6j42).
#[test]
fn h2_live_produced_response_outlives_stream_idle_timeout_after_request_input_ends() {
    const IDLE: Duration = Duration::from_millis(300);
    for workers in [1, 2] {
        for drop_unread_body in [false, true] {
            run(workers, async move {
                let handler = move |request: StreamingServerRequest| async move {
                    if request.head.uri == "/survivor" {
                        return Http2ProducedResponse::buffered(H1Response::new(
                            200,
                            "OK",
                            b"survived".to_vec(),
                        ));
                    }
                    // Either keep the (already ended) body for the whole
                    // response, or abandon an unfinished upload up front.
                    let body = (!drop_unread_body).then_some(request.body);
                    Http2ProducedResponse::streaming(
                        H1Response::new(200, "OK", Vec::new()),
                        NonZeroUsize::new(1).unwrap(),
                        NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                        move |producer_cx, mut sender| async move {
                            let _body = body;
                            sender.send_chunk(&producer_cx, b"first").await?;
                            asupersync::time::sleep(producer_cx.now(), IDLE * 3).await;
                            sender.send_chunk(&producer_cx, b"-second").await?;
                            sender.finish(&producer_cx)?;
                            Ok(sender)
                        },
                    )
                };
                let mut config = config();
                config.listener = config.listener.stream_idle_timeout(Some(IDLE));
                exercise_produced_with_config(
                    handler,
                    config,
                    Settings::client(),
                    move |mut client, in_flight| async move {
                        let started = Instant::now();
                        let stream = if drop_unread_body {
                            client.open("POST", "/slow", None, false).await
                        } else {
                            client.open("GET", "/slow", None, true).await
                        };
                        client.response(stream, "200", b"first-second").await;
                        let elapsed = started.elapsed();
                        if drop_unread_body {
                            // The abandoned upload is stopped only after the
                            // complete response, with NO_ERROR.
                            client.reset(stream, ErrorCode::NoError).await;
                        }
                        eprintln!(
                            "{{\"bead\":\"asupersync-yw6j42\",\"workers\":{workers},\"drop_unread_body\":{drop_unread_body},\"idle_ms\":{},\"response_ms\":{}}}",
                            IDLE.as_millis(),
                            elapsed.as_millis()
                        );
                        assert!(
                            elapsed >= IDLE * 2,
                            "the response must have outlived the idle timeout: {elapsed:?}"
                        );
                        wait_requests_drained(&in_flight).await;
                        client.survivor().await;
                        client
                    },
                )
                .await;
            });
        }
    }
}

/// The per-stream idle timeout bounds a STALLED upload. A client that has
/// spent its whole stream window cannot send: while the handler has not read
/// the body, the server holds the upload, and the timeout must not fail the
/// request. Once the handler reads and credit returns, the upload finishes.
#[test]
fn h2_stream_idle_timeout_waits_while_the_handler_holds_the_upload_credit() {
    const IDLE: Duration = Duration::from_millis(300);
    for workers in [1, 2] {
        run(workers, async move {
            let handler = move |request: StreamingServerRequest| async move {
                if request.head.uri == "/survivor" {
                    return Http2ProducedResponse::buffered(H1Response::new(
                        200,
                        "OK",
                        b"survived".to_vec(),
                    ));
                }
                // Leave the whole stream window unread for several idle periods.
                let cx = Cx::current().expect("handler context");
                asupersync::time::sleep(cx.now(), IDLE * 3).await;
                let mut body = request.body;
                let mut received = 0_usize;
                while let Some(frame) =
                    poll_fn(|poll_cx| Pin::new(&mut body).poll_frame(poll_cx)).await
                {
                    match frame.expect("the held upload is not cut off") {
                        BodyFrame::Data(data) => received += data.remaining(),
                        BodyFrame::Trailers(_) => panic!("unexpected request trailers"),
                    }
                }
                Http2ProducedResponse::buffered(H1Response::new(
                    200,
                    "OK",
                    received.to_string().into_bytes(),
                ))
            };
            let mut config = config();
            config.listener = config.listener.stream_idle_timeout(Some(IDLE));
            exercise_produced_with_config(
                handler,
                config,
                Settings::client(),
                move |mut client, in_flight| async move {
                    let started = Instant::now();
                    let stream = client
                        .open("POST", "/upload", Some(INITIAL_WINDOW + 3), false)
                        .await;
                    client
                        .data(stream, Bytes::from(vec![7_u8; INITIAL_WINDOW]), false)
                        .await;
                    // Queued until the handler reads and credit returns.
                    client.data(stream, Bytes::from_static(b"end"), true).await;
                    let expected = (INITIAL_WINDOW + 3).to_string();
                    client.response(stream, "200", expected.as_bytes()).await;
                    let elapsed = started.elapsed();
                    eprintln!(
                        "{{\"scenario\":\"held-upload-credit\",\"workers\":{workers},\"idle_ms\":{},\"response_ms\":{}}}",
                        IDLE.as_millis(),
                        elapsed.as_millis()
                    );
                    assert!(
                        elapsed >= IDLE * 2,
                        "the upload must have been held past the idle timeout: {elapsed:?}"
                    );
                    wait_requests_drained(&in_flight).await;
                    client.survivor().await;
                    client
                },
            )
            .await;
        });
    }
}

/// A producer that fails while its request upload is unfinished resets the
/// stream exactly once. The early-stop NO_ERROR reset for an unfinished upload
/// must not follow the failure's reset (br-asupersync-jz8jfr).
#[test]
fn h2_live_produced_failure_during_unfinished_upload_resets_the_stream_once() {
    for workers in [1, 2] {
        run(workers, async move {
            let handler = |request: StreamingServerRequest| async move {
                if request.head.uri == "/survivor" {
                    return Http2ProducedResponse::buffered(H1Response::new(
                        200,
                        "OK",
                        b"survived".to_vec(),
                    ));
                }
                let body = request.body;
                Http2ProducedResponse::streaming(
                    H1Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                    move |producer_cx, mut sender| async move {
                        let _body = body;
                        sender.send_chunk(&producer_cx, b"partial").await?;
                        Err(HttpError::Io(std::io::Error::other(
                            "producer failed after response HEADERS",
                        )))
                    },
                )
            };
            exercise_produced(
                handler,
                Settings::client(),
                move |mut client, in_flight| async move {
                    let stream = client.open("POST", "/fail", None, false).await;
                    client
                        .data(stream, Bytes::from_static(b"unfinished"), false)
                        .await;
                    let reset = loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Reset {
                                stream_id,
                                error_code,
                            }) => {
                                assert_eq!(stream_id, stream);
                                break error_code;
                            }
                            Some(
                                ReceivedFrame::Headers { stream_id, .. }
                                | ReceivedFrame::Data { stream_id, .. },
                            ) => assert_eq!(stream_id, stream),
                            None => {}
                            event => panic!("failed producer must reset: {event:?}"),
                        }
                    };
                    eprintln!(
                        "{{\"bead\":\"asupersync-jz8jfr\",\"workers\":{workers},\"first_reset\":\"{reset:?}\"}}"
                    );
                    assert!(
                        matches!(reset, ErrorCode::InternalError | ErrorCode::Cancel),
                        "a failed producer is not a clean early stop: {reset:?}"
                    );
                    wait_requests_drained(&in_flight).await;
                    // A second RST_STREAM for the failed stream surfaces here as
                    // an unexpected event before the sibling's response.
                    client.survivor().await;
                    client
                },
            )
            .await;
        });
    }
}

/// Cancelling the request Cx, as a gRPC deadline or service cancel does,
/// stops request input but not the stream. A producer that then commits its
/// terminal trailers under a mask still ends the stream with them, whether
/// its own body read observed the cancellation or the listener was still
/// delivering upload input when it arrived. Before, the input side reset the
/// stream with CANCEL and the committed trailers were discarded.
#[test]
fn h2_live_produced_trailers_after_request_cancellation_still_end_the_stream() {
    for workers in [1, 2] {
        for read_after_cancel in [true, false] {
            produced_trailers_after_cancellation_case(workers, read_after_cancel);
        }
    }
}

fn produced_trailers_after_cancellation_case(workers: usize, read_after_cancel: bool) {
    run(workers, async move {
        let cx = Cx::current().unwrap();
        let (sent_tx, sent_rx) = oneshot::channel::<()>();
        let sent = Arc::new(Mutex::new(Some(sent_rx)));
        let handler = move |request: StreamingServerRequest| {
            let sent = Arc::clone(&sent);
            async move {
                if request.head.uri == "/survivor" {
                    return Http2ProducedResponse::buffered(H1Response::new(
                        200,
                        "OK",
                        b"survived".to_vec(),
                    ));
                }
                let mut input_sent = sent.lock().unwrap().take().unwrap();
                Http2ProducedResponse::streaming(
                    H1Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                    move |producer_cx, mut sender| async move {
                        let mut body = request.body;
                        input_sent.recv(&producer_cx).await.unwrap();
                        if read_after_cancel {
                            let first =
                                poll_fn(|poll_cx| Pin::new(&mut body).poll_frame(poll_cx)).await;
                            assert!(matches!(first, Some(Ok(BodyFrame::Data(_)))), "{first:?}");
                        }
                        producer_cx.cancel_with(CancelKind::Timeout, Some("request deadline"));
                        if read_after_cancel {
                            let read =
                                poll_fn(|poll_cx| Pin::new(&mut body).poll_frame(poll_cx)).await;
                            assert!(
                                matches!(
                                    read,
                                    Some(Err(IncomingBodyError::Cancelled {
                                        kind: CancelKind::Timeout
                                    }))
                                ),
                                "{read:?}"
                            );
                        }
                        let mut trailers = HeaderMap::new();
                        trailers.insert(
                            HeaderName::from_static("grpc-status"),
                            HeaderValue::from_static("4"),
                        );
                        {
                            let mut commit =
                                std::pin::pin!(sender.send_trailers(&producer_cx, trailers));
                            poll_fn(|poll_cx| producer_cx.masked(|| commit.as_mut().poll(poll_cx)))
                                .await?;
                        }
                        drop(body);
                        Ok(sender)
                    },
                )
            }
        };
        exercise_produced(handler, Settings::client(), move |mut client, in_flight| async move {
            let stream = client.open("POST", "/deadline", None, false).await;
            if read_after_cancel {
                client.data(stream, Bytes::from_static(b"message"), false).await;
            } else {
                // The window's worth of DATA fills the unread body queue, so
                // the request trailers are still in the listener when the
                // cancellation arrives.
                client.data(stream, vec![0_u8; INITIAL_WINDOW], false).await;
                client
                    .connection
                    .send_headers(stream, vec![Header::new("x-upload-sum", "0")], true)
                    .unwrap();
                client.flush().await;
            }
            sent_tx.send(&cx, ()).unwrap();
            let mut head_seen = false;
            loop {
                match client.receive().await.0 {
                    Some(ReceivedFrame::Headers {
                        stream_id,
                        headers,
                        end_stream,
                    }) => {
                        assert_eq!(stream_id, stream);
                        let field = |name: &str| {
                            headers
                                .iter()
                                .find(|header| header.name == name)
                                .map(|header| header.value.clone())
                        };
                        if !head_seen {
                            assert!(!end_stream);
                            assert_eq!(field(":status").as_deref(), Some("200"));
                            head_seen = true;
                            continue;
                        }
                        assert!(end_stream, "the trailers end the stream");
                        assert_eq!(field("grpc-status").as_deref(), Some("4"));
                        break;
                    }
                    None => {}
                    event => panic!("the committed trailers must end the stream: {event:?}"),
                }
            }
            eprintln!(
                "{{\"scenario\":\"produced_trailers_after_request_cancellation\",\"workers\":{workers},\"read_after_cancel\":{read_after_cancel},\"trailers\":\"grpc-status: 4\"}}"
            );
            // The unfinished upload is stopped with NO_ERROR once the
            // response has flushed. Nothing else may follow on the stream.
            let survivor = client.open("GET", "/survivor", None, true).await;
            let mut body = Vec::new();
            loop {
                match client.receive().await.0 {
                    Some(ReceivedFrame::Reset {
                        stream_id,
                        error_code,
                    }) if stream_id == stream => {
                        assert_eq!(error_code, ErrorCode::NoError);
                    }
                    Some(ReceivedFrame::Headers { stream_id, .. }) => {
                        assert_eq!(stream_id, survivor);
                    }
                    Some(ReceivedFrame::Data {
                        stream_id,
                        data,
                        end_stream,
                    }) => {
                        assert_eq!(stream_id, survivor);
                        body.extend_from_slice(&data);
                        if end_stream {
                            break;
                        }
                    }
                    None => {}
                    event => panic!("only the survivor's response may follow: {event:?}"),
                }
            }
            assert_eq!(body, b"survived");
            wait_requests_drained(&in_flight).await;
            client
        })
        .await;
    });
}

#[test]
fn h2_live_produced_waits_for_descendant_drain_and_flush_before_unread_input_reset() {
    for workers in [1, 2] {
        for blocked_response in [false, true] {
            live_produced_descendant_drain_case(workers, blocked_response);
        }
    }
}

fn live_produced_descendant_drain_case(workers: usize, blocked_response: bool) {
    run(workers, async move {
        const RESPONSE: &[u8] = b"produced response survived owned close";
        let cx = Cx::current().unwrap();
        let (cleanup_tx, mut cleanup_rx) = oneshot::channel();
        let cleanup = Arc::new(Mutex::new(Some(cleanup_tx)));
        let (release_tx, release_rx) = oneshot::channel();
        let release = Arc::new(Mutex::new(Some(release_rx)));
        let retired = Arc::new(AtomicUsize::new(0));
        let handler_retired = Arc::clone(&retired);
        let cleanup_wait_cx = cx.clone();
        let handler = move |request: StreamingServerRequest| {
            let cleanup = Arc::clone(&cleanup);
            let release = Arc::clone(&release);
            let retired = Arc::clone(&handler_retired);
            let cleanup_wait_cx = cleanup_wait_cx.clone();
            async move {
                if request.head.uri == "/probe" {
                    return Http2ProducedResponse::buffered(H1Response::new(200, "OK", Vec::new()));
                }
                drop(request.body);
                let cleanup = cleanup.lock().unwrap().take().unwrap();
                let mut release = release.lock().unwrap().take().unwrap();
                Http2ProducedResponse::streaming(
                    H1Response::new(200, "OK", Vec::new()),
                    NonZeroUsize::new(1).unwrap(),
                    NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                    move |producer_cx, mut sender| async move {
                        let owner_cx = producer_cx.clone();
                        let (parked_tx, mut parked_rx) = oneshot::channel();
                        let _descendant = producer_cx
                            .spawn(move |child_cx| async move {
                                let _retired = Retired(retired);
                                let (_sender, mut receiver) = mpsc::channel::<()>(1);
                                let mut waiting = std::pin::pin!(receiver.recv(&child_cx));
                                let mut parked = Some(parked_tx);
                                let result = poll_fn(|poll_cx| {
                                    let result = waiting.as_mut().poll(poll_cx);
                                    if result.is_pending()
                                        && let Some(parked) = parked.take()
                                    {
                                        parked.send_blocking(()).unwrap();
                                    }
                                    result
                                })
                                .await;
                                assert_eq!(result, Err(mpsc::RecvError::Cancelled));
                                assert!(parked.is_none(), "descendant must park before close");
                                let mut cleanup = Some(cleanup);
                                // Observe the cleanup latch through the live
                                // test owner, after this descendant has
                                // acknowledged its own cancellation.
                                let mut release = std::pin::pin!(release.recv(&cleanup_wait_cx));
                                poll_fn(|poll_cx| {
                                    let result = release.as_mut().poll(poll_cx);
                                    if result.is_pending()
                                        && let Some(cleanup) = cleanup.take()
                                    {
                                        cleanup.send_blocking(owner_cx.clone()).unwrap();
                                    }
                                    result
                                })
                                .await
                                .unwrap();
                            })
                            .unwrap();
                        parked_rx.recv(&producer_cx).await.unwrap();
                        sender.send_chunk(&producer_cx, RESPONSE).await?;
                        sender.finish(&producer_cx)?;
                        Ok(sender)
                    },
                )
            }
        };
        let mut settings = Settings::client();
        if blocked_response {
            settings.initial_window_size = 0;
        }
        exercise_produced(handler, settings, move |mut client, in_flight| async move {
            let stream = client.open("POST", "/early-produced", None, false).await;
            loop {
                match client.receive().await.0 {
                    Some(ReceivedFrame::Headers {
                        stream_id,
                        end_stream,
                        ..
                    }) => {
                        assert_eq!(stream_id, stream);
                        assert!(!end_stream);
                        break;
                    }
                    None => {}
                    event => panic!("produced HEADERS must precede DATA credit: {event:?}"),
                }
            }
            let request_cx = cleanup_rx.recv(&cx).await.unwrap();
            assert_eq!(retired.load(Ordering::SeqCst), 0);
            assert_eq!(in_flight.load(Ordering::SeqCst), 1);
            let diagnostics = Runtime::current_handle().unwrap().diagnostics().unwrap();
            assert!(
                diagnostics
                    .explain_region_open(request_cx.region_id())
                    .region_state
                    .is_some()
            );
            let mut body = Vec::new();
            if !blocked_response {
                while body.len() < RESPONSE.len() {
                    match client.receive().await.0 {
                        Some(ReceivedFrame::Data {
                            stream_id,
                            data,
                            end_stream,
                        }) => {
                            assert_eq!(stream_id, stream);
                            assert!(!end_stream, "EOF must wait for descendant cleanup");
                            body.extend_from_slice(&data);
                        }
                        None => {}
                        event => panic!("response DATA must precede owned close: {event:?}"),
                    }
                }
                assert_eq!(body, RESPONSE);
            }
            // Actual descendant cleanup is parked. An unrelated request
            // proves the connection driver can still run without emitting
            // premature response EOF or resetting the unread upload.
            let probe = client.open("GET", "/probe", None, true).await;
            client.response(probe, "200", b"").await;
            release_tx.send(&cx, ()).unwrap();
            wait_region_closed(&request_cx).await;
            assert_eq!(retired.load(Ordering::SeqCst), 1);
            if blocked_response {
                // Even after close, produced DATA remains blocked on
                // credit. A sibling forces another flush of that state.
                let probe = client.open("GET", "/probe", None, true).await;
                client.response(probe, "200", b"").await;
                assert!(in_flight.load(Ordering::SeqCst) >= 1);
                client
                    .connection
                    .send_stream_window_update(stream, u32::try_from(RESPONSE.len()).unwrap())
                    .unwrap();
                client.flush().await;
            }
            loop {
                match client.receive().await.0 {
                    Some(ReceivedFrame::Data {
                        stream_id,
                        data,
                        end_stream,
                    }) => {
                        assert_eq!(stream_id, stream);
                        body.extend_from_slice(&data);
                        if end_stream {
                            break;
                        }
                    }
                    None => {}
                    event => panic!("response must flush before unread-input reset: {event:?}"),
                }
            }
            assert_eq!(body, RESPONSE);
            client.reset(stream, ErrorCode::NoError).await;
            wait_requests_drained(&in_flight).await;
            client
        })
        .await;
    });
}

#[test]
fn h2_live_produced_peer_reset_retires_a_never_waking_producer_and_reuses_admission() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (parked_tx, mut parked_rx) = oneshot::channel();
            let parked = Arc::new(Mutex::new(Some(parked_tx)));
            let retired = Arc::new(AtomicUsize::new(0));
            let handler_retired = Arc::clone(&retired);
            let handler = move |request: StreamingServerRequest| {
                let parked = Arc::clone(&parked);
                let retired = Arc::clone(&handler_retired);
                async move {
                    if request.head.uri == "/survivor" {
                        return Http2ProducedResponse::buffered(H1Response::new(
                            200,
                            "OK",
                            b"survived".to_vec(),
                        ));
                    }
                    let parked = parked.lock().unwrap().take().unwrap();
                    Http2ProducedResponse::streaming(
                        H1Response::new(200, "OK", Vec::new()),
                        NonZeroUsize::new(1).unwrap(),
                        NonZeroUsize::new(INITIAL_WINDOW).unwrap(),
                        move |producer_cx, sender| async move {
                            let _body = request.body;
                            let _sender = sender;
                            let _retired = Retired(retired);
                            let mut parked = Some(parked);
                            poll_fn(|_| {
                                if let Some(parked) = parked.take() {
                                    parked.send_blocking(producer_cx.clone()).unwrap();
                                }
                                Poll::Pending
                            })
                            .await
                        },
                    )
                }
            };
            exercise_produced(
                handler,
                Settings::client(),
                move |mut client, in_flight| async move {
                    let stream = client.open("POST", "/parked", None, false).await;
                    let request_cx = parked_rx.recv(&cx).await.unwrap();
                    loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Headers {
                                stream_id,
                                end_stream,
                                ..
                            }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!end_stream);
                                break;
                            }
                            None => {}
                            event => panic!("producer must start before reset: {event:?}"),
                        }
                    }
                    assert_eq!(retired.load(Ordering::SeqCst), 0);
                    client.connection.reset_stream(stream, ErrorCode::Cancel);
                    client.flush().await;
                    wait_region_closed(&request_cx).await;
                    wait_requests_drained(&in_flight).await;
                    assert!(request_cx.is_cancel_requested());
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    client.survivor().await;
                    client
                },
            )
            .await;
        });
    }
}

#[test]
fn h2_router_consumes_upload_prefix_before_end_stream() {
    for workers in [1, 2] {
        for declared in [None, Some(11)] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let (parked_tx, mut parked_rx) = oneshot::channel();
                let parked = Arc::new(Mutex::new(Some(parked_tx)));
                let router = Router::new().route(
                    "/upload",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let parked = parked.lock().unwrap().take().unwrap();
                            async move {
                                let first = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                                    .await
                                    .unwrap()
                                    .unwrap();
                                assert_eq!(first.into_data().unwrap().chunk(), b"prefix-");
                                let next = next_after_pending(&mut body, &request_cx, parked)
                                    .await
                                    .unwrap()
                                    .unwrap();
                                assert_eq!(next.into_data().unwrap().chunk(), b"tail");
                                assert!(collect(&mut body).await.unwrap().is_empty());
                                Response::new(StatusCode::OK, "streamed")
                            }
                        },
                    )),
                );
                exercise(router, move |mut client, _| async move {
                    let stream = client.open("POST", "/upload", declared, false).await;
                    client
                        .data(stream, Bytes::from_static(b"prefix-"), false)
                        .await;
                    let request_cx = parked_rx.recv(&cx).await.unwrap();
                    assert_ne!(request_cx.task_id(), cx.task_id());
                    assert_ne!(request_cx.region_id(), cx.region_id());
                    client.data(stream, Bytes::from_static(b"tail"), true).await;
                    client.response(stream, "200", b"streamed").await;
                    wait_region_closed(&request_cx).await;
                    client
                })
                .await;
            });
        }
    }
}

#[test]
fn h2_router_zero_content_length_waits_for_end_stream() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (parked_tx, mut parked_rx) = oneshot::channel();
            let parked = Arc::new(Mutex::new(Some(parked_tx)));
            let router = Router::new().route(
                "/empty",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, mut body: StreamingRawBody| {
                        let parked = parked.lock().unwrap().take().unwrap();
                        async move {
                            assert!(
                                next_after_pending(&mut body, &request_cx, parked)
                                    .await
                                    .is_none()
                            );
                            Response::new(StatusCode::OK, "explicit end")
                        }
                    },
                )),
            );
            exercise(router, move |mut client, _| async move {
                let stream = client.open("POST", "/empty", Some(0), false).await;
                let request_cx = parked_rx.recv(&cx).await.unwrap();
                client.data(stream, Bytes::new(), true).await;
                client.response(stream, "200", b"explicit end").await;
                wait_region_closed(&request_cx).await;
                client
            })
            .await;
        });
    }
}

#[test]
fn h2_router_request_trailers_follow_live_data_and_close_the_body() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (parked_tx, mut parked_rx) = oneshot::channel();
            let parked = Arc::new(Mutex::new(Some(parked_tx)));
            let router = Router::new().route(
                "/trailers",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, mut body: StreamingRawBody| {
                        let parked = parked.lock().unwrap().take().unwrap();
                        async move {
                            let first = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                                .await
                                .unwrap()
                                .unwrap();
                            assert_eq!(first.into_data().unwrap().chunk(), b"body");
                            let trailers = next_after_pending(&mut body, &request_cx, parked)
                                .await
                                .unwrap()
                                .unwrap()
                                .into_trailers()
                                .unwrap();
                            let fields: Vec<_> = trailers
                                .iter()
                                .map(|(name, value)| (name.as_str(), value.as_bytes()))
                                .collect();
                            assert_eq!(
                                fields,
                                vec![("x-part", &b"one"[..]), ("x-part", &b"two"[..])]
                            );
                            assert!(collect(&mut body).await.unwrap().is_empty());
                            Response::new(StatusCode::OK, "trailers delivered")
                        }
                    },
                )),
            );
            exercise(router, move |mut client, _| async move {
                let stream = client.open("POST", "/trailers", Some(4), false).await;
                client
                    .data(stream, Bytes::from_static(b"body"), false)
                    .await;
                let request_cx = parked_rx.recv(&cx).await.unwrap();
                // HTTP/2 trailers themselves carry END_STREAM. Waiting for
                // them must not complete merely because Content-Length is met.
                client
                    .connection
                    .send_headers(
                        stream,
                        vec![Header::new("x-part", "one"), Header::new("x-part", "two")],
                        true,
                    )
                    .unwrap();
                client.flush().await;
                client.response(stream, "200", b"trailers delivered").await;
                wait_region_closed(&request_cx).await;
                client
            })
            .await;
        });
    }
}

#[test]
fn h2_router_withholds_stream_credit_until_consumption_while_sibling_progresses() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (entered_tx, mut entered_rx) = oneshot::channel();
            let entered = Arc::new(Mutex::new(Some(entered_tx)));
            let (resume_tx, resume_rx) = oneshot::channel();
            let resume = Arc::new(Mutex::new(Some(resume_rx)));
            let router = with_survivor(Router::new().route(
                "/bounded",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, mut body: StreamingRawBody| {
                        let entered = entered.lock().unwrap().take().unwrap();
                        let mut resume = resume.lock().unwrap().take().unwrap();
                        async move {
                            entered.send(&request_cx, request_cx.clone()).unwrap();
                            resume.recv(&request_cx).await.unwrap();
                            let data = collect(&mut body).await.unwrap();
                            assert_eq!(data.len(), INITIAL_WINDOW + 127);
                            assert!(data[..INITIAL_WINDOW].iter().all(|byte| *byte == 7));
                            assert!(data[INITIAL_WINDOW..].iter().all(|byte| *byte == 9));
                            assert!(body.queued_bytes_peak() <= INITIAL_WINDOW);
                            Response::new(StatusCode::OK, "resumed")
                        }
                    },
                )),
            ));
            exercise(router, move |mut client, in_flight| async move {
                let stream = client.open("POST", "/bounded", None, false).await;
                let request_cx = entered_rx.recv(&cx).await.unwrap();
                assert_eq!(
                    client.connection.stream(stream).unwrap().send_window(),
                    i32::try_from(INITIAL_WINDOW).unwrap()
                );
                client
                    .data(stream, Bytes::from(vec![7; INITIAL_WINDOW]), false)
                    .await;
                // A response to later HEADERS witnesses that the server has
                // parsed all preceding DATA while the upload consumer is gated.
                client.survivor().await;
                assert_eq!(client.connection.available_send_capacity(stream), 0);
                assert!(in_flight.load(Ordering::SeqCst) >= 1);
                client.data(stream, Bytes::from(vec![9; 127]), true).await;
                assert!(client.connection.has_pending_frames_for_stream(stream));
                assert_eq!(client.connection.available_send_capacity(stream), 0);
                resume_tx.send(&cx, ()).unwrap();
                loop {
                    let (event, capacity) = client.receive().await;
                    assert!(
                        event.is_none(),
                        "response cannot precede the blocked tail: {event:?}"
                    );
                    if let Some((id, increment)) = capacity {
                        if id == stream {
                            assert!(increment > 0);
                            break;
                        }
                    }
                }
                assert!(!client.connection.has_pending_frames_for_stream(stream));
                client.response(stream, "200", b"resumed").await;
                wait_region_closed(&request_cx).await;
                client
            })
            .await;
        });
    }
}

struct Retired(Arc<AtomicUsize>);

impl Drop for Retired {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn h2_router_reset_length_and_live_limit_errors_reclaim_parked_request_regions() {
    for workers in [1, 2] {
        for case in ["reset", "short", "long", "limit"] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let terminal = Arc::new(Mutex::new(None));
                let handler_terminal = Arc::clone(&terminal);
                let retired = Arc::new(AtomicUsize::new(0));
                let handler_retired = Arc::clone(&retired);
                let (parked_tx, mut parked_rx) = oneshot::channel();
                let parked = Arc::new(Mutex::new(Some(parked_tx)));
                let router = with_survivor(
                    Router::new().route(
                        "/failure",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let parked = parked.lock().unwrap().take().unwrap();
                                let terminal = Arc::clone(&handler_terminal);
                                let retired = Arc::clone(&handler_retired);
                                async move {
                                    let _retired = Retired(retired);
                                    let first =
                                        next_after_pending(&mut body, &request_cx, parked).await;
                                    let error = match first {
                                        Some(Err(error)) => error,
                                        Some(Ok(BodyFrame::Data(_))) => {
                                            collect(&mut body).await.unwrap_err()
                                        }
                                        other => panic!(
                                            "malformed upload must produce a typed error: {other:?}"
                                        ),
                                    };
                                    *terminal.lock().unwrap() = Some(error);
                                    Response::new(StatusCode::OK, "must not become success")
                                }
                            },
                        ))
                        .with_body_policy(
                            RequestBodyPolicy::new().max_total_body_size(if case == "limit" {
                                8
                            } else {
                                4 * INITIAL_WINDOW
                            }),
                        ),
                    ),
                );
                exercise(router, move |mut client, in_flight| async move {
                    let declared = match case {
                        "short" => Some(9),
                        "long" => Some(0),
                        _ => None,
                    };
                    let stream = client.open("POST", "/failure", declared, false).await;
                    let request_cx = parked_rx.recv(&cx).await.unwrap();
                    assert_eq!(retired.load(Ordering::SeqCst), 0);
                    if case == "reset" {
                        client.connection.reset_stream(stream, ErrorCode::Cancel);
                        client.flush().await;
                    } else if case == "limit" {
                        client
                            .data(stream, Bytes::from_static(b"too large"), true)
                            .await;
                        client.reset(stream, ErrorCode::EnhanceYourCalm).await;
                    } else {
                        client
                            .data(stream, Bytes::from_static(b"invalid"), true)
                            .await;
                        client.reset(stream, ErrorCode::ProtocolError).await;
                    }
                    wait_region_closed(&request_cx).await;
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    assert_eq!(
                        *terminal.lock().unwrap(),
                        Some(if case == "reset" {
                            IncomingBodyError::ClientAborted
                        } else if case == "limit" {
                            IncomingBodyError::BodyTooLarge {
                                actual: Some(9),
                                limit: 8,
                            }
                        } else {
                            IncomingBodyError::BadContentLength
                        })
                    );
                    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
                    client.survivor().await;
                    client
                })
                .await;
            });
        }
    }
}

#[test]
fn h2_router_early_body_drop_flushes_response_before_no_error_reset() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let (dropped_tx, mut dropped_rx) = oneshot::channel();
            let dropped = Arc::new(Mutex::new(Some(dropped_tx)));
            let (respond_tx, respond_rx) = oneshot::channel();
            let respond = Arc::new(Mutex::new(Some(respond_rx)));
            let router = with_survivor(Router::new().route(
                "/early",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, body: StreamingRawBody| {
                        let dropped = dropped.lock().unwrap().take().unwrap();
                        let mut respond = respond.lock().unwrap().take().unwrap();
                        async move {
                            drop(body);
                            dropped.send(&request_cx, request_cx.clone()).unwrap();
                            respond.recv(&request_cx).await.unwrap();
                            assert!(!request_cx.is_cancel_requested());
                            Response::new(StatusCode::OK, "early response")
                        }
                    },
                )),
            ));
            exercise(router, move |mut client, _| async move {
                let stream = client.open("POST", "/early", None, false).await;
                let request_cx = dropped_rx.recv(&cx).await.unwrap();
                client
                    .data(stream, Bytes::from_static(b"unread"), false)
                    .await;
                client.survivor().await;
                respond_tx.send(&cx, ()).unwrap();
                client.response(stream, "200", b"early response").await;
                client.reset(stream, ErrorCode::NoError).await;
                wait_region_closed(&request_cx).await;
                client.survivor().await;
                client
            })
            .await;
        });
    }
}

#[test]
fn h2_router_static_body_policy_rejects_declared_size_at_headers() {
    run(2, async {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        let router = with_survivor(
            Router::new().route(
                "/limited",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |_cx: Cx, _body: StreamingRawBody| {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                        async { Response::new(StatusCode::OK, "must not be admitted") }
                    },
                ))
                .with_body_policy(RequestBodyPolicy::new().max_total_body_size(8)),
            ),
        );
        exercise(router, move |mut client, in_flight| async move {
            let stream = client.open("POST", "/limited", Some(9), false).await;
            // Only HEADERS have been transmitted: rejection must not wait for
            // DATA/END_STREAM or call a handler with a newly allocated body.
            let mut status = None;
            loop {
                match client.receive().await.0 {
                    Some(ReceivedFrame::Headers {
                        stream_id,
                        headers,
                        end_stream,
                    }) => {
                        assert_eq!(stream_id, stream);
                        status = headers
                            .into_iter()
                            .find(|header| header.name == ":status")
                            .map(|header| header.value);
                        if end_stream {
                            break;
                        }
                    }
                    Some(ReceivedFrame::Data {
                        stream_id,
                        end_stream,
                        ..
                    }) => {
                        assert_eq!(stream_id, stream);
                        if end_stream {
                            break;
                        }
                    }
                    None => {}
                    event => panic!("declared size rejection must return 413: {event:?}"),
                }
            }
            assert_eq!(status.as_deref(), Some("413"));
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(in_flight.load(Ordering::SeqCst), 0);
            client.reset(stream, ErrorCode::NoError).await;
            client.survivor().await;
            client
        })
        .await;
    });
}

struct TightenQueuedBody {
    admitted: Mutex<Option<oneshot::Sender<Cx>>>,
    resume: Mutex<Option<oneshot::Receiver<()>>>,
    terminal: Arc<Mutex<Option<IncomingBodyError>>>,
    retired: Arc<AtomicUsize>,
}

impl asupersync::web::handler::Handler for TightenQueuedBody {
    fn call(
        &self,
        cx: &Cx,
        mut request: asupersync::web::extract::Request,
    ) -> Pin<Box<dyn Future<Output = Response> + Send + '_>> {
        use asupersync::web::extract::FromRequest;

        let request_cx = cx.clone();
        let admitted = self.admitted.lock().unwrap().take().unwrap();
        let mut resume = self.resume.lock().unwrap().take().unwrap();
        let terminal = Arc::clone(&self.terminal);
        let retired = Arc::clone(&self.retired);
        Box::pin(async move {
            let _retired = Retired(retired);
            admitted.send(&request_cx, request_cx.clone()).unwrap();
            resume.recv(&request_cx).await.unwrap();
            // Application policy may tighten after HEADERS admission, for
            // example after authentication. Exercise that public extension
            // boundary after the peer has already filled the body queue.
            request
                .extensions
                .insert_typed(RequestBodyPolicy::new().max_total_body_size(4));
            let mut body = StreamingRawBody::from_request(request).unwrap();
            assert_eq!(body.queued_bytes(), 8);
            match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                Some(Err(error)) => *terminal.lock().unwrap() = Some(error),
                other => panic!("tightened policy must reject queued DATA: {other:?}"),
            }
            Response::new(StatusCode::OK, "must not become success")
        })
    }
}

#[test]
fn h2_router_caught_application_body_error_cannot_become_success() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let terminal = Arc::new(Mutex::new(None));
            let retired = Arc::new(AtomicUsize::new(0));
            let (admitted_tx, mut admitted_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            let router = with_survivor(Router::new().route(
                "/tighten",
                post(TightenQueuedBody {
                    admitted: Mutex::new(Some(admitted_tx)),
                    resume: Mutex::new(Some(resume_rx)),
                    terminal: Arc::clone(&terminal),
                    retired: Arc::clone(&retired),
                }),
            ));
            exercise(router, move |mut client, in_flight| async move {
                let stream = client.open("POST", "/tighten", None, false).await;
                let request_cx = admitted_rx.recv(&cx).await.unwrap();
                client
                    .data(stream, Bytes::from_static(b"12345678"), true)
                    .await;
                // The connection driver polls incoming-body publication and
                // delivery before the subsequent sibling HEADERS/response.
                // The handler additionally asserts the exact queued-byte state.
                client.survivor().await;
                assert!(terminal.lock().unwrap().is_none());
                assert_eq!(retired.load(Ordering::SeqCst), 0);
                resume_tx.send(&cx, ()).unwrap();
                client.reset(stream, ErrorCode::EnhanceYourCalm).await;
                wait_region_closed(&request_cx).await;
                wait_requests_drained(&in_flight).await;
                assert_eq!(retired.load(Ordering::SeqCst), 1);
                assert_eq!(
                    *terminal.lock().unwrap(),
                    Some(IncomingBodyError::BodyTooLarge {
                        actual: Some(8),
                        limit: 4
                    }),
                );
                client.survivor().await;
                client
            })
            .await;
        });
    }
}

#[test]
fn h2_router_aggregate_body_reservation_refuses_then_reclaims_admission() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let mut listener_config = config();
            // The public budget covers one body queue, its already granted
            // stream receive credit, and one bounded trailer block.
            listener_config.connection_request_body_buffer_bytes =
                NonZeroUsize::new(2 * INITIAL_WINDOW + 16 * 1024).unwrap();
            let terminal = Arc::new(Mutex::new(None));
            let held_terminal = Arc::clone(&terminal);
            let retired = Arc::new(AtomicUsize::new(0));
            let held_retired = Arc::clone(&retired);
            let probe_calls = Arc::new(AtomicUsize::new(0));
            let handler_probe_calls = Arc::clone(&probe_calls);
            let (parked_tx, mut parked_rx) = oneshot::channel();
            let parked = Arc::new(Mutex::new(Some(parked_tx)));
            let router = Router::new()
                .route(
                    "/held",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let parked = parked.lock().unwrap().take().unwrap();
                            let terminal = Arc::clone(&held_terminal);
                            let retired = Arc::clone(&held_retired);
                            async move {
                                let _retired = Retired(retired);
                                match next_after_pending(&mut body, &request_cx, parked).await {
                                    Some(Err(error)) => *terminal.lock().unwrap() = Some(error),
                                    other => {
                                        panic!("held upload must observe peer reset: {other:?}")
                                    }
                                }
                                Response::new(StatusCode::OK, "must not become success")
                            }
                        },
                    )),
                )
                .route(
                    "/probe",
                    get(FnHandler::new(move || {
                        handler_probe_calls.fetch_add(1, Ordering::SeqCst);
                        Response::new(StatusCode::OK, "slot reclaimed")
                    })),
                );
            exercise_with_config(
                router,
                listener_config,
                move |mut client, in_flight| async move {
                    let inspector = Runtime::current_handle()
                        .unwrap()
                        .task_inspector(Default::default())
                        .unwrap();
                    let baseline: Vec<_> = inspector
                        .list_tasks()
                        .into_iter()
                        .map(|task| task.id)
                        .collect();
                    let held = client.open("POST", "/held", None, false).await;
                    let request_cx = parked_rx.recv(&cx).await.unwrap();
                    let owned_tasks: Vec<_> = inspector
                        .list_tasks()
                        .into_iter()
                        .map(|task| task.id)
                        .filter(|id| !baseline.contains(id))
                        .collect();
                    assert!(owned_tasks.contains(&request_cx.task_id()));
                    assert!(
                        owned_tasks.len() >= 2,
                        "request task and coordinator are live"
                    );
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                    let refused = client.open("GET", "/probe", None, true).await;
                    client.reset(refused, ErrorCode::RefusedStream).await;
                    assert_eq!(probe_calls.load(Ordering::SeqCst), 0);
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                    assert_eq!(retired.load(Ordering::SeqCst), 0);
                    assert!(terminal.lock().unwrap().is_none());
                    assert!(!request_cx.is_cancel_requested());

                    client.connection.reset_stream(held, ErrorCode::Cancel);
                    client.flush().await;
                    wait_region_closed(&request_cx).await;
                    wait_requests_drained(&in_flight).await;
                    // The coordinator can retire just after publishing its
                    // completion and releasing the in-flight guard. Observe
                    // its actual task removal before requiring the reservation
                    // to be available for the very next request.
                    poll_fn(|cx| {
                        if inspector
                            .list_tasks()
                            .iter()
                            .all(|task| !owned_tasks.contains(&task.id))
                        {
                            Poll::Ready(())
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    assert_eq!(
                        *terminal.lock().unwrap(),
                        Some(IncomingBodyError::ClientAborted),
                    );
                    let admitted = client.open("GET", "/probe", None, true).await;
                    client.response(admitted, "200", b"slot reclaimed").await;
                    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
                    client
                },
            )
            .await;
        });
    }
}

#[test]
fn h2_router_late_request_trailers_preserve_response_after_handler_retirement() {
    for workers in [1, 2] {
        run(workers, async {
            const RESPONSE: &[u8] = b"response retained after handler exit";
            let cx = Cx::current().unwrap();
            let mut client_settings = Settings::client();
            client_settings.initial_window_size = 0;
            let retired = Arc::new(AtomicUsize::new(0));
            let handler_retired = Arc::clone(&retired);
            let (entered_tx, mut entered_rx) = oneshot::channel();
            let entered = Arc::new(Mutex::new(Some(entered_tx)));
            let (respond_tx, respond_rx) = oneshot::channel();
            let respond = Arc::new(Mutex::new(Some(respond_rx)));
            let router = Router::new().route(
                "/late-trailers",
                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, body: StreamingRawBody| {
                        let entered = entered.lock().unwrap().take().unwrap();
                        let mut respond = respond.lock().unwrap().take().unwrap();
                        let retired = Arc::clone(&handler_retired);
                        async move {
                            let _retired = Retired(retired);
                            drop(body);
                            entered.send(&request_cx, request_cx.clone()).unwrap();
                            respond.recv(&request_cx).await.unwrap();
                            Response::new(StatusCode::OK, Bytes::from_static(RESPONSE))
                        }
                    },
                )),
            );
            exercise_with_client_settings(
                router,
                config(),
                client_settings,
                move |mut client, in_flight| async move {
                    let inspector = Runtime::current_handle()
                        .unwrap()
                        .task_inspector(Default::default())
                        .unwrap();
                    let baseline: Vec<_> = inspector
                        .list_tasks()
                        .into_iter()
                        .map(|task| task.id)
                        .collect();
                    let stream = client.open("POST", "/late-trailers", None, false).await;
                    let request_cx = entered_rx.recv(&cx).await.unwrap();
                    let owned_tasks: Vec<_> = inspector
                        .list_tasks()
                        .into_iter()
                        .map(|task| task.id)
                        .filter(|id| !baseline.contains(id))
                        .collect();
                    assert!(owned_tasks.contains(&request_cx.task_id()));
                    assert!(owned_tasks.len() >= 2);
                    assert_eq!(retired.load(Ordering::SeqCst), 0);
                    respond_tx.send(&cx, ()).unwrap();
                    loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Headers {
                                stream_id,
                                headers,
                                end_stream,
                            }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!end_stream);
                                assert_eq!(
                                    headers
                                        .iter()
                                        .find(|header| header.name == ":status")
                                        .map(|header| header.value.as_str()),
                                    Some("200"),
                                );
                                break;
                            }
                            None => {}
                            event => {
                                panic!("response HEADERS must precede blocked DATA: {event:?}")
                            }
                        }
                    }
                    assert_eq!(client.connection.stream(stream).unwrap().recv_window(), 0);
                    wait_region_closed(&request_cx).await;
                    poll_fn(|cx| {
                        if inspector
                            .list_tasks()
                            .iter()
                            .all(|task| !owned_tasks.contains(&task.id))
                        {
                            Poll::Ready(())
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    // The handler and coordinator have retired, but the wire
                    // response still owns the request's in-flight guard.
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);

                    client
                        .connection
                        .send_headers(stream, vec![Header::new("x-late-trailer", "valid")], true)
                        .unwrap();
                    client.flush().await;
                    client
                        .connection
                        .send_stream_window_update(stream, u32::try_from(RESPONSE.len()).unwrap())
                        .unwrap();
                    client.flush().await;
                    let mut received = Vec::new();
                    loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Data {
                                stream_id,
                                data,
                                end_stream,
                            }) => {
                                assert_eq!(stream_id, stream);
                                received.extend_from_slice(&data);
                                if end_stream {
                                    break;
                                }
                            }
                            None => {}
                            event => panic!(
                                "late request trailers must preserve original response: {event:?}"
                            ),
                        }
                    }
                    assert_eq!(received, RESPONSE);
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
                    client
                },
            )
            .await;
        });
    }
}

mod listener_body_budget {
    use super::*;
    use asupersync::http::h2::listener::Http2ListenerStats;
    use asupersync::server::ConnectionManager;

    // One queue, outstanding stream receive credit, and one bounded trailer
    // block are reserved at HEADERS admission, before any DATA is received.
    const RESERVATION: usize = 2 * INITIAL_WINDOW + 16 * 1024;

    struct StopOnDrop(ConnectionManager);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.force_close();
        }
    }

    fn listener_config() -> Http2StreamingListenerConfig {
        let mut config = config();
        // Neither connection's own budget can explain a listener-wide refusal.
        config.connection_request_body_buffer_bytes = NonZeroUsize::new(3 * RESERVATION).unwrap();
        config
    }

    async fn wait_reserved(stats: &Http2ListenerStats, expected: usize) {
        poll_fn(|cx| {
            if stats.reserved_streaming_request_bytes() == expected {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }

    #[test]
    fn h2_streaming_listener_budget_spans_connections_before_data() {
        for workers in [1, 2] {
            run(workers, async {
                let cx = Cx::current().unwrap();
                let (first_tx, mut first_rx) = oneshot::channel();
                let (second_tx, mut second_rx) = oneshot::channel();
                let parked = Arc::new(Mutex::new([Some(first_tx), Some(second_tx)]));
                let calls = Arc::new(AtomicUsize::new(0));
                let handler_calls = Arc::clone(&calls);
                let handler = move |mut request: StreamingServerRequest| {
                    handler_calls.fetch_add(1, Ordering::SeqCst);
                    let parked = match request.head.uri.as_str() {
                        "/first" => Some(parked.lock().unwrap()[0].take().unwrap()),
                        "/second" => Some(parked.lock().unwrap()[1].take().unwrap()),
                        "/probe" => None,
                        path => panic!("unexpected request: {path}"),
                    };
                    async move {
                        let Some(parked) = parked else {
                            return H1Response::new(200, "OK", b"slot reused".to_vec());
                        };
                        let request_cx = Cx::current().unwrap();
                        let mut parked = Some(parked);
                        let mut payload = Vec::new();
                        loop {
                            let frame = poll_fn(|cx| {
                                let frame = Pin::new(&mut request.body).poll_frame(cx);
                                if frame.is_pending()
                                    && let Some(parked) = parked.take()
                                {
                                    parked.send_blocking(request_cx.clone()).unwrap();
                                }
                                frame
                            })
                            .await;
                            match frame {
                                Some(Ok(BodyFrame::Data(data))) => {
                                    payload.extend_from_slice(data.chunk());
                                }
                                None => break,
                                frame => panic!("upload must finish successfully: {frame:?}"),
                            }
                        }
                        assert!(parked.is_none(), "HEADERS must admit a live empty queue");
                        H1Response::new(200, "OK", payload)
                    }
                };
                let runtime = Runtime::current_handle().unwrap();
                let listener = Http2Listener::bind_streaming_with_config(
                    "127.0.0.1:0",
                    handler,
                    listener_config(),
                )
                .await
                .unwrap()
                .max_streaming_request_bytes(NonZeroUsize::new(2 * RESERVATION).unwrap())
                .max_buffered_request_bytes(NonZeroUsize::new(1).unwrap());
                let address = listener.local_addr().unwrap();
                let manager = listener.connection_manager().clone();
                let _stop = StopOnDrop(manager.clone());
                let in_flight = listener.in_flight_requests();
                let stats = listener.stats_handle();
                let serving = listener.run_streaming(&runtime);
                let workflow = async {
                    let mut first = Client::connect(address, Settings::client()).await;
                    let mut second = Client::connect(address, Settings::client()).await;
                    let first_stream = first.open("POST", "/first", None, false).await;
                    let first_cx = first_rx.recv(&cx).await.unwrap();
                    assert_eq!(stats.reserved_streaming_request_bytes(), RESERVATION);
                    let second_stream = second.open("POST", "/second", None, false).await;
                    let second_cx = second_rx.recv(&cx).await.unwrap();
                    assert_ne!(first_cx.region_id(), second_cx.region_id());
                    assert_eq!(stats.reserved_streaming_request_bytes(), 2 * RESERVATION);
                    assert_eq!(in_flight.load(Ordering::SeqCst), 2);

                    // The first peer has sent no DATA. The second connection
                    // must nevertheless see its full capacity reservation.
                    let refused = second.open("GET", "/probe", None, true).await;
                    second.reset(refused, ErrorCode::RefusedStream).await;
                    let refused = first.open("POST", "/probe", None, false).await;
                    first.reset(refused, ErrorCode::RefusedStream).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 2);
                    assert_eq!(stats.streaming_body_budget_refusals_total(), 2);
                    assert_eq!(stats.reserved_streaming_request_bytes(), 2 * RESERVATION);
                    assert_eq!(stats.buffered_request_body_bytes(), 0);
                    assert!(!first_cx.is_cancel_requested());
                    assert!(!second_cx.is_cancel_requested());

                    first
                        .data(first_stream, b"first admitted upload".as_slice(), true)
                        .await;
                    first
                        .response(first_stream, "200", b"first admitted upload")
                        .await;
                    wait_reserved(&stats, RESERVATION).await;
                    assert!(!second_cx.is_cancel_requested());

                    // A bodyless request also reserves a complete queue, but
                    // can reuse the slot freed on the other connection.
                    let probe = second.open("GET", "/probe", None, true).await;
                    second.response(probe, "200", b"slot reused").await;
                    wait_reserved(&stats, RESERVATION).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 3);
                    second
                        .data(second_stream, b"second admitted upload".as_slice(), true)
                        .await;
                    second
                        .response(second_stream, "200", b"second admitted upload")
                        .await;
                    wait_reserved(&stats, 0).await;

                    let probe = first.open("GET", "/probe", None, true).await;
                    first.response(probe, "200", b"slot reused").await;
                    wait_reserved(&stats, 0).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 4);
                    assert_eq!(stats.streaming_body_budget_refusals_total(), 2);
                    assert_eq!(stats.body_budget_refusals_total(), 0);
                    drop((first, second));
                    assert!(manager.begin_drain(Duration::from_secs(2)));
                };
                let (result, ()) = zip(serving, workflow).await;
                let report = result.unwrap().drain_report.unwrap();
                assert!(report.reached_quiescence, "{report}");
                assert_eq!(in_flight.load(Ordering::SeqCst), 0);
                assert_eq!(stats.reserved_streaming_request_bytes(), 0);
                assert_eq!(manager.active_count(), 0);
            });
        }
    }

    #[test]
    fn h2_streaming_listener_budget_waits_for_descendants_after_return_or_reset() {
        for workers in [1, 2] {
            for peer_reset in [false, true] {
                descendant_retention_case(workers, peer_reset);
            }
        }
    }

    fn descendant_retention_case(workers: usize, peer_reset: bool) {
        run(workers, async move {
            const PAYLOAD: &[u8] = b"original streamed body retained by a descendant";
            let cx = Cx::current().unwrap();
            let cleanup_wait_cx = cx.clone();
            let (ready_tx, mut ready_rx) = oneshot::channel();
            let ready = Arc::new(Mutex::new(Some(ready_tx)));
            let (cleanup_tx, mut cleanup_rx) = oneshot::channel();
            let cleanup = Arc::new(Mutex::new(Some(cleanup_tx)));
            // Dropping the sender on assertion failure releases the child;
            // the child tolerates that cleanup-only error.
            let (release_tx, release_rx) = oneshot::channel();
            let release = Arc::new(Mutex::new(Some(release_rx)));
            let verified = Arc::new(AtomicUsize::new(0));
            let handler_verified = Arc::clone(&verified);
            let retired = Arc::new(AtomicUsize::new(0));
            let handler_retired = Arc::clone(&retired);
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let handler = move |mut request: StreamingServerRequest| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                let ready = Arc::clone(&ready);
                let cleanup = Arc::clone(&cleanup);
                let release = Arc::clone(&release);
                let verified = Arc::clone(&handler_verified);
                let retired = Arc::clone(&handler_retired);
                let cleanup_wait_cx = cleanup_wait_cx.clone();
                async move {
                    if request.head.uri == "/probe" {
                        return Http2ProducedResponse::buffered(H1Response::new(
                            200,
                            "OK",
                            b"slot reused".to_vec(),
                        ));
                    }
                    assert_eq!(request.head.uri, "/held");
                    let request_cx = Cx::current().unwrap();
                    let original =
                        match poll_fn(|cx| Pin::new(&mut request.body).poll_frame(cx)).await {
                            Some(Ok(BodyFrame::Data(bytes))) => bytes,
                            frame => panic!("expected original request DATA: {frame:?}"),
                        };
                    assert_eq!(original.chunk(), PAYLOAD);
                    assert!(
                        poll_fn(|cx| Pin::new(&mut request.body).poll_frame(cx))
                            .await
                            .is_none(),
                        "the incoming body must be fully consumed"
                    );
                    let ready = ready.lock().unwrap().take().unwrap();
                    let cleanup = cleanup.lock().unwrap().take().unwrap();
                    let mut release = release.lock().unwrap().take().unwrap();
                    let owner_cx = request_cx.clone();
                    let (parked_tx, mut parked_rx) = oneshot::channel();
                    let _descendant = request_cx
                        .spawn(move |child_cx| async move {
                            let _retired = Retired(retired);
                            let (_sender, mut receiver) = mpsc::channel::<()>(1);
                            let mut waiting = std::pin::pin!(receiver.recv(&child_cx));
                            let mut parked = Some(parked_tx);
                            let cancelled = poll_fn(|cx| {
                                let result = waiting.as_mut().poll(cx);
                                if result.is_pending()
                                    && let Some(parked) = parked.take()
                                {
                                    parked.send_blocking(()).unwrap();
                                }
                                result
                            })
                            .await;
                            assert_eq!(cancelled, Err(mpsc::RecvError::Cancelled));
                            assert!(
                                parked.is_none(),
                                "child must park before request retirement"
                            );

                            let mut cleanup = Some(cleanup);
                            let mut release = std::pin::pin!(release.recv(&cleanup_wait_cx));
                            let released = poll_fn(|cx| {
                                let result = release.as_mut().poll(cx);
                                if result.is_pending()
                                    && let Some(cleanup) = cleanup.take()
                                {
                                    cleanup.send_blocking(owner_cx.clone()).unwrap();
                                }
                                result
                            })
                            .await;
                            if released.is_err() {
                                return;
                            }
                            assert!(cleanup.is_none(), "cleanup must actually park");
                            assert_eq!(original.chunk(), PAYLOAD);
                            // Positive evidence survives contained child panics:
                            // dropping the child alone cannot satisfy the test.
                            verified.fetch_add(1, Ordering::SeqCst);
                        })
                        .unwrap();
                    parked_rx.recv(&request_cx).await.unwrap();
                    if peer_reset {
                        let (_sender, mut receiver) = mpsc::channel::<()>(1);
                        let mut waiting = std::pin::pin!(receiver.recv(&request_cx));
                        let mut ready = Some(ready);
                        let result = poll_fn(|cx| {
                            let result = waiting.as_mut().poll(cx);
                            if result.is_pending()
                                && let Some(ready) = ready.take()
                            {
                                ready.send_blocking(request_cx.clone()).unwrap();
                            }
                            result
                        })
                        .await;
                        assert_eq!(result, Err(mpsc::RecvError::Cancelled));
                    } else {
                        ready.send_blocking(request_cx.clone()).unwrap();
                    }
                    Http2ProducedResponse::buffered(H1Response::new(
                        200,
                        "OK",
                        b"response after cleanup".to_vec(),
                    ))
                }
            };
            let runtime = Runtime::current_handle().unwrap();
            let listener = Http2Listener::bind_streaming_produced_with_config(
                "127.0.0.1:0",
                handler,
                listener_config(),
            )
            .await
            .unwrap()
            .max_streaming_request_bytes(NonZeroUsize::new(RESERVATION).unwrap());
            let address = listener.local_addr().unwrap();
            let manager = listener.connection_manager().clone();
            let _stop = StopOnDrop(manager.clone());
            let in_flight = listener.in_flight_requests();
            let stats = listener.stats_handle();
            let serving = listener.run_streaming_produced(&runtime);
            let workflow = async {
                let mut owner = Client::connect(address, Settings::client()).await;
                let mut other = Client::connect(address, Settings::client()).await;
                let held = owner
                    .open("POST", "/held", Some(PAYLOAD.len()), false)
                    .await;
                owner.data(held, PAYLOAD, true).await;
                let request_cx = ready_rx.recv(&cx).await.unwrap();
                assert_eq!(stats.reserved_streaming_request_bytes(), RESERVATION);
                let refused = other.open("GET", "/probe", None, true).await;
                other.reset(refused, ErrorCode::RefusedStream).await;
                if peer_reset {
                    owner.connection.reset_stream(held, ErrorCode::Cancel);
                    owner.flush().await;
                }
                let cleanup_cx = cleanup_rx.recv(&cx).await.unwrap();
                assert_eq!(cleanup_cx.region_id(), request_cx.region_id());
                assert_eq!(verified.load(Ordering::SeqCst), 0);
                assert_eq!(retired.load(Ordering::SeqCst), 0);
                assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                assert_eq!(stats.reserved_streaming_request_bytes(), RESERVATION);
                assert!(
                    runtime
                        .diagnostics()
                        .unwrap()
                        .explain_region_open(request_cx.region_id())
                        .region_state
                        .is_some()
                );

                let refused = other.open("GET", "/probe", None, true).await;
                other.reset(refused, ErrorCode::RefusedStream).await;
                // The owner connection also makes progress while cleanup is
                // parked. Its next application frame must be this refusal,
                // not a prematurely published buffered response.
                let refused = owner.open("GET", "/probe", None, true).await;
                owner.reset(refused, ErrorCode::RefusedStream).await;
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert_eq!(stats.streaming_body_budget_refusals_total(), 3);
                assert_eq!(stats.reserved_streaming_request_bytes(), RESERVATION);

                release_tx.send(&cx, ()).unwrap();
                wait_region_closed(&request_cx).await;
                assert_eq!(verified.load(Ordering::SeqCst), 1);
                assert_eq!(retired.load(Ordering::SeqCst), 1);
                if !peer_reset {
                    owner.response(held, "200", b"response after cleanup").await;
                }
                wait_reserved(&stats, 0).await;
                let probe = other.open("GET", "/probe", None, true).await;
                other.response(probe, "200", b"slot reused").await;
                wait_reserved(&stats, 0).await;
                let probe = owner.open("GET", "/probe", None, true).await;
                owner.response(probe, "200", b"slot reused").await;
                wait_reserved(&stats, 0).await;
                assert_eq!(calls.load(Ordering::SeqCst), 3);
                assert_eq!(stats.streaming_body_budget_refusals_total(), 3);
                drop((owner, other));
                assert!(manager.begin_drain(Duration::from_secs(2)));
            };
            let (result, ()) = zip(serving, workflow).await;
            let report = result.unwrap().drain_report.unwrap();
            assert!(report.reached_quiescence, "{report}");
            assert_eq!(in_flight.load(Ordering::SeqCst), 0);
            assert_eq!(stats.reserved_streaming_request_bytes(), 0);
            assert_eq!(manager.active_count(), 0);
        });
    }
}
