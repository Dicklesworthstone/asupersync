//! Router live ingress/egress keeps the listener's one request owner.

use super::*;
use asupersync::record::ObligationAbortReason;
use asupersync::web::{AsyncCxFnHandler2, Http2StreamResponder};
use std::sync::atomic::AtomicBool;
use std::task::Context;

#[test]
fn router_streams_static_files_with_bounded_data_head_and_conditional_responses() {
    for workers in [1, 2] {
        run(workers, async {
            let directory = tempfile::tempdir().unwrap();
            let contents = b"0123456789abcdefghijklmnopqrstuvwxyz";
            std::fs::write(directory.path().join("asset.txt"), contents).unwrap();
            let handler = asupersync::web::static_files::StaticFiles::new(directory.path())
                .streaming_handler()
                .queue_capacity(NonZeroUsize::MIN)
                .chunk_size(NonZeroUsize::new(3).unwrap());
            let router = with_survivor(
                Router::new().without_default_trace().fallback(handler),
            );
            exercise_produced(
                router.into_http2_streaming_produced_handler(),
                Settings::client(),
                move |mut client, in_flight| async move {
                    let stream = client.open("GET", "/asset.txt", None, true).await;
                    let mut body = Vec::new();
                    let mut etag = None;
                    loop {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!end_stream);
                                assert!(headers.iter().any(|h| h.name == ":status" && h.value == "200"));
                                assert!(!headers.iter().any(|h| h.name == "content-length" || h.name == "transfer-encoding"));
                                etag = headers.iter().find(|h| h.name == "etag").map(|h| h.value.clone());
                            }
                            Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                                assert_eq!(stream_id, stream);
                                assert!(data.len() <= 3, "static source must obey its configured frame bound");
                                body.extend_from_slice(&data);
                                if end_stream {
                                    break;
                                }
                            }
                            None => {},
                            other => panic!("unexpected static response: {other:?}"),
                        }
                    }
                    assert_eq!(body, contents);
                    let etag = etag.expect("strong static-file validator");
                    for (method, condition, expected_status, expected_length) in [
                        ("HEAD", Header::new("range", "bytes=9999-"), "200", Some("36")),
                        ("GET", Header::new("if-none-match", etag), "304", None),
                    ] {
                        let stream = client.connection.open_stream(vec![
                            Header::new(":method", method),
                            Header::new(":scheme", "http"),
                            Header::new(":path", "/asset.txt"),
                            Header::new(":authority", "localhost"),
                            condition,
                        ], true).unwrap();
                        client.flush().await;
                        loop {
                            match client.receive().await.0 {
                                Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                                    assert_eq!(stream_id, stream);
                                    assert!(end_stream, "HEAD/304 must not create a DATA producer");
                                    assert!(headers.iter().any(|h| h.name == ":status" && h.value == expected_status));
                                    assert_eq!(headers.iter().find(|h| h.name == "content-length").map(|h| h.value.as_str()), expected_length);
                                    break;
                                }
                                None => {},
                                other => panic!("bodyless static response emitted DATA: {other:?}"),
                            }
                        }
                    }
                    wait_requests_drained(&in_flight).await;
                    client.survivor().await;
                    client
                },
            ).await;
        });
    }
}

struct ObservedUpload {
    body: StreamingRawBody,
    request: Cx,
    parked: Option<oneshot::Sender<Cx>>,
    dropped: Arc<AtomicUsize>,
    cancelled_on_drop: Arc<AtomicBool>,
}

impl Body for ObservedUpload {
    type Data = <StreamingRawBody as Body>::Data;
    type Error = IncomingBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        let ambient = Cx::current().expect("live response producer retains its request context");
        assert_eq!(ambient.region_id(), self.request.region_id());
        assert_eq!(ambient.task_id(), self.request.task_id());
        let result = Pin::new(&mut self.body).poll_frame(task);
        if result.is_pending()
            && let Some(parked) = self.parked.take()
        {
            parked.send_blocking(self.request.clone()).unwrap();
        }
        result
    }
}

impl Drop for ObservedUpload {
    fn drop(&mut self) {
        self.cancelled_on_drop
            .store(self.request.is_cancel_requested(), Ordering::SeqCst);
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn router_duplex_echoes_before_upload_eof_and_retires_exactly_once_on_reset() {
    for workers in [1, 2] {
        for reset in [false, true] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let runtime = Runtime::current_handle().unwrap();
                let (parked_tx, mut parked_rx) = oneshot::channel();
                let parked = Arc::new(Mutex::new(Some(parked_tx)));
                let dropped = Arc::new(AtomicUsize::new(0));
                let handler_dropped = Arc::clone(&dropped);
                let cancelled = Arc::new(AtomicBool::new(false));
                let handler_cancelled = Arc::clone(&cancelled);
                let router = with_survivor(Router::new().without_default_trace().route(
                    "/duplex",
                    post(AsyncCxFnHandler2::new(
                        move |request: Cx,
                              responder: Http2StreamResponder,
                              body: StreamingRawBody| {
                            let parked = parked.lock().unwrap().take().unwrap();
                            let dropped = Arc::clone(&handler_dropped);
                            let cancelled_on_drop = Arc::clone(&handler_cancelled);
                            async move {
                                responder.body(
                                    Response::empty(StatusCode::OK)
                                        .header("content-type", "application/octet-stream"),
                                    NonZeroUsize::MIN,
                                    NonZeroUsize::new(3).unwrap(),
                                    ObservedUpload {
                                        body,
                                        request,
                                        parked: Some(parked),
                                        dropped,
                                        cancelled_on_drop,
                                    },
                                )
                            }
                        },
                    )),
                ));
                // Exercise the public handler-only adapter here; the policy
                // case below independently exercises the paired parts API.
                exercise_produced(router.into_http2_streaming_produced_handler(), Settings::client(), move |mut client, in_flight| async move {
                    let stream = client.open("POST", "/duplex", Some(11), false).await;
                    let request = parked_rx.recv(&cx).await.unwrap();
                    assert_ne!(request.region_id(), cx.region_id());
                    assert_ne!(request.task_id(), cx.task_id());
                    let credit = obligation_tests::pending_credit(&runtime, &request).await;
                    client.data(stream, Bytes::from_static(b"prefix-"), false).await;
                    let mut prefix = Vec::new();
                    let mut head_seen = false;
                    while prefix.len() < 7 {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!head_seen && !end_stream);
                                assert!(headers.iter().any(|field| field.name == ":status" && field.value == "200"));
                                assert!(!headers.iter().any(|field| matches!(field.name.as_str(), "content-length" | "transfer-encoding")));
                                head_seen = true;
                            }
                            Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                                assert_eq!(stream_id, stream);
                                assert!(head_seen && !end_stream);
                                assert!(data.len() <= 3);
                                prefix.extend_from_slice(&data);
                            }
                            None => {},
                            other => panic!("router must echo live DATA before upload EOF: {other:?}"),
                        }
                    }
                    assert_eq!(prefix, b"prefix-");
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                    assert_eq!(dropped.load(Ordering::SeqCst), 0);
                    if reset {
                        client.connection.reset_stream(stream, ErrorCode::Cancel);
                        client.flush().await;
                    } else {
                        client.data(stream, Bytes::from_static(b"tail"), false).await;
                        client.connection.send_headers(stream, vec![Header::new("x-upload", "complete")], true).unwrap();
                        client.flush().await;
                        let mut tail = Vec::new();
                        loop {
                            match client.receive().await.0 {
                                Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                                    assert_eq!(stream_id, stream);
                                    assert!(!end_stream, "trailers own the final response boundary");
                                    tail.extend_from_slice(&data);
                                }
                                Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                                    assert_eq!(stream_id, stream);
                                    assert!(end_stream);
                                    assert_eq!(headers, vec![Header::new("x-upload", "complete")]);
                                    break;
                                }
                                None => {},
                                other => panic!("router must preserve trailing headers after DATA: {other:?}"),
                            }
                        }
                        assert_eq!(tail, b"tail");
                    }
                    wait_region_closed(&request).await;
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(dropped.load(Ordering::SeqCst), 1);
                    assert_eq!(cancelled.load(Ordering::SeqCst), reset);
                    assert_eq!(obligation_tests::assert_retired(
                        &runtime, &request, reset.then_some(ObligationAbortReason::Error),
                    ).await, credit);
                    client.survivor().await;
                    client
                }).await;
            });
        }
    }
}

fn counted_echo(calls: Arc<AtomicUsize>) -> impl asupersync::web::handler::Handler {
    AsyncCxFnHandler2::new(
        move |_cx: Cx, responder: Http2StreamResponder, body: StreamingRawBody| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                responder.body(
                    Response::empty(StatusCode::OK),
                    NonZeroUsize::MIN,
                    NonZeroUsize::new(3).unwrap(),
                    body,
                )
            }
        },
    )
}

#[test]
fn router_duplex_parts_enforce_route_nested_and_outer_limits_before_admission() {
    for workers in [1, 2] {
        run(workers, async {
            let calls = Arc::new(AtomicUsize::new(0));
            let nested = Router::new()
                .with_body_policy(RequestBodyPolicy::new().max_total_body_size(16))
                .route(
                    "/route",
                    post(counted_echo(Arc::clone(&calls)))
                        .with_body_policy(RequestBodyPolicy::new().max_total_body_size(8)),
                )
                .route(
                    "/nested",
                    post(counted_echo(Arc::clone(&calls)))
                        .with_body_policy(RequestBodyPolicy::new().max_total_body_size(64)),
                );
            let wide = Router::new()
                .with_body_policy(RequestBodyPolicy::new().max_total_body_size(64))
                .route(
                    "/outer",
                    post(counted_echo(Arc::clone(&calls)))
                        .with_body_policy(RequestBodyPolicy::new().max_total_body_size(128)),
                );
            let router = with_survivor(
                Router::new()
                    .without_default_trace()
                    .with_body_policy(RequestBodyPolicy::new().max_total_body_size(32))
                    .nest("/api", nested)
                    .nest("/wide", wide),
            );
            let (handler, listener_config) = router.into_http2_streaming_produced_parts(config());
            exercise_produced_with_config(
                handler,
                listener_config,
                Settings::client(),
                move |mut client, in_flight| async move {
                    for (path, declared) in
                        [("/api/route", 9), ("/api/nested", 17), ("/wide/outer", 33)]
                    {
                        let stream = client.open("POST", path, Some(declared), false).await;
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
                                        .find(|field| field.name == ":status")
                                        .map(|field| field.value);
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
                                other => {
                                    panic!("HEADERS-only policy refusal must return 413: {other:?}")
                                }
                            }
                        }
                        assert_eq!(status.as_deref(), Some("413"));
                        assert_eq!(
                            calls.load(Ordering::SeqCst),
                            0,
                            "no request-body extractor or producer is admitted"
                        );
                        assert_eq!(in_flight.load(Ordering::SeqCst), 0);
                        client.reset(stream, ErrorCode::NoError).await;
                        client.survivor().await;
                    }
                    // Admission remains available after all refusals, and the
                    // tightest route ceiling accepts an exactly bounded upload.
                    let stream = client.open("POST", "/api/route", Some(8), false).await;
                    client
                        .data(stream, Bytes::from_static(b"12345678"), true)
                        .await;
                    client.response(stream, "200", b"12345678").await;
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 1);
                    client.survivor().await;
                    client
                },
            )
            .await;
        });
    }
}

mod live_sse {
    use super::*;
    use asupersync::web::sse::{SseEvent, StreamingSse, StreamingSseError, StreamingSseSource};
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::task::Waker;

    const HEARTBEAT: &[u8] = b":router-idle\n\n";

    #[derive(Clone, Copy, Debug, Default)]
    struct SourceStats {
        polls: usize,
        pending: usize,
        events: usize,
        cancellations: usize,
        drops: usize,
    }

    #[derive(Default)]
    struct SourceState {
        events: VecDeque<Result<SseEvent, StreamingSseError>>,
        eof: bool,
        waker: Option<Waker>,
        request: Option<Cx>,
        stats: SourceStats,
    }

    #[derive(Clone, Default)]
    struct SourceControl(Arc<Mutex<SourceState>>);

    impl SourceControl {
        fn source(&self, request: Cx) -> LiveSource {
            let mut state = self.0.lock().unwrap();
            assert!(state.request.is_none(), "one source belongs to one request");
            state.request = Some(request.clone());
            LiveSource {
                control: self.clone(),
                request,
                // A live source needs Send, not Sync, even on the multiworker path.
                polls: Cell::new(0),
            }
        }

        fn push(&self, event: Result<SseEvent, StreamingSseError>) {
            let waker = {
                let mut state = self.0.lock().unwrap();
                assert!(!state.eof);
                state.events.push_back(event);
                state.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        fn finish(&self) {
            let waker = {
                let mut state = self.0.lock().unwrap();
                state.eof = true;
                state.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        fn stats(&self) -> SourceStats {
            self.0.lock().unwrap().stats
        }

        async fn wait_for(&self, ready: impl Fn(SourceStats) -> bool) -> Cx {
            poll_fn(|task| {
                let request = {
                    let state = self.0.lock().unwrap();
                    ready(state.stats)
                        .then(|| state.request.clone().expect("source was created"))
                };
                if let Some(request) = request {
                    Poll::Ready(request)
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await
        }
    }

    struct LiveSource {
        control: SourceControl,
        request: Cx,
        polls: Cell<usize>,
    }

    impl StreamingSseSource for LiveSource {
        fn next_event(&mut self, _cx: &Cx) -> Result<Option<SseEvent>, StreamingSseError> {
            panic!("a native live SSE bridge must use the nonblocking poll method");
        }

        fn poll_next_event(
            &mut self,
            cx: &Cx,
            task: &mut Context<'_>,
        ) -> Poll<Result<Option<SseEvent>, StreamingSseError>> {
            assert_eq!(cx.task_id(), self.request.task_id());
            assert_eq!(cx.region_id(), self.request.region_id());
            self.polls.set(self.polls.get() + 1);
            let mut state = self.control.0.lock().unwrap();
            state.stats.polls = self.polls.get();
            if let Some(event) = state.events.pop_front() {
                if event.is_ok() {
                    state.stats.events += 1;
                }
                Poll::Ready(event.map(Some))
            } else if state.eof {
                Poll::Ready(Ok(None))
            } else {
                state.stats.pending += 1;
                state.waker = Some(task.waker().clone());
                Poll::Pending
            }
        }

        fn cancel(&mut self) {
            let mut state = self.control.0.lock().unwrap();
            state.stats.cancellations += 1;
            state.events.clear();
        }
    }

    impl Drop for LiveSource {
        fn drop(&mut self) {
            let waker = {
                let mut state = self.control.0.lock().unwrap();
                state.stats.drops += 1;
                state.waker.take()
            };
            drop(waker);
        }
    }

    fn router(
        control: SourceControl,
        heartbeat: bool,
        event_limit: usize,
        total_limit: usize,
    ) -> Router {
        with_survivor(
            Router::new()
                .without_default_trace()
                .route("/probe", get(FnHandler::new(|| StatusCode::NO_CONTENT)))
                .route(
                    "/events",
                    get(AsyncCxFnHandler1::<_, Http2StreamResponder>::new(
                        move |request: Cx, responder: Http2StreamResponder| {
                            let source = control.source(request);
                            async move {
                                let stream = StreamingSse::from_source(source)
                                    .max_event_bytes(event_limit)
                                    .max_total_bytes(total_limit)
                                    .heartbeat_comment("router-idle")
                                    .heartbeat_interval(
                                        heartbeat.then_some(Duration::from_millis(10)),
                                    );
                                let mut response = responder
                                    .sse(stream, NonZeroUsize::MIN)
                                    .header("x-live-sse", "router");
                                response.append_set_cookie("first=one; Path=/");
                                response.append_set_cookie("second=two; Path=/");
                                response
                            }
                        },
                    )),
                ),
        )
    }

    async fn response_head(client: &mut Client, stream: u32, suppressed: bool) {
        loop {
            match client.receive().await.0 {
                Some(ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert_eq!(end_stream, suppressed);
                    for (name, value) in [
                        (":status", "200"),
                        ("content-type", "text/event-stream"),
                        ("cache-control", "no-cache"),
                        ("x-live-sse", "router"),
                    ] {
                        assert!(headers.iter().any(|h| h.name == name && h.value == value));
                    }
                    assert!(!headers.iter().any(|h| {
                        matches!(
                            h.name.as_str(),
                            "connection" | "transfer-encoding" | "content-length"
                        )
                    }));
                    let cookies: Vec<_> = headers
                        .iter()
                        .filter(|h| h.name == "set-cookie")
                        .map(|h| h.value.as_str())
                        .collect();
                    assert_eq!(cookies, ["first=one; Path=/", "second=two; Path=/"]);
                    return;
                }
                None => {}
                event => panic!("SSE must publish its response head before DATA: {event:?}"),
            }
        }
    }

    async fn data(client: &mut Client, stream: u32, limit: usize) -> (Bytes, bool) {
        loop {
            match client.receive().await.0 {
                Some(ReceivedFrame::Data {
                    stream_id,
                    data,
                    end_stream,
                }) => {
                    assert_eq!(stream_id, stream);
                    assert!(data.len() <= limit, "SSE DATA must respect its event bound");
                    return (data, end_stream);
                }
                None => {}
                event => panic!("expected live SSE DATA, got {event:?}"),
            }
        }
    }

    #[test]
    fn router_sse_heartbeats_while_pending_then_preserves_events_and_clean_eof() {
        for workers in [1, 2] {
            run(workers, async {
                let cx = Cx::current().unwrap();
                let control = SourceControl::default();
                let first = SseEvent::default().event("update").data("alpha").id("one");
                let second = SseEvent::default().data("beta\nnext").id("two");
                let expected = format!("{first}{second}");
                let router = router(control.clone(), true, 64, expected.len());
                exercise_produced(
                    router.into_http2_streaming_produced_handler(),
                    Settings::client(),
                    move |mut client, in_flight| async move {
                        let stream = client.open("GET", "/events", None, true).await;
                        let request = control.wait_for(|stats| stats.pending > 0).await;
                        assert_ne!(request.region_id(), cx.region_id());
                        assert_ne!(request.task_id(), cx.task_id());
                        response_head(&mut client, stream, false).await;
                        let (heartbeat, end) = data(&mut client, stream, 64).await;
                        assert_eq!(&heartbeat[..], HEARTBEAT);
                        assert!(!end);
                        assert_eq!(control.stats().events, 0);
                        assert_eq!(control.stats().drops, 0);
                        assert_eq!(in_flight.load(Ordering::SeqCst), 1);

                        control.push(Ok(first));
                        control.push(Ok(second));
                        control.finish();
                        let mut body = heartbeat.to_vec();
                        loop {
                            let (chunk, end) = data(&mut client, stream, 64).await;
                            body.extend_from_slice(&chunk);
                            if end {
                                break;
                            }
                        }
                        let body = String::from_utf8(body).unwrap();
                        assert_eq!(body.replace(":router-idle\n\n", ""), expected);
                        wait_region_closed(&request).await;
                        wait_requests_drained(&in_flight).await;
                        let stats = control.stats();
                        assert_eq!(stats.events, 2);
                        assert_eq!(stats.cancellations, 0);
                        assert_eq!(stats.drops, 1);
                        assert!(!cx.is_cancel_requested());
                        client.survivor().await;
                        client
                    },
                )
                .await;
            });
        }
    }

    #[test]
    fn router_sse_peer_credit_bounds_source_pacing_and_reset_reclaims_pending_send() {
        for workers in [1, 2] {
            run(workers, async {
                let control = SourceControl::default();
                for index in 0..8 {
                    control.push(Ok(SseEvent::default().data(index.to_string())));
                }
                let first = SseEvent::default().data("0").to_string();
                let router = router(control.clone(), false, 64, 1024);
                let mut settings = Settings::client();
                settings.initial_window_size = 0;
                exercise_produced(
                    router.into_http2_streaming_produced_handler(),
                    settings,
                    move |mut client, in_flight| async move {
                        let stream = client.open("GET", "/events", None, true).await;
                        response_head(&mut client, stream, false).await;
                        let request = control.wait_for(|stats| stats.events >= 2).await;
                        let probe = client.open("GET", "/probe", None, true).await;
                        client.response(probe, "204", b"").await;
                        assert_eq!(
                            control.stats().events,
                            2,
                            "capacity one retains one committed and one pending SSE event"
                        );
                        assert_eq!(control.stats().drops, 0);
                        client
                            .connection
                            .send_stream_window_update(stream, u32::try_from(first.len()).unwrap())
                            .unwrap();
                        client.flush().await;
                        let (chunk, end) = data(&mut client, stream, 64).await;
                        assert_eq!(&chunk[..], first.as_bytes());
                        assert!(!end);
                        control.wait_for(|stats| stats.events >= 3).await;
                        let probe = client.open("GET", "/probe", None, true).await;
                        client.response(probe, "204", b"").await;
                        assert_eq!(control.stats().events, 3);

                        client.connection.reset_stream(stream, ErrorCode::Cancel);
                        client.flush().await;
                        wait_region_closed(&request).await;
                        wait_requests_drained(&in_flight).await;
                        let stats = control.stats();
                        assert_eq!(stats.events, 3, "reset must not pull the remaining source");
                        assert_eq!(stats.cancellations, 1);
                        assert_eq!(stats.drops, 1);
                        assert!(request.is_cancel_requested());
                        // The sibling needs its own DATA credit under these peer settings.
                        let survivor = client.open("GET", "/survivor", None, true).await;
                        client
                            .connection
                            .send_stream_window_update(survivor, 8)
                            .unwrap();
                        client.flush().await;
                        client.response(survivor, "200", b"survived").await;
                        client
                    },
                )
                .await;
            });
        }
    }

    #[test]
    fn router_sse_idle_source_is_retired_by_peer_reset_or_request_cancellation() {
        for workers in [1, 2] {
            for peer_reset in [false, true] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let control = SourceControl::default();
                    let router = router(control.clone(), false, 64, 1024);
                    exercise_produced(
                        router.into_http2_streaming_produced_handler(),
                        Settings::client(),
                        move |mut client, in_flight| async move {
                            let stream = client.open("GET", "/events", None, true).await;
                            let request = control.wait_for(|stats| stats.pending > 0).await;
                            response_head(&mut client, stream, false).await;
                            client.survivor().await;
                            assert_eq!(control.stats().events, 0);
                            assert_eq!(control.stats().drops, 0);
                            if peer_reset {
                                client.connection.reset_stream(stream, ErrorCode::Cancel);
                                client.flush().await;
                            } else {
                                request.cancel_with(CancelKind::User, Some("cancel idle SSE"));
                                client.reset(stream, ErrorCode::InternalError).await;
                            }
                            wait_region_closed(&request).await;
                            wait_requests_drained(&in_flight).await;
                            let stats = control.stats();
                            assert_eq!(stats.events, 0);
                            assert_eq!(stats.cancellations, 1);
                            assert_eq!(stats.drops, 1);
                            assert!(request.is_cancel_requested());
                            assert!(!cx.is_cancel_requested());
                            client.survivor().await;
                            client
                        },
                    )
                    .await;
                });
            }
        }
    }

    #[test]
    fn router_sse_head_cancels_and_drops_source_without_polling_it() {
        for workers in [1, 2] {
            run(workers, async {
                let cx = Cx::current().unwrap();
                let control = SourceControl::default();
                let router = router(control.clone(), true, 64, 1024);
                exercise_produced(
                    router.into_http2_streaming_produced_handler(),
                    Settings::client(),
                    move |mut client, in_flight| async move {
                        let stream = client.open("HEAD", "/events", None, true).await;
                        response_head(&mut client, stream, true).await;
                        let request = control.wait_for(|stats| stats.drops == 1).await;
                        wait_region_closed(&request).await;
                        wait_requests_drained(&in_flight).await;
                        let stats = control.stats();
                        assert_eq!(stats.polls, 0);
                        assert_eq!(stats.pending, 0);
                        assert_eq!(stats.events, 0);
                        assert_eq!(stats.cancellations, 1);
                        assert_eq!(stats.drops, 1);
                        assert!(!cx.is_cancel_requested());
                        client.survivor().await;
                        client
                    },
                )
                .await;
            });
        }
    }

    #[test]
    fn router_sse_source_and_limit_failures_flush_prefix_then_reset_without_success_eof() {
        for workers in [1, 2] {
            for failure in ["source", "event_limit", "total_limit"] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let control = SourceControl::default();
                    let first = SseEvent::default().data("prefix");
                    let expected = first.to_string();
                    control.push(Ok(first));
                    control.push(if failure == "source" {
                        Err(StreamingSseError::Producer("source failed".to_owned()))
                    } else {
                        Ok(SseEvent::default().data("second event exceeds the selected limit"))
                    });
                    let event_limit = if failure == "event_limit" {
                        expected.len()
                    } else {
                        64
                    };
                    let total_limit = if failure == "total_limit" {
                        expected.len()
                    } else {
                        1024
                    };
                    let router = router(control.clone(), false, event_limit, total_limit);
                    exercise_produced(
                        router.into_http2_streaming_produced_handler(),
                        Settings::client(),
                        move |mut client, in_flight| async move {
                            let stream = client.open("GET", "/events", None, true).await;
                            response_head(&mut client, stream, false).await;
                            let mut prefix = Vec::new();
                            loop {
                                match client.receive().await.0 {
                                    Some(ReceivedFrame::Data {
                                        stream_id,
                                        data,
                                        end_stream,
                                    }) => {
                                        assert_eq!(stream_id, stream);
                                        assert!(!end_stream, "failed SSE must never publish EOF");
                                        assert!(data.len() <= event_limit);
                                        prefix.extend_from_slice(&data);
                                    }
                                    Some(ReceivedFrame::Reset {
                                        stream_id,
                                        error_code,
                                    }) => {
                                        assert_eq!(stream_id, stream);
                                        assert_eq!(error_code, ErrorCode::InternalError);
                                        break;
                                    }
                                    None => {}
                                    event => panic!("unexpected failed SSE response: {event:?}"),
                                }
                            }
                            assert_eq!(prefix, expected.as_bytes());
                            let request = control.wait_for(|stats| stats.drops == 1).await;
                            wait_region_closed(&request).await;
                            wait_requests_drained(&in_flight).await;
                            assert_eq!(control.stats().cancellations, 1);
                            assert!(!cx.is_cancel_requested());
                            client.survivor().await;
                            client
                        },
                    )
                    .await;
                });
            }
        }
    }
}
