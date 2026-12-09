//! Ordinary CONNECT uses a trusted destination and the Router's middleware.

use super::*;
use asupersync::http::h1::stream::RequestHead;
use asupersync::http::h1::types::{Method, Version};
use asupersync::web::extract::Request;
use asupersync::web::middleware::{
    AuthLayer, AuthPolicy, HeaderOverwrite, SetResponseHeaderLayer,
};
use asupersync::web::{
    AsyncCxFnHandler3, FromRequestParts, Http2ConnectTarget, Http2StreamResponder,
};
use std::num::NonZeroU64;

async fn open_connect(client: &mut Client, target: &str, authorized: bool, end: bool) -> u32 {
    let mut headers = vec![
        Header::new(":method", "CONNECT"),
        Header::new(":authority", target),
    ];
    if authorized {
        headers.push(Header::new("authorization", "Bearer tunnel-token"));
    }
    let stream = client.connection.open_stream(headers, end).unwrap();
    client.flush().await;
    stream
}

async fn response_head(client: &mut Client, stream: u32, status: &str) -> (Vec<Header>, bool) {
    loop {
        match client.receive().await.0 {
            Some(ReceivedFrame::Headers { stream_id, headers, end_stream }) => {
                assert_eq!(stream_id, stream);
                assert!(headers.iter().any(|h| h.name == ":status" && h.value == status));
                return (headers, end_stream);
            }
            None => {}
            event => panic!("expected CONNECT response head: {event:?}"),
        }
    }
}

async fn response_data(client: &mut Client, stream: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        match client.receive().await.0 {
            Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                assert_eq!(stream_id, stream);
                bytes.extend_from_slice(&data);
                if end_stream {
                    return bytes;
                }
            }
            None => {}
            event => panic!("expected CONNECT response data: {event:?}"),
        }
    }
}

#[test]
fn router_connect_authenticates_and_streams_validated_targets_before_input_eof() {
    for workers in [1, 2] {
        run(workers, async move {
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let router = with_survivor(
                Router::new()
                    .without_default_trace()
                    .connect_tunnel(AsyncCxFnHandler3::new(
                        move |_cx: Cx, target: Http2ConnectTarget,
                              responder: Http2StreamResponder, body: StreamingRawBody| {
                            handler_calls.fetch_add(1, Ordering::SeqCst);
                            async move {
                                if target.authority() != "allowed.example:443" {
                                    return Response::new(StatusCode::FORBIDDEN, "destination refused");
                                }
                                responder.body(
                                    Response::empty(StatusCode::OK)
                                        .header("x-connect-target", target.authority()),
                                    NonZeroUsize::MIN,
                                    NonZeroUsize::new(3).unwrap(),
                                    body,
                                )
                            }
                        },
                    ))
                    .layer(AuthLayer::new(AuthPolicy::exact_bearer("tunnel-token")))
                    .layer(SetResponseHeaderLayer::new(
                        "x-tunnel-middleware", "present", HeaderOverwrite::Always,
                    )),
            );
            let tunnel_config = config().with_connect_tunnels(NonZeroU64::new(64).unwrap());
            let (handler, tunnel_config) = router.into_http2_streaming_produced_parts(tunnel_config);
            exercise_produced_with_config(
                handler, tunnel_config, Settings::client(),
                move |mut client, in_flight| async move {
                    // Service Host policy allows localhost. CONNECT destinations
                    // are separately authorized by the application.
                    let denied = open_connect(&mut client, "allowed.example:443", false, true).await;
                    let (headers, ended) = response_head(&mut client, denied, "401").await;
                    assert!(headers.iter().any(|h| h.name == "x-tunnel-middleware" && h.value == "present"));
                    if !ended {
                        response_data(&mut client, denied).await;
                    }
                    assert_eq!(calls.load(Ordering::SeqCst), 0);

                    let refused = open_connect(&mut client, "denied.example:443", true, true).await;
                    let (_, ended) = response_head(&mut client, refused, "403").await;
                    assert!(!ended);
                    assert_eq!(response_data(&mut client, refused).await, b"destination refused");

                    let stream = open_connect(&mut client, "allowed.example:443", true, false).await;
                    let (headers, ended) = response_head(&mut client, stream, "200").await;
                    assert!(!ended, "producer must be admitted before input EOF");
                    assert!(headers.iter().any(|h| h.name == "x-connect-target" && h.value == "allowed.example:443"));
                    assert!(headers.iter().any(|h| h.name == "x-tunnel-middleware" && h.value == "present"));
                    assert!(!headers.iter().any(|h| h.name == "content-length" || h.name == "transfer-encoding"));

                    client.data(stream, Bytes::from_static(b"hello"), false).await;
                    let mut prefix = Vec::new();
                    while prefix.len() < 5 {
                        match client.receive().await.0 {
                            Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                                assert_eq!(stream_id, stream);
                                assert!(!end_stream);
                                assert!(data.len() <= 3);
                                prefix.extend_from_slice(&data);
                            }
                            None => {}
                            event => panic!("expected live tunnel prefix: {event:?}"),
                        }
                    }
                    assert_eq!(prefix, b"hello");
                    client.survivor().await;
                    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
                    client.data(stream, Bytes::from_static(b"-tail"), true).await;
                    assert_eq!(response_data(&mut client, stream).await, b"-tail");
                    wait_requests_drained(&in_flight).await;
                    assert_eq!(calls.load(Ordering::SeqCst), 2);
                    client.survivor().await;
                    client
                },
            ).await;
        });
    }
}

#[test]
fn router_connect_cannot_be_selected_by_forged_headers_or_public_wire_construction() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let router = Router::new()
                .without_default_trace()
                .connect_tunnel(FnHandler::new(move || {
                    handler_calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }))
                .fallback(FnHandler::new(|| Response::new(StatusCode::NOT_FOUND, "fallback")));
            for method in ["CONNECT", "GET"] {
                let request = Request::new(method, "allowed.example:443")
                    .with_header("host", "allowed.example:443")
                    .with_header(":authority", "allowed.example:443")
                    .with_header("x-connect-authority", "allowed.example:443");
                assert!(Http2ConnectTarget::from_request_parts(&request).is_err());
                let response = router.handle_with_cx(&cx, request).await;
                assert_eq!(response.status, StatusCode::NOT_FOUND);
            }
            let head = RequestHead {
                method: Method::Connect,
                uri: "allowed.example:443".to_owned(),
                version: Version::Http2,
                headers: vec![("host".to_owned(), "allowed.example:443".to_owned())],
            };
            let (writer, request) = StreamingServerRequest::channel(head, &cx, 1);
            assert_eq!(request.connect_authority(), None);
            drop(writer);
            let response = router.handle_http2_streaming_request_with_cx(&cx, request).await;
            assert_eq!(response.status, 404);
            assert_eq!(response.body, b"fallback");
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        });
    }
}

#[test]
fn router_connect_paired_admission_preserves_tighter_application_and_router_limits() {
    for workers in [1, 2] {
        run(workers, async {
            let calls = Arc::new(AtomicUsize::new(0));
            let handler_calls = Arc::clone(&calls);
            let router = with_survivor(Router::new()
                .without_default_trace()
                .with_body_policy(RequestBodyPolicy::new().max_total_body_size(4))
                .route(
                    "/*",
                    post(FnHandler::new(|| StatusCode::NOT_FOUND))
                        .with_body_policy(RequestBodyPolicy::new().max_total_body_size(0)),
                )
                .connect_tunnel(AsyncCxFnHandler3::new(
                    move |_cx: Cx, _target: Http2ConnectTarget,
                          responder: Http2StreamResponder, body: StreamingRawBody| {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                        async move {
                            responder.body(
                                Response::empty(StatusCode::OK),
                                NonZeroUsize::MIN,
                                NonZeroUsize::new(2).unwrap(),
                                body,
                            )
                        }
                    },
                )));
            let config = config()
                .with_connect_tunnels(NonZeroU64::new(64).unwrap())
                .with_request_body_policy(|head| {
                    if head.method == Method::Connect && head.uri != "allowed.example:443" {
                        Err(H1Response::new(403, "Forbidden", b"admission refused".to_vec()))
                    } else {
                        Ok(Some(3))
                    }
                });
            let (handler, config) = router.into_http2_streaming_produced_parts(config);
            exercise_produced_with_config(handler, config, Settings::client(), move |mut client, in_flight| async move {
                let refused = open_connect(&mut client, "denied.example:443", false, true).await;
                client.response(refused, "403", b"admission refused").await;
                assert_eq!(calls.load(Ordering::SeqCst), 0, "pre-admission refusal must not create a handler");
                let stream = open_connect(&mut client, "allowed.example:443", false, false).await;
                assert!(!response_head(&mut client, stream, "200").await.1);
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                // The unrelated zero-byte wildcard route cannot constrain an
                // authority-form CONNECT. Three bytes must traverse the real
                // tunnel before testing the tighter application policy.
                client.data(stream, Bytes::from_static(b"abc"), false).await;
                let mut prefix = Vec::new();
                while prefix.len() < 3 {
                    match client.receive().await.0 {
                        Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                            assert_eq!(stream_id, stream);
                            assert!(!end_stream);
                            prefix.extend_from_slice(&data);
                        }
                        None => {}
                        event => panic!("expected admitted tunnel prefix: {event:?}"),
                    }
                }
                assert_eq!(prefix, b"abc");
                // Four bytes fit the Router and tunnel caps but exceed the
                // earlier application policy. Paired Router admission cannot
                // replace or loosen that existing policy.
                client.data(stream, Bytes::from_static(b"d"), false).await;
                client.reset(stream, ErrorCode::EnhanceYourCalm).await;
                wait_requests_drained(&in_flight).await;
                client.survivor().await;
                client
            }).await;
        });
    }
}
