//! Authenticated HTTP/3 and Router composition over real loopback UDP.

#![cfg(all(feature = "http3", feature = "tls"))]
#![allow(missing_docs)]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use std::future::Future;
use std::io::BufReader;
#[cfg(feature = "test-internals")]
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use asupersync::bytes::Bytes;
use asupersync::cx::Cx;
use asupersync::http::h3::{
    NativeH3Client, NativeH3ClientConfig, NativeH3ClientError, NativeH3ClientResponse,
    NativeH3ClientResponseSummary,
};
use asupersync::http::h3_native::{H3PseudoHeaders, H3RequestHead, H3ResponseHead, H3Settings};
use asupersync::http::h3_quic::{NativeH3Event, NativeH3Session};
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config, server_config,
};
use asupersync::net::quic_native::{
    ManagedEndpointConfig, ManagedEndpointError, ManagedQuicEndpoint, NativeQuicConnectionConfig,
    NativeQuicUdpConnection, NativeQuicUdpConnectionError, QuicConnection, QuicUdpEndpoint,
    QuicUdpEndpointConfig,
};
use asupersync::types::{CancelKind, CancelReason};
#[cfg(feature = "test-internals")]
use asupersync::web::{
    AsyncCxFnHandler1, Http3StreamResponder, NativeH3ProducedEvent, NativeH3RouterProducedDispatch,
};
use asupersync::web::{
    FnHandler, NativeH3Router, NativeH3RouterEvent, NativeH3RouterIngress, Response, Router,
    StatusCode, post,
};
use futures_lite::future::{block_on, zip};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

const H3_ALPN: &[u8] = b"h3";
const OTHER_ALPN: &[u8] = b"hq-29";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[path = "quic_h3_live_udp/tunnel.rs"]
mod owned_native_h3_tunnel;

// Canonical test CA + leaf chain. The leaf has SAN DNS:localhost and the
// serverAuth EKU; the client trusts only this CA, so the test crosses WebPKI's
// real chain/hostname/signature verifier without a skip-verify path.
const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWigAwIBAgIUTQyiZ96ufyKHVqRYRZBXpRQABGMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAUMRIwEAYDVQQDDAlhdHBxLXRlc3QwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBbxlDvlrJDWhuXLXcrwcK4\n\
eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hdo4GSMIGPMBoGA1UdEQQTMBGCCWxv\n\
Y2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA\n\
MA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUTWWIxYJyvXlJNVcDd8An36rhuMQw\n\
HwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNzvtYwCgYIKoZIzj0EAwIDRwAw\n\
RAIgOkNWPyvljX7zxCWN9sJ/rpX7XV5ubXvNrPdV70sF8oECIGtMuJr6XEmcump1\n\
YuX2YYZ2gAU6aNU/up/PediXcN5u\n\
-----END CERTIFICATE-----\n";

const LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpE59cRbMDhBIZaha\n\
UPAvB8O86PWbkhxy/8cx/FrSa1ShRANCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBb\n\
xlDvlrJDWhuXLXcrwcK4eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hd\n\
-----END PRIVATE KEY-----\n";

const CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBlDCCATugAwIBAgIUYOTxo/FMMZjqCnJT+IDmJ2BNux0wCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAXMRUwEwYDVQQDDAxhdHBxLXRlc3QtY2EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAASAsNg5paEJFgZwYGu7aCzsZYPyDyjzzcT7fi3O5JHGW0xA\n\
pTqjgqykWTDkyfwdITXWXIfrx2D2+QwoGXOV4OFSo2MwYTAdBgNVHQ4EFgQUG872\n\
eUJJNl9C6SZHmR9sCRNzvtYwHwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNz\n\
vtYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID\n\
RwAwRAIgFLcs0Qdsy190QfKzpvLj28srfpw6wZ2PURF20N+twm8CIFZMWnG65VsE\n\
WkX8ykcdUfalGtZ1XFOTo+aaWs+3gyI1\n\
-----END CERTIFICATE-----\n";

fn parse_one_cert(pem: &str) -> CertificateDer<'static> {
    CertificateDer::pem_reader_iter(&mut BufReader::new(pem.as_bytes()))
        .next()
        .expect("one certificate")
        .expect("valid certificate PEM")
}

fn leaf_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::pem_reader_iter(&mut BufReader::new(LEAF_KEY_PEM.as_bytes()))
        .next()
        .transpose()
        .expect("read private key PEM")
        .expect("one private key")
}

fn connection_config() -> NativeQuicConnectionConfig {
    NativeQuicConnectionConfig {
        max_local_bidi: 16,
        max_local_uni: 8,
        send_window: 1 << 18,
        recv_window: 1 << 18,
        connection_send_limit: 4 << 20,
        connection_recv_limit: 4 << 20,
        ..NativeQuicConnectionConfig::default()
    }
}

fn transport_parameters(config: NativeQuicConnectionConfig) -> Vec<u8> {
    let parameters = TransportParameters {
        max_udp_payload_size: Some(1_200),
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_stream_data_uni: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        initial_max_streams_uni: Some(config.max_local_uni),
        disable_active_migration: true,
        max_datagram_frame_size: Some(config.max_datagram_frame_size as u64),
        ..TransportParameters::default()
    };
    let mut encoded = Vec::new();
    parameters
        .encode(&mut encoded)
        .expect("encode RFC 9000 transport parameters");
    encoded
}

async fn live_pair(
    cx: &Cx,
    negotiated_alpn: &[u8],
    required_alpn: &[u8],
) -> (
    Result<(NativeQuicUdpConnection, NativeH3Session), NativeQuicUdpConnectionError>,
    Result<NativeQuicUdpConnection, NativeQuicUdpConnectionError>,
) {
    let (client, server) =
        live_pair_with_client_session(cx, negotiated_alpn, required_alpn, true).await;
    (
        client
            .map(|(connection, session)| (connection, session.expect("requested client session"))),
        server,
    )
}

async fn live_pair_with_client_session(
    cx: &Cx,
    negotiated_alpn: &[u8],
    required_alpn: &[u8],
    initialize_client_session: bool,
) -> (
    Result<(NativeQuicUdpConnection, Option<NativeH3Session>), NativeQuicUdpConnectionError>,
    Result<NativeQuicUdpConnection, NativeQuicUdpConnectionError>,
) {
    let udp_config = QuicUdpEndpointConfig {
        max_packet_size: 16_384,
        ..QuicUdpEndpointConfig::default()
    };
    let client_endpoint = QuicUdpEndpoint::bind(
        cx,
        "127.0.0.1:0".parse().expect("client bind address"),
        udp_config.clone(),
    )
    .await
    .expect("bind client UDP endpoint");
    let server_endpoint = QuicUdpEndpoint::bind(
        cx,
        "127.0.0.1:0".parse().expect("server bind address"),
        udp_config,
    )
    .await
    .expect("bind server UDP endpoint");
    let server_addr = server_endpoint.local_addr();

    let protocols = vec![negotiated_alpn.to_vec()];
    let client_tls = client_config(vec![parse_one_cert(CA_CERT_PEM)], protocols.clone())
        .expect("client TLS config");
    let server_tls = server_config(vec![parse_one_cert(LEAF_CERT_PEM)], leaf_key(), protocols)
        .expect("server TLS config");
    let client_connection_config = connection_config();
    let server_connection_config = connection_config();
    let client_driver = QuicHandshakeDriver::client(
        client_tls,
        ServerName::try_from("localhost").expect("server name"),
        transport_parameters(client_connection_config),
    )
    .expect("client handshake driver");
    let server_driver =
        QuicHandshakeDriver::server(server_tls, transport_parameters(server_connection_config))
            .expect("server handshake driver");

    let initial_dcid =
        ConnectionId::new(b"h3-init1").expect("valid initial destination connection ID");
    let client_cid = ConnectionId::new(b"h3-cli01").expect("valid client source connection ID");
    let server_cid = ConnectionId::new(b"h3-srv01").expect("valid server source connection ID");

    let client = async {
        let mut connection = NativeQuicUdpConnection::connect(
            cx,
            client_endpoint,
            server_addr,
            client_driver,
            initial_dcid,
            client_cid,
            client_connection_config,
            required_alpn,
        )
        .await?;
        let session = if initialize_client_session {
            let mut session = NativeH3Session::client();
            session
                .initialize(cx, connection.connection_mut(), H3Settings::default())
                .map_err(|error| NativeQuicUdpConnectionError::Packet(error.to_string()))?;
            connection.flush(cx).await?;
            Some(session)
        } else {
            None
        };
        Ok((connection, session))
    };
    zip(
        client,
        NativeQuicUdpConnection::accept(
            cx,
            server_endpoint,
            server_driver,
            initial_dcid,
            server_cid,
            server_connection_config,
            required_alpn,
        ),
    )
    .await
}

fn drain_h3_events(
    cx: &Cx,
    session: &mut NativeH3Session,
    connection: &mut QuicConnection,
) -> Vec<NativeH3Event> {
    let mut events = Vec::new();
    while let Some(event) = session
        .next_event(cx, connection)
        .expect("decode live HTTP/3 event")
    {
        events.push(event);
    }
    events
}

/// Drives `connection` until it has received something.
///
/// A single `drive_io_once` need not look at the socket: while a loss timer is
/// due, it serves that timer and returns. On loopback the timer runs out a few
/// tens of milliseconds after the last packet, so a test that is not scheduled
/// for a moment finds it due although the packet it waits for has arrived.
async fn receive_some(cx: &Cx, connection: &mut NativeQuicUdpConnection, what: &str) {
    let started = Instant::now();
    while connection
        .drive_io_once(cx, IO_TIMEOUT)
        .await
        .unwrap_or_else(|error| panic!("{what}: {error}"))
        .packets_received
        == 0
    {
        assert!(started.elapsed() < IO_TIMEOUT, "{what}: nothing arrived");
    }
}

#[test]
fn authenticated_h3_router_request_response_crosses_real_udp() {
    block_on(async {
        let cx = Cx::for_testing();
        let (client, server) = live_pair(&cx, H3_ALPN, H3_ALPN).await;
        let (mut client, mut client_h3) = client.expect("authenticated client live handle");
        let mut server = server.expect("authenticated server live handle");

        assert_eq!(client.negotiated_alpn(), H3_ALPN);
        assert_eq!(server.negotiated_alpn(), H3_ALPN);
        assert_eq!(client.peer_addr(), server.local_addr());
        assert_eq!(server.peer_addr(), client.local_addr());
        assert_eq!(client.peer_connection_id(), server.local_connection_id());
        assert_eq!(server.peer_connection_id(), client.local_connection_id());

        let mut server_h3 = NativeH3Session::server();
        server_h3
            .initialize(&cx, server.connection_mut(), H3Settings::default())
            .expect("initialize server HTTP/3 session");

        let initial_progress = server
            .drive_io_once(&cx, IO_TIMEOUT)
            .await
            .expect("server receives early client SETTINGS");
        assert!(initial_progress.packets_received > 0);
        assert!(
            initial_progress.early_packets_replayed > 0,
            "client SETTINGS sent immediately after connect must survive server accept"
        );
        assert_eq!(
            drain_h3_events(&cx, &mut server_h3, server.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );
        receive_some(&cx, &mut client, "client receives server SETTINGS").await;
        assert_eq!(
            drain_h3_events(&cx, &mut client_h3, client.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );

        let handler_calls = Arc::new(AtomicUsize::new(0));
        let calls_for_handler = Arc::clone(&handler_calls);
        let router = Router::new()
            .route(
                "/live",
                post(FnHandler::new(move || {
                    calls_for_handler.fetch_add(1, Ordering::SeqCst);
                    let mut response = Response::new(StatusCode::OK, "live-h3-response");
                    response.set_header("x-live-udp", "yes");
                    response
                })),
            )
            .without_default_trace();
        let mut bridge = NativeH3Router::new(router);
        let request_head = H3RequestHead::new(
            H3PseudoHeaders {
                method: Some("POST".to_string()),
                scheme: Some("https".to_string()),
                authority: Some("localhost".to_string()),
                path: Some("/live?transport=udp".to_string()),
                ..H3PseudoHeaders::default()
            },
            vec![("content-type".to_string(), "text/plain".to_string())],
        )
        .expect("valid live request head");
        let request_stream = client_h3
            .send_request(
                &cx,
                client.connection_mut(),
                &request_head,
                Bytes::from_static(b"live-request"),
            )
            .expect("queue live HTTP/3 request");

        assert!(client.flush(&cx).await.expect("flush live request") > 0);
        receive_some(&cx, &mut server, "server receives live request").await;
        let server_events = drain_h3_events(&cx, &mut server_h3, server.connection_mut());
        assert!(server_events.iter().any(|event| matches!(
            event,
            NativeH3Event::RequestHeaders { stream_id, head }
                if *stream_id == request_stream && head == &request_head
        )));
        assert!(server_events.iter().any(|event| matches!(
            event,
            NativeH3Event::Data { stream_id, bytes }
                if *stream_id == request_stream && bytes.as_ref() == b"live-request"
        )));

        let mut response_sent = false;
        for event in server_events {
            match bridge
                .ingest_event_with_cx(&cx, &mut server_h3, server.connection_mut(), event)
                .expect("ingest live H3 Router event")
            {
                NativeH3RouterIngress::Event(_) => {}
                NativeH3RouterIngress::Dispatch(dispatch) => {
                    let prepared = dispatch.run(&cx).await;
                    let completed = bridge
                        .complete_dispatch_with_cx(
                            &cx,
                            &mut server_h3,
                            server.connection_mut(),
                            &prepared,
                        )
                        .expect("queue Router response on live H3 stream");
                    assert_eq!(
                        completed,
                        NativeH3RouterEvent::ResponseSent {
                            stream_id: request_stream,
                            status: 200,
                        }
                    );
                    response_sent = true;
                }
                _ => panic!("unexpected future NativeH3RouterIngress variant"),
            }
        }
        assert!(
            response_sent,
            "request FIN must dispatch the Router handler"
        );
        assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

        assert!(server.flush(&cx).await.expect("flush Router response") > 0);
        receive_some(&cx, &mut client, "client receives Router response").await;
        let response_events = drain_h3_events(&cx, &mut client_h3, client.connection_mut());
        let expected_head =
            H3ResponseHead::new(200, vec![("x-live-udp".to_string(), "yes".to_string())])
                .expect("valid expected response head");
        assert_eq!(
            response_events,
            vec![
                NativeH3Event::ResponseHeaders {
                    stream_id: request_stream,
                    head: expected_head,
                },
                NativeH3Event::Data {
                    stream_id: request_stream,
                    bytes: Bytes::from_static(b"live-h3-response"),
                },
                NativeH3Event::Finished {
                    stream_id: request_stream,
                },
            ]
        );
    });
}

#[test]
#[cfg(feature = "test-internals")]
fn authenticated_h3_produced_response_obeys_live_udp_credit_and_quiesces() {
    const FRAME_BYTES: usize = 64 * 1024;
    const BODY_FRAMES: usize = 64;
    const BODY_BYTES: usize = FRAME_BYTES * BODY_FRAMES;
    const FRAME_WIRE_BUDGET: u64 = FRAME_BYTES as u64 + 16;
    const STREAM_WINDOW: u64 = 2 * FRAME_BYTES as u64;
    const CONNECTION_LIMIT: u64 = (4 << 20) + (4 * FRAME_BYTES) as u64;
    const DRIVE_STEP: Duration = Duration::from_millis(250);

    block_on(async {
        let cx = Cx::for_testing();
        let (client, server) = live_pair(&cx, H3_ALPN, H3_ALPN).await;
        let (mut client, mut client_h3) = client.expect("authenticated client live handle");
        let mut server = server.expect("authenticated server live handle");
        let mut server_h3 = NativeH3Session::server();
        server_h3
            .initialize(&cx, server.connection_mut(), H3Settings::default())
            .expect("initialize server HTTP/3 session");

        receive_some(&cx, &mut server, "server receives early client SETTINGS").await;
        assert_eq!(
            drain_h3_events(&cx, &mut server_h3, server.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );
        receive_some(&cx, &mut client, "client receives server SETTINGS").await;
        assert_eq!(
            drain_h3_events(&cx, &mut client_h3, client.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );

        let attempted_bytes = Arc::new(AtomicUsize::new(0));
        let committed_bytes = Arc::new(AtomicUsize::new(0));
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let peak_attempted_ahead = Arc::new(AtomicUsize::new(0));
        let peak_committed_ahead = Arc::new(AtomicUsize::new(0));
        let attempted_for_route = Arc::clone(&attempted_bytes);
        let committed_for_route = Arc::clone(&committed_bytes);
        let received_for_route = Arc::clone(&received_bytes);
        let peak_attempted_for_route = Arc::clone(&peak_attempted_ahead);
        let peak_committed_for_route = Arc::clone(&peak_committed_ahead);

        let router = Router::new()
            .route(
                "/produced",
                post(AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                    move |_handler_cx: Cx, responder: Http3StreamResponder| {
                        let attempted = Arc::clone(&attempted_for_route);
                        let committed = Arc::clone(&committed_for_route);
                        let received = Arc::clone(&received_for_route);
                        let peak_attempted = Arc::clone(&peak_attempted_for_route);
                        let peak_committed = Arc::clone(&peak_committed_for_route);
                        async move {
                            responder
                                .streaming(
                                    StatusCode::OK,
                                    NonZeroUsize::MIN,
                                    NonZeroUsize::new(FRAME_BYTES).expect("non-zero H3 frame size"),
                                    move |producer_cx, mut sender| async move {
                                        let mut chunk = vec![0_u8; FRAME_BYTES];
                                        for frame_index in 0..BODY_FRAMES {
                                            chunk.fill(
                                                u8::try_from(frame_index % 251)
                                                    .expect("pattern fits in one byte"),
                                            );
                                            let attempted_total = attempted
                                                .fetch_add(FRAME_BYTES, Ordering::SeqCst)
                                                + FRAME_BYTES;
                                            peak_attempted.fetch_max(
                                                attempted_total.saturating_sub(
                                                    received.load(Ordering::SeqCst),
                                                ),
                                                Ordering::SeqCst,
                                            );
                                            sender.send_chunk(&producer_cx, &chunk).await?;
                                            let committed_total = committed
                                                .fetch_add(FRAME_BYTES, Ordering::SeqCst)
                                                + FRAME_BYTES;
                                            peak_committed.fetch_max(
                                                committed_total.saturating_sub(
                                                    received.load(Ordering::SeqCst),
                                                ),
                                                Ordering::SeqCst,
                                            );
                                        }
                                        sender.finish(&producer_cx)?;
                                        Ok(sender)
                                    },
                                )
                                .header("x-live-udp", "produced")
                        }
                    },
                )),
            )
            .route(
                "/survivor",
                post(FnHandler::new(|| {
                    Response::new(StatusCode::OK, "survived").header("x-live-udp", "survivor")
                })),
            )
            .without_default_trace();
        let mut bridge = NativeH3Router::new(router);

        let produced_head = H3RequestHead::new(
            H3PseudoHeaders {
                method: Some("POST".to_string()),
                scheme: Some("https".to_string()),
                authority: Some("localhost".to_string()),
                path: Some("/produced".to_string()),
                ..H3PseudoHeaders::default()
            },
            vec![],
        )
        .expect("valid produced request head");
        let produced_stream = client_h3
            .send_request(&cx, client.connection_mut(), &produced_head, Bytes::new())
            .expect("queue produced-response request");
        assert!(
            client
                .flush(&cx)
                .await
                .expect("flush produced-response request")
                > 0
        );

        let mut produced_dispatch = None;
        let mut produced_request_fin = 0;
        for _ in 0..8 {
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server drives produced-response request");
            let events = drain_h3_events(&cx, &mut server_h3, server.connection_mut());
            for event in events {
                if matches!(
                    &event,
                    NativeH3Event::Finished { stream_id } if *stream_id == produced_stream
                ) {
                    produced_request_fin += 1;
                }
                match bridge
                    .ingest_event_with_cx(&cx, &mut server_h3, server.connection_mut(), event)
                    .expect("ingest produced-response request")
                {
                    NativeH3RouterIngress::Event(_) => {}
                    NativeH3RouterIngress::Dispatch(dispatch) => {
                        assert!(
                            produced_dispatch.replace(dispatch).is_none(),
                            "request must detach exactly one Router dispatch"
                        );
                    }
                    _ => panic!("unexpected future NativeH3RouterIngress variant"),
                }
            }
            if produced_dispatch.is_some() {
                break;
            }
        }
        assert_eq!(produced_request_fin, 1);
        let produced_dispatch = produced_dispatch.expect("request FIN yields produced dispatch");
        assert_eq!(produced_dispatch.stream_id(), produced_stream);
        let prepared = match produced_dispatch.run_produced(&cx).await {
            NativeH3RouterProducedDispatch::Produced(prepared) => prepared,
            NativeH3RouterProducedDispatch::Buffered(_) => {
                panic!("produced route must retain its authored body plan")
            }
        };
        assert_eq!(
            bridge
                .start_produced_dispatch_with_cx(
                    &cx,
                    &mut server_h3,
                    server.connection_mut(),
                    prepared,
                )
                .expect("start produced response"),
            NativeH3RouterEvent::ResponseStarted {
                stream_id: produced_stream,
                status: 200,
            }
        );

        let mut task_cx = Context::from_waker(Waker::noop());
        let mut producer = match bridge.poll_produced_response_with_cx(
            &cx,
            &mut server_h3,
            server.connection_mut(),
            &mut task_cx,
        ) {
            Poll::Ready(Ok(NativeH3ProducedEvent::ProducerReady {
                stream_id,
                producer,
            })) => {
                assert_eq!(stream_id, produced_stream);
                Box::pin(producer)
            }
            _ => panic!("HEADERS admission must yield the produced body future"),
        };

        assert!(
            server
                .flush(&cx)
                .await
                .expect("flush produced response HEADERS")
                > 0
        );
        let mut header_events = Vec::new();
        for _ in 0..8 {
            client
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("client drives produced response HEADERS");
            header_events.extend(drain_h3_events(
                &cx,
                &mut client_h3,
                client.connection_mut(),
            ));
            if !header_events.is_empty() {
                break;
            }
        }
        assert_eq!(
            header_events,
            vec![NativeH3Event::ResponseHeaders {
                stream_id: produced_stream,
                head: H3ResponseHead::new(
                    200,
                    vec![("x-live-udp".to_string(), "produced".to_string())],
                )
                .expect("valid produced response head"),
            }]
        );

        let stream_send_offset = server
            .connection()
            .inner()
            .streams()
            .stream(produced_stream)
            .expect("produced response stream remains open")
            .send_offset;
        let connection_bytes_sent = connection_config()
            .connection_send_limit
            .checked_sub(
                server
                    .connection()
                    .inner()
                    .streams()
                    .connection_send_remaining(),
            )
            .expect("remaining connection credit cannot exceed its initial limit");
        assert_eq!(
            server
                .connection_mut()
                .constrain_stream_send_limit_for_testing(&cx, produced_stream, stream_send_offset,)
                .expect("plant exact stream-credit stall"),
            stream_send_offset
        );
        assert_eq!(
            server
                .connection_mut()
                .constrain_connection_send_limit_for_testing(&cx, connection_bytes_sent)
                .expect("plant exact connection-credit stall"),
            connection_bytes_sent
        );

        assert!(producer.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(attempted_bytes.load(Ordering::SeqCst), 2 * FRAME_BYTES);
        assert_eq!(committed_bytes.load(Ordering::SeqCst), FRAME_BYTES);
        assert!(
            bridge
                .poll_produced_response_with_cx(
                    &cx,
                    &mut server_h3,
                    server.connection_mut(),
                    &mut task_cx,
                )
                .is_pending(),
            "both flow-control scopes must hold the first body frame"
        );
        assert_eq!(
            server
                .connection()
                .pending_stream_data_bytes(produced_stream),
            0,
            "flow-controlled body must remain outside QUIC packet assembly"
        );

        let advertised_stream_limit = client
            .connection_mut()
            .configure_stream_receive_window(&cx, produced_stream, STREAM_WINDOW)
            .expect("queue live MAX_STREAM_DATA");
        assert!(client.flush(&cx).await.expect("flush live MAX_STREAM_DATA") > 0);
        let mut stream_credit_observed = false;
        for _ in 0..8 {
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server receives live MAX_STREAM_DATA");
            assert!(
                drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                "transport credit must not fabricate an HTTP/3 event"
            );
            if server
                .connection()
                .inner()
                .stream_send_credit_remaining(produced_stream)
                >= FRAME_WIRE_BUDGET
            {
                stream_credit_observed = true;
                break;
            }
        }
        assert!(stream_credit_observed);
        assert!(advertised_stream_limit >= stream_send_offset + STREAM_WINDOW);
        assert!(
            server
                .connection()
                .inner()
                .streams()
                .connection_send_remaining()
                < FRAME_WIRE_BUDGET
        );
        assert!(
            bridge
                .poll_produced_response_with_cx(
                    &cx,
                    &mut server_h3,
                    server.connection_mut(),
                    &mut task_cx,
                )
                .is_pending(),
            "MAX_STREAM_DATA alone must not bypass exhausted MAX_DATA"
        );

        client
            .connection_mut()
            .advertise_connection_receive_limit(&cx, CONNECTION_LIMIT)
            .expect("queue live MAX_DATA");
        assert!(client.flush(&cx).await.expect("flush live MAX_DATA") > 0);
        let mut connection_credit_observed = false;
        for _ in 0..8 {
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server receives live MAX_DATA");
            assert!(
                drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                "connection credit must stay below HTTP/3"
            );
            if server
                .connection()
                .inner()
                .streams()
                .connection_send_remaining()
                >= FRAME_WIRE_BUDGET
            {
                connection_credit_observed = true;
                break;
            }
        }
        assert!(connection_credit_observed);

        let mut producer_ready = false;
        let mut observed_congestion_admitted_prefix = false;
        for frame_index in 0..BODY_FRAMES {
            assert!(matches!(
                bridge.poll_produced_response_with_cx(
                    &cx,
                    &mut server_h3,
                    server.connection_mut(),
                    &mut task_cx,
                ),
                Poll::Ready(Ok(NativeH3ProducedEvent::DataQueued {
                    stream_id,
                    payload_bytes: FRAME_BYTES,
                })) if stream_id == produced_stream
            ));

            if !producer_ready {
                producer_ready = producer.as_mut().poll(&mut task_cx).is_ready();
            }
            let attempted = attempted_bytes.load(Ordering::SeqCst);
            let committed = committed_bytes.load(Ordering::SeqCst);
            let received = received_bytes.load(Ordering::SeqCst);
            assert!(committed.saturating_sub(received) <= 2 * FRAME_BYTES);
            assert!(attempted.saturating_sub(received) <= 3 * FRAME_BYTES);

            let mut data_events = Vec::new();
            for drive_attempt in 0..32 {
                let pending_before_flush = server
                    .connection()
                    .pending_stream_data_bytes(produced_stream);
                let packets_sent = server
                    .flush(&cx)
                    .await
                    .expect("flush congestion-admitted produced DATA packets");
                if frame_index == 0 && drive_attempt == 0 {
                    let pending_after_flush = server
                        .connection()
                        .pending_stream_data_bytes(produced_stream);
                    let transport = server.connection().inner().transport();
                    assert!(packets_sent > 0, "the admitted prefix must reach UDP");
                    assert!(pending_after_flush > 0);
                    assert!(pending_after_flush < pending_before_flush);
                    assert!(transport.bytes_in_flight() > 0);
                    assert!(
                        transport.bytes_in_flight() <= transport.congestion_window_bytes(),
                        "an admitted prefix must never overshoot cwnd"
                    );
                    assert!(
                        !transport.can_send(1_200),
                        "the first flush must stop with less than one protected-packet ceiling available"
                    );
                    observed_congestion_admitted_prefix = true;
                }
                client
                    .drive_io_once(&cx, DRIVE_STEP)
                    .await
                    .expect("client drives congestion-admitted produced DATA packets");
                data_events.extend(drain_h3_events(
                    &cx,
                    &mut client_h3,
                    client.connection_mut(),
                ));
                if frame_index == 0 && drive_attempt == 0 {
                    assert!(
                        data_events.is_empty(),
                        "an admitted packet prefix must not fabricate a partial H3 DATA event"
                    );
                }
                if !data_events.is_empty() {
                    break;
                }
                server
                    .drive_io_once(&cx, DRIVE_STEP)
                    .await
                    .expect("server receives partial-frame ACK and resumes packetization");
                assert!(
                    drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                    "transport ACK progress must stay below HTTP/3"
                );
            }
            match data_events.as_slice() {
                [NativeH3Event::Data { stream_id, bytes }]
                    if *stream_id == produced_stream && bytes.len() == FRAME_BYTES =>
                {
                    let expected =
                        u8::try_from(frame_index % 251).expect("pattern fits in one byte");
                    assert!(bytes.iter().all(|byte| *byte == expected));
                }
                _ => panic!("one queued frame must produce one exact live H3 DATA event"),
            }
            received_bytes.fetch_add(FRAME_BYTES, Ordering::SeqCst);

            let _ = client
                .flush(&cx)
                .await
                .expect("flush DATA acknowledgement and refreshed receive credit");
            if frame_index + 1 < BODY_FRAMES {
                let mut refreshed_credit_observed = false;
                for _ in 0..8 {
                    server
                        .drive_io_once(&cx, DRIVE_STEP)
                        .await
                        .expect("server receives DATA acknowledgement and refreshed credit");
                    assert!(
                        drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                        "ACK and flow-control packets must stay below HTTP/3"
                    );
                    if server
                        .connection()
                        .inner()
                        .stream_send_credit_remaining(produced_stream)
                        >= FRAME_WIRE_BUDGET
                    {
                        refreshed_credit_observed = true;
                        break;
                    }
                }
                assert!(
                    refreshed_credit_observed,
                    "the live MAX_STREAM_DATA packet must reach the server before more DATA"
                );
            }
        }

        assert!(
            producer_ready,
            "producer must finish after its final bounded send"
        );
        assert!(observed_congestion_admitted_prefix);
        assert!(matches!(
            bridge.poll_produced_response_with_cx(
                &cx,
                &mut server_h3,
                server.connection_mut(),
                &mut task_cx,
            ),
            Poll::Ready(Ok(NativeH3ProducedEvent::TerminalQueued { stream_id }))
                if stream_id == produced_stream
        ));
        assert!(
            server
                .flush(&cx)
                .await
                .expect("flush produced response FIN")
                > 0
        );

        let mut terminal_events = Vec::new();
        for _ in 0..8 {
            client
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("client drives produced response FIN");
            terminal_events.extend(drain_h3_events(
                &cx,
                &mut client_h3,
                client.connection_mut(),
            ));
            if !terminal_events.is_empty() {
                break;
            }
        }
        assert_eq!(
            terminal_events,
            vec![NativeH3Event::Finished {
                stream_id: produced_stream,
            }]
        );
        assert!(matches!(
            bridge.poll_produced_response_with_cx(
                &cx,
                &mut server_h3,
                server.connection_mut(),
                &mut task_cx,
            ),
            Poll::Ready(Ok(NativeH3ProducedEvent::ResponseSent {
                stream_id,
                status: 200,
            })) if stream_id == produced_stream
        ));

        assert_eq!(attempted_bytes.load(Ordering::SeqCst), BODY_BYTES);
        assert_eq!(committed_bytes.load(Ordering::SeqCst), BODY_BYTES);
        assert_eq!(received_bytes.load(Ordering::SeqCst), BODY_BYTES);
        assert_eq!(peak_committed_ahead.load(Ordering::SeqCst), 2 * FRAME_BYTES);
        assert_eq!(peak_attempted_ahead.load(Ordering::SeqCst), 3 * FRAME_BYTES);
        assert!(BODY_BYTES > 20 * peak_attempted_ahead.load(Ordering::SeqCst));
        assert_eq!(bridge.pending_request_count(), 0);
        assert_eq!(bridge.in_flight_dispatch_count(), 0);
        assert!(
            !server
                .connection()
                .has_pending_stream_frames(produced_stream)
        );
        assert_eq!(
            server
                .connection()
                .pending_stream_data_bytes(produced_stream),
            0
        );

        let _ = client
            .flush(&cx)
            .await
            .expect("flush terminal acknowledgement");
        for _ in 0..16 {
            if server.connection().path_stats().bytes_in_flight == 0
                && client.connection().path_stats().bytes_in_flight == 0
            {
                break;
            }
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server settles produced response ownership");
            assert!(
                drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                "settling produced response ownership must stay below HTTP/3"
            );
            if client.connection().path_stats().bytes_in_flight > 0 {
                client
                    .drive_io_once(&cx, DRIVE_STEP)
                    .await
                    .expect("client settles produced response control ownership");
                assert!(
                    drain_h3_events(&cx, &mut client_h3, client.connection_mut()).is_empty(),
                    "settling transport acknowledgements must not duplicate H3 terminal events"
                );
            }
        }
        assert_eq!(server.connection().path_stats().bytes_in_flight, 0);
        assert_eq!(client.connection().path_stats().bytes_in_flight, 0);
        assert!(!server.connection().inner().has_pending_stream_frames());
        assert!(!client.connection().inner().has_pending_stream_frames());
        assert_eq!(
            server
                .flush(&cx)
                .await
                .expect("produced server drain probe"),
            0
        );
        assert_eq!(
            client
                .flush(&cx)
                .await
                .expect("produced client drain probe"),
            0
        );

        let survivor_head = H3RequestHead::new(
            H3PseudoHeaders {
                method: Some("POST".to_string()),
                scheme: Some("https".to_string()),
                authority: Some("localhost".to_string()),
                path: Some("/survivor".to_string()),
                ..H3PseudoHeaders::default()
            },
            vec![],
        )
        .expect("valid survivor request head");
        let survivor_stream = client_h3
            .send_request(
                &cx,
                client.connection_mut(),
                &survivor_head,
                Bytes::from_static(b"again"),
            )
            .expect("queue same-connection survivor request");
        assert_eq!(survivor_stream.0, produced_stream.0 + 4);
        assert!(client.flush(&cx).await.expect("flush survivor request") > 0);

        let mut survivor_dispatch = None;
        let mut survivor_request_fin = 0;
        for _ in 0..8 {
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server drives survivor request");
            let events = drain_h3_events(&cx, &mut server_h3, server.connection_mut());
            for event in events {
                if matches!(
                    &event,
                    NativeH3Event::Finished { stream_id } if *stream_id == survivor_stream
                ) {
                    survivor_request_fin += 1;
                }
                match bridge
                    .ingest_event_with_cx(&cx, &mut server_h3, server.connection_mut(), event)
                    .expect("ingest survivor request")
                {
                    NativeH3RouterIngress::Event(_) => {}
                    NativeH3RouterIngress::Dispatch(dispatch) => {
                        assert!(
                            survivor_dispatch.replace(dispatch).is_none(),
                            "survivor must detach exactly one Router dispatch"
                        );
                    }
                    _ => panic!("unexpected future NativeH3RouterIngress variant"),
                }
            }
            if survivor_dispatch.is_some() {
                break;
            }
        }
        assert_eq!(survivor_request_fin, 1);
        let survivor_prepared = match survivor_dispatch
            .expect("survivor request FIN yields Router dispatch")
            .run_produced(&cx)
            .await
        {
            NativeH3RouterProducedDispatch::Buffered(prepared) => prepared,
            NativeH3RouterProducedDispatch::Produced(_) => {
                panic!("ordinary survivor must stay on the buffered path")
            }
        };
        assert_eq!(
            bridge
                .complete_dispatch_with_cx(
                    &cx,
                    &mut server_h3,
                    server.connection_mut(),
                    &survivor_prepared,
                )
                .expect("queue buffered survivor response"),
            NativeH3RouterEvent::ResponseSent {
                stream_id: survivor_stream,
                status: 200,
            }
        );
        assert!(server.flush(&cx).await.expect("flush survivor response") > 0);

        let mut survivor_events = Vec::new();
        for _ in 0..8 {
            client
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("client drives survivor response");
            survivor_events.extend(drain_h3_events(
                &cx,
                &mut client_h3,
                client.connection_mut(),
            ));
            if survivor_events.iter().any(
                |event| matches!(event, NativeH3Event::Finished { stream_id } if *stream_id == survivor_stream),
            ) {
                break;
            }
        }
        assert_eq!(
            survivor_events,
            vec![
                NativeH3Event::ResponseHeaders {
                    stream_id: survivor_stream,
                    head: H3ResponseHead::new(
                        200,
                        vec![("x-live-udp".to_string(), "survivor".to_string())],
                    )
                    .expect("valid survivor response head"),
                },
                NativeH3Event::Data {
                    stream_id: survivor_stream,
                    bytes: Bytes::from_static(b"survived"),
                },
                NativeH3Event::Finished {
                    stream_id: survivor_stream,
                },
            ]
        );
        let _ = client
            .flush(&cx)
            .await
            .expect("flush survivor acknowledgement");
        for _ in 0..16 {
            if server.connection().path_stats().bytes_in_flight == 0
                && client.connection().path_stats().bytes_in_flight == 0
            {
                break;
            }
            server
                .drive_io_once(&cx, DRIVE_STEP)
                .await
                .expect("server settles survivor response ownership");
            assert!(
                drain_h3_events(&cx, &mut server_h3, server.connection_mut()).is_empty(),
                "settling survivor ownership must stay below HTTP/3"
            );
            if client.connection().path_stats().bytes_in_flight > 0 {
                client
                    .drive_io_once(&cx, DRIVE_STEP)
                    .await
                    .expect("client settles survivor control ownership");
                assert!(
                    drain_h3_events(&cx, &mut client_h3, client.connection_mut()).is_empty(),
                    "settling survivor acknowledgements must not duplicate H3 events"
                );
            }
        }
        assert_eq!(bridge.pending_request_count(), 0);
        assert_eq!(bridge.in_flight_dispatch_count(), 0);
        assert!(
            !server
                .connection()
                .has_pending_stream_frames(survivor_stream)
        );
        assert_eq!(
            server
                .connection()
                .pending_stream_data_bytes(survivor_stream),
            0
        );
        assert_eq!(server.connection().path_stats().bytes_in_flight, 0);
        assert_eq!(client.connection().path_stats().bytes_in_flight, 0);
        assert!(!server.connection().inner().has_pending_stream_frames());
        assert!(!client.connection().inner().has_pending_stream_frames());
        assert_eq!(
            server.flush(&cx).await.expect("final server drain probe"),
            0
        );
        assert_eq!(
            client.flush(&cx).await.expect("final client drain probe"),
            0
        );
    });
}

#[test]
fn cancellation_refuses_live_request_before_router_dispatch() {
    block_on(async {
        let cx = Cx::for_testing();
        let (client, server) = live_pair(&cx, H3_ALPN, H3_ALPN).await;
        let (mut client, mut client_h3) = client.expect("authenticated client live handle");
        let mut server = server.expect("authenticated server live handle");
        let mut server_h3 = NativeH3Session::server();
        server_h3
            .initialize(&cx, server.connection_mut(), H3Settings::default())
            .expect("initialize server HTTP/3 session");

        let handler_calls = Arc::new(AtomicUsize::new(0));
        let calls_for_handler = Arc::clone(&handler_calls);
        let router = Router::new()
            .route(
                "/cancelled",
                post(FnHandler::new(move || {
                    calls_for_handler.fetch_add(1, Ordering::SeqCst);
                    Response::new(StatusCode::OK, "must-not-run")
                })),
            )
            .without_default_trace();
        let mut bridge = NativeH3Router::new(router);
        let request_head = H3RequestHead::new(
            H3PseudoHeaders {
                method: Some("POST".to_string()),
                scheme: Some("https".to_string()),
                authority: Some("localhost".to_string()),
                path: Some("/cancelled".to_string()),
                ..H3PseudoHeaders::default()
            },
            vec![],
        )
        .expect("valid cancelled request head");
        client_h3
            .send_request(
                &cx,
                client.connection_mut(),
                &request_head,
                Bytes::from_static(b"must-not-dispatch"),
            )
            .expect("queue request before cancellation");
        assert!(client.flush(&cx).await.expect("flush cancelled request") > 0);

        let cancelled_cx = Cx::for_testing();
        cancelled_cx.set_cancel_reason(
            CancelReason::new(CancelKind::User).with_message("cancel before Router dispatch"),
        );
        assert!(matches!(
            server.drive_io_once(&cancelled_cx, IO_TIMEOUT).await,
            Err(NativeQuicUdpConnectionError::Cancelled)
        ));
        let events = drain_h3_events(&cx, &mut server_h3, server.connection_mut());
        assert!(
            events.is_empty(),
            "cancelled drive must not expose H3 events"
        );
        for event in events {
            let ingress = bridge
                .ingest_event_with_cx(&cx, &mut server_h3, server.connection_mut(), event)
                .expect("ingest event after cancelled drive");
            if let NativeH3RouterIngress::Dispatch(dispatch) = ingress {
                let _ = dispatch.run(&cx).await;
            }
        }
        assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
        assert_eq!(bridge.pending_request_count(), 0);
        assert_eq!(bridge.in_flight_dispatch_count(), 0);
    });
}

#[test]
fn negotiated_non_h3_alpn_refuses_live_application_handles() {
    block_on(async {
        let cx = Cx::for_testing();
        let (client, server) = live_pair(&cx, OTHER_ALPN, H3_ALPN).await;
        assert!(matches!(
            client,
            Err(NativeQuicUdpConnectionError::AlpnMismatch {
                ref expected,
                negotiated: Some(ref negotiated),
            }) if expected == H3_ALPN && negotiated == OTHER_ALPN
        ));
        assert!(matches!(
            server,
            Err(NativeQuicUdpConnectionError::AlpnMismatch {
                ref expected,
                negotiated: Some(ref negotiated),
            }) if expected == H3_ALPN && negotiated == OTHER_ALPN
        ));
    });
}

// These additions exercise the public authenticated owner and the actual native
// managed loop. They do not construct an established connection or crypto keys
// through test internals, and do not claim same-router multi-peer fairness or
// a kernel WouldBlock result from two independent sockets.
const MANAGED_ALPN: &[u8] = b"asupersync-managed-test";

fn managed_runtime() -> asupersync::runtime::Runtime {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(
            asupersync::runtime::reactor::create_reactor().expect("actual native reactor"),
        )
        .build()
        .expect("native managed QUIC runtime")
}

/// Binds `local` again after its owner has let go of it.
///
/// Some tests of this program start child processes. Between fork and exec a
/// child holds a copy of every open socket, so the address can stay taken for a
/// moment after its last owner here has closed it. Such a copy goes away by
/// itself. A socket that something here still owns does not: this thread runs
/// the whole runtime of its test, and it runs nothing else while it waits.
fn bind_released(local: std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let started = Instant::now();
    loop {
        match std::net::UdpSocket::bind(local) {
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse
                    && started.elapsed() < Duration::from_secs(2) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            bound => return bound,
        }
    }
}

fn managed_assert_runtime_cleanup(runtime: &asupersync::runtime::Runtime) {
    // GH#58: this wait used to run inside `block_on` with `yield_now`. On a
    // current-thread runtime the root of `block_on` is now itself a live
    // task, so `is_quiescent()` is false by design for as long as the root
    // runs and the wait can never succeed from inside it. It therefore runs
    // on this thread, outside any root. That is sufficient because
    // `block_on` drains runnable work before it returns, and the runtime's
    // background worker thread resumes the worker afterwards, so the managed
    // cleanup keeps progressing while this thread sleeps. Same oracle, same
    // 5 s bound, same diagnostics.
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "managed native task and obligation cleanup must drain: {:?}",
            runtime
                .task_inspector(Default::default())
                .list_active_tasks(),
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(runtime.is_quiescent());
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
}

fn managed_ids() -> (ConnectionId, ConnectionId, ConnectionId) {
    (
        ConnectionId::new(b"managed-initial").unwrap(),
        ConnectionId::new(b"managed-client").unwrap(),
        ConnectionId::new(b"srv76").unwrap(),
    )
}

async fn managed_handshake(
    cx: &Cx,
    endpoint: QuicUdpEndpoint,
    server: bool,
    server_addr: std::net::SocketAddr,
) -> NativeQuicUdpConnection {
    managed_handshake_with_idle_timeout(cx, endpoint, server, server_addr, None).await
}

async fn managed_handshake_with_idle_timeout(
    cx: &Cx,
    endpoint: QuicUdpEndpoint,
    server: bool,
    server_addr: std::net::SocketAddr,
    idle_timeout_millis: Option<u64>,
) -> NativeQuicUdpConnection {
    let config = connection_config();
    let mut parameters = TransportParameters::decode(&transport_parameters(config)).unwrap();
    parameters.max_idle_timeout = idle_timeout_millis;
    let mut encoded_parameters = Vec::new();
    parameters.encode(&mut encoded_parameters).unwrap();
    let (initial, client_cid, server_cid) = managed_ids();
    assert_ne!(client_cid.len(), server_cid.len());
    if server {
        let tls = server_config(
            vec![parse_one_cert(LEAF_CERT_PEM)],
            leaf_key(),
            vec![MANAGED_ALPN.to_vec()],
        )
        .unwrap();
        let driver = QuicHandshakeDriver::server(tls, encoded_parameters).unwrap();
        NativeQuicUdpConnection::accept(
            cx,
            endpoint,
            driver,
            initial,
            server_cid,
            config,
            MANAGED_ALPN,
        )
        .await
        .expect("real TLS server handshake")
    } else {
        let tls = client_config(
            vec![parse_one_cert(CA_CERT_PEM)],
            vec![MANAGED_ALPN.to_vec()],
        )
        .unwrap();
        let driver = QuicHandshakeDriver::client(
            tls,
            ServerName::try_from("localhost").unwrap(),
            encoded_parameters,
        )
        .unwrap();
        NativeQuicUdpConnection::connect(
            cx,
            endpoint,
            server_addr,
            driver,
            initial,
            client_cid,
            config,
            MANAGED_ALPN,
        )
        .await
        .expect("real CA, hostname and signature verified client handshake")
    }
}

fn managed_import(cx: &Cx, owner: NativeQuicUdpConnection, server: bool) -> ManagedQuicEndpoint {
    let local = owner.local_addr();
    let peer = owner.peer_addr();
    let local_cid = owner.local_connection_id();
    let peer_cid = owner.peer_connection_id();
    assert_ne!(local_cid, peer_cid);
    assert!(owner.connection().can_send_app_data());
    let config = ManagedEndpointConfig {
        is_server: server,
        packet_batch_size: 2,
        ..ManagedEndpointConfig::default()
    };
    let refusal = owner
        .into_managed(
            cx,
            ManagedEndpointConfig {
                packet_batch_size: 0,
                ..config.clone()
            },
        )
        .expect_err("invalid scheduling configuration must return the authenticated owner");
    assert!(matches!(
        refusal.error(),
        ManagedEndpointError::InvalidConfig(_)
    ));
    let owner = refusal.into_connection();
    assert_eq!(owner.local_addr(), local);
    assert_eq!(owner.peer_addr(), peer);
    assert_eq!(owner.local_connection_id(), local_cid);
    assert_eq!(owner.peer_connection_id(), peer_cid);
    assert_eq!(owner.negotiated_alpn(), MANAGED_ALPN);
    assert!(owner.connection().can_send_app_data());
    let mut endpoint = owner
        .into_managed(cx, config)
        .expect("lossless managed adoption");
    assert_eq!(endpoint.local_addr(), local);
    assert_eq!(endpoint.negotiated_alpn(local_cid).unwrap(), MANAGED_ALPN);
    assert_eq!(endpoint.connection_stats().active_connections, 1);
    assert_eq!(endpoint.connection_stats().established_connections, 1);
    endpoint
        .with_connection_mut(cx, local_cid, |connection| {
            assert!(connection.can_send_app_data());
        })
        .unwrap();
    assert!(matches!(
        endpoint.take_connection(cx, local_cid),
        Err(ManagedEndpointError::ConnectionRouter(
            asupersync::net::quic_native::ConnectionRouterError::InvalidConnectionState { .. }
        ))
    ));
    assert_eq!(endpoint.connection_stats().active_connections, 1);
    endpoint
}

/// `both_settled` is asked once this side has settled. It tells the other side so, and answers
/// whether that one has settled too. Until then this side goes on serving: when the thread stands
/// still for longer than a probe timeout, the other side sends a probe although its acknowledgement
/// is already on the way, and only one more acknowledgement brings its `bytes_in_flight` back to 0.
/// The side that settled first used to leave at once, and the other one then waited for that
/// acknowledgement until its bound (br-asupersync-a1nscz).
///
/// `pause` makes that happen: the thread stands still that long once everything has arrived and the
/// acknowledgement for it has not left yet.
async fn managed_exchange(
    cx: &Cx,
    endpoint: &mut ManagedQuicEndpoint,
    metrics: &asupersync::net::quic_native::endpoint::EndpointMetrics,
    server: bool,
    round: usize,
    mut pause: Option<Duration>,
    both_settled: &mut (dyn FnMut() -> bool + Send),
) -> serde_json::Value {
    let (_, client_cid, server_cid) = managed_ids();
    let cid = if server { server_cid } else { client_cid };
    let payload = format!(
        "managed-public-round-{round}:{}",
        "abcdef0123456789".repeat(32)
    );
    let sent_before = metrics.packets_sent.load(Ordering::SeqCst);
    let received_before = metrics.packets_received.load(Ordering::SeqCst);
    let mut stream = if server {
        None
    } else {
        Some(
            endpoint
                .with_connection_mut(cx, cid, |connection| {
                    let stream = connection.open_bidi_stream(cx).unwrap();
                    connection
                        .write_stream(cx, stream, Bytes::from(payload.clone()), true)
                        .unwrap();
                    stream
                })
                .unwrap(),
        )
    };
    let mut received = Vec::new();
    let mut fin = false;
    let mut reply_queued = !server;
    let mut send_floor = None;
    let mut settled = false;
    let mut polls = 0_u64;
    let started = Instant::now();
    endpoint.run_event_loop_with_application(cx, |cx, endpoint, task_cx| {
        polls += 1;
        assert!(polls <= 1_000_000 && started.elapsed() < Duration::from_secs(15),
            "managed public exchange must progress despite a self-waking application; server={server} round={round} polls={polls} received={} settled={settled}", received.len());
        settled |= endpoint.with_connection_mut(cx, cid, |connection| {
            for _ in 0..8 {
                let readiness = match connection.poll_next_readable_stream(cx, task_cx) {
                    Poll::Ready(Ok(readiness)) => readiness,
                    Poll::Ready(Err(error)) => panic!("authenticated stream readiness: {error}"),
                    Poll::Pending => break,
                };
                if let Some(expected) = stream {
                    assert_eq!(readiness.stream_id, expected, "one stream per exchange");
                } else {
                    stream = Some(readiness.stream_id);
                }
                let bytes = connection.read_stream(cx, readiness.stream_id, 256).unwrap();
                received.extend_from_slice(&bytes);
                assert!(received.len() <= payload.len(), "no duplicated or extra application bytes");
                fin |= connection.is_control_eof(readiness.stream_id).unwrap();
            }
            if fin && received.len() == payload.len() {
                assert_eq!(received.as_slice(), payload.as_bytes());
                send_floor.get_or_insert_with(|| metrics.packets_sent.load(Ordering::SeqCst));
                if !reply_queued {
                    connection.write_stream(cx, stream.unwrap(), Bytes::from(payload.clone()), true).unwrap();
                    reply_queued = true;
                }
                !connection.has_pending_stream_frames(stream.unwrap())
                    && connection.path_stats().bytes_in_flight == 0
                    && metrics.packets_sent.load(Ordering::SeqCst) > send_floor.unwrap()
            } else {
                false
            }
        }).unwrap();
        if send_floor.is_some() && let Some(pause) = pause.take() {
            std::thread::sleep(pause);
        }
        if settled && both_settled() {
            Poll::Ready(Ok(()))
        } else {
            // Intentional adversarial application readiness. Before the
            // fairness repair this selects the callback forever before UDP.
            task_cx.waker().wake_by_ref();
            Poll::Pending
        }
    }).await.expect("actual managed UDP application exchange");
    let sent = metrics.packets_sent.load(Ordering::SeqCst) - sent_before;
    let ingress = metrics.packets_received.load(Ordering::SeqCst) - received_before;
    assert!(
        sent > 0 && ingress > 0,
        "both native UDP directions must progress"
    );
    assert!(fin && reply_queued);
    assert_eq!(received.len(), payload.len());
    let receipt = serde_json::json!({
        "server": server, "round": round, "application_polls": polls,
        "received_bytes": received.len(), "packets_sent": sent,
        "packets_received": ingress, "elapsed_micros": started.elapsed().as_micros(),
        "stream": stream.unwrap().0, "fin": fin,
        "intentional_self_wake": true, "performance_claim": false,
    });
    println!("MANAGED_QUIC_ROUND {receipt}");
    receipt
}

struct ManagedParentWake {
    parent: Waker,
    wakes: AtomicUsize,
}

impl Wake for ManagedParentWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.parent.wake_by_ref();
    }
}

async fn managed_park_drop(cx: &Cx, endpoint: &mut ManagedQuicEndpoint) -> Waker {
    let proxy = std::sync::Mutex::new(None::<Waker>);
    let mut driver = Box::pin(
        endpoint.run_event_loop_with_application(cx, |_, _, task_cx| {
            *proxy.lock().unwrap() = Some(task_cx.waker().clone());
            Poll::<Result<(), ManagedEndpointError>>::Pending
        }),
    );
    let mut parent = None::<Arc<ManagedParentWake>>;
    let mut attempts = 0;
    std::future::poll_fn(|task_cx| {
        attempts += 1;
        assert!(
            attempts <= 512,
            "managed loop must actually park without application self-wakes"
        );
        let parent = parent.get_or_insert_with(|| {
            Arc::new(ManagedParentWake {
                parent: task_cx.waker().clone(),
                wakes: AtomicUsize::new(0),
            })
        });
        let waker = Waker::from(Arc::clone(parent));
        let before = parent.wakes.load(Ordering::SeqCst);
        let pending = driver
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending();
        assert!(pending, "idle managed driver cannot complete spontaneously");
        if proxy.lock().unwrap().is_some() && parent.wakes.load(Ordering::SeqCst) == before {
            Poll::Ready(())
        } else {
            task_cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
    drop(driver);
    let parent = parent.unwrap();
    let retained = proxy.into_inner().unwrap().unwrap();
    let before = parent.wakes.load(Ordering::SeqCst);
    retained.wake_by_ref();
    assert_eq!(
        parent.wakes.load(Ordering::SeqCst),
        before,
        "dropping the parked driver must detach its retained application proxy"
    );
    println!("MANAGED_QUIC_PARK_DROP attempts={attempts} old_parent_wakes={before} detached=true");
    retained
}

async fn managed_cancel_parked(cx: &Cx, mut endpoint: ManagedQuicEndpoint) -> ManagedQuicEndpoint {
    let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let child_parked = Arc::clone(&parked);
    let mut task = cx
        .spawn(move |child_cx| {
            // Keep the native nested task Send check explicit without asking
            // the TLS lane to recursively expand both complete task types.
            let future: std::pin::Pin<
                Box<
                    dyn Future<Output = (ManagedQuicEndpoint, Result<(), ManagedEndpointError>)>
                        + Send,
                >,
            > = Box::pin(async move {
                let mut driver = Box::pin(
                    endpoint.run_event_loop_with_application(&child_cx, |_, _, _| {
                        Poll::<Result<(), ManagedEndpointError>>::Pending
                    }),
                );
                let mut parent = None::<Arc<ManagedParentWake>>;
                let result = std::future::poll_fn(|task_cx| {
                    let parent = parent.get_or_insert_with(|| {
                        Arc::new(ManagedParentWake {
                            parent: task_cx.waker().clone(),
                            wakes: AtomicUsize::new(0),
                        })
                    });
                    let waker = Waker::from(Arc::clone(parent));
                    let before = parent.wakes.load(Ordering::SeqCst);
                    let result = driver.as_mut().poll(&mut Context::from_waker(&waker));
                    if result.is_pending() && parent.wakes.load(Ordering::SeqCst) == before {
                        child_parked.store(true, Ordering::SeqCst);
                    }
                    result
                })
                .await;
                drop(driver);
                (endpoint, result)
            });
            future
        })
        .expect("spawn native managed driver with an owned authenticated endpoint");
    let started = Instant::now();
    while !parked.load(Ordering::SeqCst) {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "native driver must reach actual Pending before abort"
        );
        asupersync::runtime::yield_now().await;
    }
    task.abort();
    let (endpoint, result) =
        asupersync::time::timeout(cx.now(), Duration::from_secs(5), task.join(cx))
            .await
            .expect("parked native cancellation watchdog")
            .expect("acknowledged native cancellation retains the owner and typed result");
    assert_eq!(result, Err(ManagedEndpointError::Cancelled));
    assert_eq!(endpoint.connection_stats().active_connections, 1);
    println!("MANAGED_QUIC_CANCEL parked=true result=Cancelled retained_connections=1");
    endpoint
}

#[test]
fn authenticated_managed_idle_timer_reclaims_capacity_and_accepts_replacement() {
    assert_managed_idle_reclamation(Some(1), 60_000_000);
}

#[test]
fn authenticated_managed_local_idle_limit_caps_a_long_peer_timeout() {
    assert_managed_idle_reclamation(None, 1);
}

fn assert_managed_idle_reclamation(server_idle_millis: Option<u64>, local_idle_micros: u64) {
    let runtime = managed_runtime();
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let cx = Cx::current().unwrap();
        let client_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let server_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let server_addr = server_socket.local_addr();
        let (silent_client, server) = zip(
            managed_handshake_with_idle_timeout(
                &cx,
                client_socket,
                false,
                server_addr,
                Some(120_000),
            ),
            managed_handshake_with_idle_timeout(
                &cx,
                server_socket,
                true,
                server_addr,
                server_idle_millis,
            ),
        )
        .await;
        let mut endpoint = server
            .into_managed(
                &cx,
                ManagedEndpointConfig {
                    is_server: true,
                    max_connections: 1,
                    // Exercise both a shorter negotiated timeout and a shorter
                    // local limit. Both still honor the three-PTO floor.
                    connection_idle_timeout_micros: local_idle_micros,
                    ..ManagedEndpointConfig::default()
                },
            )
            .unwrap();
        let replacement_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let replacement_addr = replacement_socket.local_addr();
        let (initial, _, server_cid) = managed_ids();
        let fresh_driver = || {
            QuicHandshakeDriver::server(
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![MANAGED_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(connection_config()),
            )
            .unwrap()
        };
        assert_eq!(
            endpoint.begin_authenticated_accept(
                &cx,
                fresh_driver(),
                replacement_addr,
                initial,
                server_cid,
                MANAGED_ALPN,
            ),
            Err(ManagedEndpointError::MaxConnectionsReached { limit: 1 })
        );
        let started = Instant::now();
        let mut application_polls = 0;
        asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(10),
            endpoint.run_event_loop_with_application(&cx, |_, endpoint, _| {
                application_polls += 1;
                if endpoint.connection_stats().active_connections == 0 {
                    Poll::Ready(Ok(()))
                } else {
                    // No application self-wake or polling timer. The native
                    // QUIC lifecycle timer must wake this parked owner.
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("native idle deadline must wake and reclaim the silent peer")
        .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert!(application_polls >= 2);
        assert_eq!(endpoint.local_addr(), server_addr);
        assert!(endpoint.negotiated_alpn(server_cid).is_err());
        endpoint
            .begin_authenticated_accept(
                &cx,
                fresh_driver(),
                replacement_addr,
                initial,
                server_cid,
                MANAGED_ALPN,
            )
            .unwrap();
        let (replacement, admitted) = asupersync::time::timeout(
            cx.now(),
            IO_TIMEOUT,
            zip(
                managed_handshake(&cx, replacement_socket, false, server_addr),
                endpoint.run_event_loop_with_application(&cx, |_, endpoint, _| {
                    match endpoint.take_authenticated_accept_result() {
                        Some(result) => Poll::Ready(result),
                        None => Poll::Pending,
                    }
                }),
            ),
        )
        .await
        .expect("replacement completes real TLS on the reclaimed endpoint");
        assert_eq!(admitted.unwrap(), server_cid);
        assert_eq!(replacement.peer_addr(), server_addr);
        assert_eq!(endpoint.connection_stats().active_connections, 1);
        assert_eq!(endpoint.negotiated_alpn(server_cid).unwrap(), MANAGED_ALPN);
        assert!(silent_client.connection().can_send_app_data());
        endpoint.shutdown(&cx).await.unwrap();
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn authenticated_managed_public_handoff_self_wake_and_restart_cross_real_udp() {
    let runtime = managed_runtime();
    // Erase the parent type before runtime storage while retaining a checked
    // Send boundary for the complete authenticated application state machine.
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().expect("actual native task Cx");
        assert!(cx.has_timer());
        let client_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let server_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let server_addr = server_socket.local_addr();
        let client_metrics = client_socket.metrics();
        let server_metrics = server_socket.metrics();
        let (client, server) = zip(
            managed_handshake(&cx, client_socket, false, server_addr),
            managed_handshake(&cx, server_socket, true, server_addr),
        )
        .await;
        let mut client = managed_import(&cx, client, false);
        let mut server = managed_import(&cx, server, true);
        for round in 0..2 {
            let settled = [AtomicBool::new(false), AtomicBool::new(false)];
            // A loaded worker stops the thread now and then. Here it stands still for longer than a
            // probe timeout before the client acknowledges the reply, so that the timer of the
            // server is due before the server reads the acknowledgement.
            let pause = Some(Duration::from_millis(500));
            let mut client_settled = || {
                settled[0].store(true, Ordering::SeqCst);
                settled[1].load(Ordering::SeqCst)
            };
            let mut server_settled = || {
                settled[1].store(true, Ordering::SeqCst);
                settled[0].load(Ordering::SeqCst)
            };
            let (client_receipt, server_receipt) = zip(
                managed_exchange(
                    &cx,
                    &mut client,
                    &client_metrics,
                    false,
                    round,
                    pause,
                    &mut client_settled,
                ),
                managed_exchange(
                    &cx,
                    &mut server,
                    &server_metrics,
                    true,
                    round,
                    None,
                    &mut server_settled,
                ),
            )
            .await;
            assert_eq!(
                client_receipt["received_bytes"],
                server_receipt["received_bytes"]
            );
            assert_eq!(client_receipt["stream"], server_receipt["stream"]);
            if round == 0 {
                let old_client = managed_park_drop(&cx, &mut client).await;
                let old_server = managed_park_drop(&cx, &mut server).await;
                old_client.wake_by_ref();
                old_server.wake_by_ref();
                server = managed_cancel_parked(&cx, server).await;
            }
        }
        client.shutdown(&cx).await.unwrap();
        server.shutdown(&cx).await.unwrap();
        assert_eq!(client.connection_stats().active_connections, 0);
        assert_eq!(server.connection_stats().active_connections, 0);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn authenticated_managed_concurrent_accepts_preserve_h3_survivor() {
    let runtime = managed_runtime();
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let (client, server) = live_pair(&cx, H3_ALPN, H3_ALPN).await;
        let (mut survivor, mut client_h3) = client.unwrap();
        let mut owner = server.unwrap();
        let server_addr = owner.local_addr();
        let survivor_cid = owner.local_connection_id();
        let mut server_h3 = NativeH3Session::server();
        server_h3
            .initialize(&cx, owner.connection_mut(), H3Settings::default())
            .unwrap();
        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
        assert_eq!(
            drain_h3_events(&cx, &mut server_h3, owner.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );
        survivor.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
        assert_eq!(
            drain_h3_events(&cx, &mut client_h3, survivor.connection_mut()),
            vec![NativeH3Event::Settings(H3Settings::default())]
        );
        let mut endpoint = owner
            .into_managed(
                &cx,
                ManagedEndpointConfig {
                    is_server: true,
                    max_connections: 4,
                    packet_batch_size: 1,
                    connection_config: connection_config(),
                    ..ManagedEndpointConfig::default()
                },
            )
            .unwrap();
        endpoint.set_authenticated_accept_limit(2).unwrap();
        let endpoint_id = endpoint.endpoint_id();
        let config = connection_config();
        let server_driver = || {
            QuicHandshakeDriver::server(
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(config),
            )
            .unwrap()
        };
        let client_driver = || {
            QuicHandshakeDriver::client(
                client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![H3_ALPN.to_vec()]).unwrap(),
                ServerName::try_from("localhost").unwrap(),
                transport_parameters(config),
            )
            .unwrap()
        };
        let silent_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let silent_peer = silent_socket.local_addr();
        let silent_metrics = silent_socket.metrics();
        let silent_initial = ConnectionId::new(b"parallel-init-slow").unwrap();
        let silent_client = ConnectionId::new(b"parallel-cli-slow").unwrap();
        let silent_server = ConnectionId::new(b"parallel-srv-slow").unwrap();
        endpoint
            .begin_authenticated_accept(
                &cx,
                server_driver(),
                silent_peer,
                silent_initial,
                silent_server,
                H3_ALPN,
            )
            .unwrap();
        let mut silent_connect = Box::pin(NativeQuicUdpConnection::connect(
            &cx,
            silent_socket,
            server_addr,
            client_driver(),
            silent_initial,
            silent_client,
            config,
            H3_ALPN,
        ));
        // Hold the first admission after its real Initial reaches the kernel.
        // No server receive has run yet, so this witnesses an incomplete TLS
        // handshake without relying on timing or a sleep.
        std::future::poll_fn(|task_cx| {
            assert!(silent_connect.as_mut().poll(task_cx).is_pending());
            if silent_metrics.packets_sent.load(Ordering::SeqCst) > 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let ready_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let ready_peer = ready_socket.local_addr();
        let ready_initial = ConnectionId::new(b"parallel-init-ready").unwrap();
        let ready_client = ConnectionId::new(b"parallel-cli-ready").unwrap();
        let ready_server = ConnectionId::new(b"parallel-srv-ready").unwrap();
        endpoint
            .begin_authenticated_accept(
                &cx,
                server_driver(),
                ready_peer,
                ready_initial,
                ready_server,
                H3_ALPN,
            )
            .expect("the second TLS admission has its own bounded slot");
        assert!(matches!(
            endpoint.begin_authenticated_accept(
                &cx,
                server_driver(),
                silent_peer,
                ConnectionId::new(b"parallel-init-full").unwrap(),
                ConnectionId::new(b"parallel-srv-full").unwrap(),
                H3_ALPN,
            ),
            Err(ManagedEndpointError::InvalidConfig(reason))
                if reason.contains("capacity exhausted")
        ));
        // Pending admissions reserve capacity without publishing an
        // unauthenticated connection in the application router.
        assert_eq!(endpoint.connection_stats().active_connections, 1);
        assert_eq!(endpoint.connection_stats().established_connections, 1);
        assert!(
            endpoint
                .take_authenticated_accept_result_with_id()
                .is_none()
        );
        assert!(endpoint.negotiated_alpn(silent_server).is_err());
        assert!(endpoint.negotiated_alpn(ready_server).is_err());
        let mut ready_socket = Some(ready_socket);
        let mut ready_owner = None;
        for round in 0..2 {
            let request = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("POST".to_owned()),
                    scheme: Some("https".to_owned()),
                    authority: Some("localhost".to_owned()),
                    path: Some(format!("/concurrent-admission/{round}")),
                    ..H3PseudoHeaders::default()
                },
                Vec::new(),
            )
            .unwrap();
            let request_body = format!("surviving request {round}");
            let response_body = format!("surviving response {round}");
            let response_head = H3ResponseHead::new(200, Vec::new()).unwrap();
            let stream = client_h3
                .send_request(
                    &cx,
                    survivor.connection_mut(),
                    &request,
                    Bytes::from(request_body.clone()),
                )
                .unwrap();
            let completed = AtomicUsize::new(0);
            let survivor_round = async {
                survivor.flush(&cx).await.unwrap();
                let mut received_head = None;
                let mut received_body = Vec::new();
                loop {
                    survivor.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    for event in drain_h3_events(&cx, &mut client_h3, survivor.connection_mut()) {
                        match event {
                            NativeH3Event::ResponseHeaders { stream_id, head } => {
                                assert_eq!(stream_id, stream);
                                assert!(received_head.replace(head).is_none());
                            }
                            NativeH3Event::Data { stream_id, bytes } => {
                                assert_eq!(stream_id, stream);
                                received_body.extend_from_slice(&bytes);
                            }
                            NativeH3Event::Finished { stream_id } => {
                                assert_eq!(stream_id, stream);
                                assert_eq!(received_head.as_ref(), Some(&response_head));
                                assert_eq!(received_body, response_body.as_bytes());
                                completed.fetch_or(1, Ordering::SeqCst);
                                return;
                            }
                            other => panic!("unexpected survivor H3 event: {other:?}"),
                        }
                    }
                }
            };
            let ready_handshake = async {
                let owner = if let Some(socket) = ready_socket.take() {
                    Some(
                        NativeQuicUdpConnection::connect(
                            &cx,
                            socket,
                            server_addr,
                            client_driver(),
                            ready_initial,
                            ready_client,
                            config,
                            H3_ALPN,
                        )
                        .await
                        .expect("a silent first admission must not block the second client"),
                    )
                } else {
                    None
                };
                completed.fetch_or(2, Ordering::SeqCst);
                owner
            };
            let mut received_head = None;
            let mut received_body = Vec::new();
            let mut replied = false;
            let mut admitted = round != 0;
            let server_round =
                endpoint.run_event_loop_with_application(&cx, |cx, endpoint, task_cx| {
                    endpoint
                        .with_connection_mut(cx, survivor_cid, |connection| {
                            for event in drain_h3_events(cx, &mut server_h3, connection) {
                                match event {
                                    NativeH3Event::RequestHeaders { stream_id, head } => {
                                        assert_eq!(stream_id, stream);
                                        assert!(received_head.replace(head).is_none());
                                    }
                                    NativeH3Event::Data { stream_id, bytes } => {
                                        assert_eq!(stream_id, stream);
                                        received_body.extend_from_slice(&bytes);
                                    }
                                    NativeH3Event::Finished { stream_id } => {
                                        assert_eq!(stream_id, stream);
                                        assert_eq!(received_head.as_ref(), Some(&request));
                                        assert_eq!(received_body, request_body.as_bytes());
                                        assert!(!replied);
                                        server_h3
                                            .send_response(
                                                cx,
                                                connection,
                                                stream,
                                                &response_head,
                                                Bytes::from(response_body.clone()),
                                            )
                                            .unwrap();
                                        replied = true;
                                    }
                                    other => panic!("unexpected server H3 event: {other:?}"),
                                }
                            }
                        })
                        .unwrap();
                    if let Some((cid, result)) = endpoint.take_authenticated_accept_result_with_id()
                    {
                        assert_eq!(round, 0);
                        assert!(!admitted, "each admission completes exactly once");
                        assert_eq!(
                            cid, ready_server,
                            "completion is attributed to its own slot"
                        );
                        assert_eq!(result.unwrap(), ready_server);
                        assert!(endpoint.negotiated_alpn(silent_server).is_err());
                        admitted = true;
                    }
                    if admitted && replied && completed.load(Ordering::SeqCst) == 3 {
                        Poll::Ready(Ok(()))
                    } else {
                        task_cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                });
            let (((), connected), driven) = asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(15),
                zip(zip(survivor_round, ready_handshake), server_round),
            )
            .await
            .expect("concurrent TLS and survivor H3 must make native UDP progress");
            driven.unwrap();
            if let Some(owner) = connected {
                assert!(ready_owner.replace(owner).is_none());
            }
            assert_eq!(endpoint.local_addr(), server_addr);
            assert_eq!(endpoint.endpoint_id(), endpoint_id);
            assert_eq!(endpoint.negotiated_alpn(survivor_cid).unwrap(), H3_ALPN);
            assert_eq!(endpoint.negotiated_alpn(ready_server).unwrap(), H3_ALPN);
            assert_eq!(endpoint.connection_stats().established_connections, 2);
            assert!(
                endpoint
                    .take_authenticated_accept_result_with_id()
                    .is_none()
            );
            if round == 0 {
                assert_eq!(endpoint.connection_stats().active_connections, 2);
                endpoint.remove_connection(&cx, silent_server).unwrap();
                assert_eq!(
                    endpoint.take_authenticated_accept_result_with_id(),
                    Some((silent_server, Err(ManagedEndpointError::Cancelled)))
                );
                assert!(
                    endpoint
                        .take_authenticated_accept_result_with_id()
                        .is_none()
                );
            }
            assert_eq!(endpoint.connection_stats().active_connections, 2);
        }
        let ready_owner = ready_owner.unwrap();
        assert_eq!(ready_owner.peer_addr(), server_addr);
        assert_eq!(ready_owner.local_addr(), ready_peer);
        assert_eq!(ready_owner.peer_connection_id(), ready_server);
        assert_eq!(ready_owner.negotiated_alpn(), H3_ALPN);
        drop(silent_connect);
        drop(ready_owner);
        drop(survivor);
        endpoint.shutdown(&cx).await.unwrap();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn authenticated_managed_bound_server_discovers_peers_and_preserves_survivor() {
    let runtime = managed_runtime();
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let config = connection_config();
        let mut endpoint = ManagedQuicEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            ManagedEndpointConfig {
                is_server: true,
                max_connections: 2,
                packet_batch_size: 1,
                connection_config: config,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .unwrap();
        endpoint
            .configure_authenticated_server(
                &cx,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![MANAGED_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(config),
                MANAGED_ALPN,
            )
            .unwrap();
        endpoint.set_authenticated_accept_limit(2).unwrap();
        let server_addr = endpoint.local_addr();
        let endpoint_id = endpoint.endpoint_id();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        let client_driver = || {
            QuicHandshakeDriver::client(
                client_config(
                    vec![parse_one_cert(CA_CERT_PEM)],
                    vec![MANAGED_ALPN.to_vec()],
                )
                .unwrap(),
                ServerName::try_from("localhost").unwrap(),
                transport_parameters(config),
            )
            .unwrap()
        };
        let first_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let first_addr = first_socket.local_addr();
        let first_metrics = first_socket.metrics();
        let first_initial = ConnectionId::new(b"discover-initial-a").unwrap();
        let first_client_cid = ConnectionId::new(b"discover-client-a").unwrap();
        // The fresh bound server has no imported owner, peer address, or CID
        // registration. Only this real Initial can start its first handshake.
        let (first, first_admitted) = asupersync::time::timeout(
            cx.now(),
            IO_TIMEOUT,
            zip(
                NativeQuicUdpConnection::connect(
                    &cx,
                    first_socket,
                    server_addr,
                    client_driver(),
                    first_initial,
                    first_client_cid,
                    config,
                    MANAGED_ALPN,
                ),
                endpoint.run_event_loop_with_application(&cx, |_, endpoint, _| {
                    match endpoint.take_authenticated_accept_result_with_id() {
                        Some((cid, result)) => Poll::Ready(result.map(|accepted| {
                            assert_eq!(accepted, cid);
                            cid
                        })),
                        None => Poll::Pending,
                    }
                }),
            ),
        )
        .await
        .expect("an unknown Initial must establish the first authenticated route");
        let mut first = first.unwrap();
        let first_server_cid = first_admitted.unwrap();
        assert_eq!(first_server_cid.len(), 20);
        assert_eq!(first.peer_connection_id(), first_server_cid);
        assert_eq!(first.local_connection_id(), first_client_cid);
        assert_eq!(first.local_addr(), first_addr);
        assert_eq!(first.peer_addr(), server_addr);
        assert_eq!(first.negotiated_alpn(), MANAGED_ALPN);
        assert_eq!(endpoint.connection_stats().active_connections, 1);
        assert_eq!(endpoint.connection_stats().established_connections, 1);
        assert!(first_metrics.packets_sent.load(Ordering::SeqCst) > 0);
        assert!(first_metrics.packets_received.load(Ordering::SeqCst) > 0);

        let second_socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let second_addr = second_socket.local_addr();
        let second_metrics = second_socket.metrics();
        assert_ne!(second_addr, first_addr);
        let second_initial = ConnectionId::new(b"discover-initial-b").unwrap();
        let second_client_cid = ConnectionId::new(b"discover-client-b").unwrap();
        let mut second_socket = Some(second_socket);
        let mut second_owner = None;
        let mut second_server_cid = None;
        for round in 0..2 {
            let payload = format!(
                "bound server survivor round {round}: {}",
                "udp-data".repeat(64)
            );
            let stream = first.connection_mut().open_bidi_stream(&cx).unwrap();
            first
                .connection_mut()
                .write_stream(&cx, stream, Bytes::from(payload.clone()), true)
                .unwrap();
            let completed = AtomicUsize::new(0);
            let first_exchange = async {
                first.flush(&cx).await.unwrap();
                let mut received = Vec::new();
                loop {
                    first.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    let connection = first.connection_mut();
                    received.extend_from_slice(&connection.read_stream(&cx, stream, 2048).unwrap());
                    assert!(received.len() <= payload.len());
                    if connection.is_control_eof(stream).unwrap() {
                        assert_eq!(received, payload.as_bytes());
                        completed.fetch_or(1, Ordering::SeqCst);
                        break;
                    }
                }
            };
            let second_handshake = async {
                let owner = if let Some(socket) = second_socket.take() {
                    Some(
                        NativeQuicUdpConnection::connect(
                            &cx,
                            socket,
                            server_addr,
                            client_driver(),
                            second_initial,
                            second_client_cid,
                            config,
                            MANAGED_ALPN,
                        )
                        .await
                        .expect("another unknown peer must authenticate on the same bound socket"),
                    )
                } else {
                    None
                };
                completed.fetch_or(2, Ordering::SeqCst);
                owner
            };
            let mut received = Vec::new();
            let mut replied = false;
            let server_exchange =
                endpoint.run_event_loop_with_application(&cx, |cx, endpoint, task_cx| {
                    while let Some((cid, result)) =
                        endpoint.take_authenticated_accept_result_with_id()
                    {
                        assert_eq!(round, 0);
                        assert_eq!(result.unwrap(), cid);
                        assert!(second_server_cid.replace(cid).is_none());
                        assert_eq!(cid.len(), 20);
                        assert_ne!(cid, first_server_cid);
                        assert_eq!(endpoint.negotiated_alpn(cid).unwrap(), MANAGED_ALPN);
                    }
                    endpoint
                        .with_connection_mut(cx, first_server_cid, |connection| {
                            for _ in 0..8 {
                                let readiness =
                                    match connection.poll_next_readable_stream(cx, task_cx) {
                                        Poll::Ready(Ok(readiness)) => readiness,
                                        Poll::Ready(Err(error)) => {
                                            panic!("survivor readiness: {error}")
                                        }
                                        Poll::Pending => break,
                                    };
                                assert_eq!(readiness.stream_id, stream);
                                received.extend_from_slice(
                                    &connection.read_stream(cx, stream, 2048).unwrap(),
                                );
                                assert!(received.len() <= payload.len());
                                if connection.is_control_eof(stream).unwrap() && !replied {
                                    assert_eq!(received, payload.as_bytes());
                                    connection
                                        .write_stream(
                                            cx,
                                            stream,
                                            Bytes::from(payload.clone()),
                                            true,
                                        )
                                        .unwrap();
                                    replied = true;
                                }
                            }
                        })
                        .unwrap();
                    if second_server_cid.is_some()
                        && replied
                        && completed.load(Ordering::SeqCst) == 3
                    {
                        Poll::Ready(Ok(()))
                    } else {
                        task_cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                });
            let (((), connected), driven) = asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(15),
                zip(zip(first_exchange, second_handshake), server_exchange),
            )
            .await
            .expect("autonomous admission and survivor traffic must both make progress");
            driven.unwrap();
            if let Some(owner) = connected {
                assert_eq!(owner.local_addr(), second_addr);
                assert_eq!(owner.local_connection_id(), second_client_cid);
                assert_eq!(Some(owner.peer_connection_id()), second_server_cid);
                assert_eq!(owner.peer_addr(), server_addr);
                assert_eq!(owner.negotiated_alpn(), MANAGED_ALPN);
                assert!(second_owner.replace(owner).is_none());
            }
            assert_eq!(endpoint.local_addr(), server_addr);
            assert_eq!(endpoint.endpoint_id(), endpoint_id);
            if round == 0 {
                assert_eq!(endpoint.connection_stats().established_connections, 2);
                endpoint
                    .remove_connection(&cx, second_server_cid.unwrap())
                    .unwrap();
                assert!(
                    endpoint
                        .take_authenticated_accept_result_with_id()
                        .is_none()
                );
                assert!(
                    endpoint
                        .negotiated_alpn(second_server_cid.unwrap())
                        .is_err()
                );
                drop(second_owner.take());
                // Prove actual parked cancellation, then resume the same
                // authenticated bound owner for another survivor exchange.
                endpoint = managed_cancel_parked(&cx, endpoint).await;
            }
            assert_eq!(endpoint.connection_stats().active_connections, 1);
            assert_eq!(
                endpoint.negotiated_alpn(first_server_cid).unwrap(),
                MANAGED_ALPN
            );
        }
        assert!(second_metrics.packets_sent.load(Ordering::SeqCst) > 0);
        assert!(second_metrics.packets_received.load(Ordering::SeqCst) > 0);
        drop(first);
        endpoint.shutdown(&cx).await.unwrap();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        assert!(
            endpoint
                .take_authenticated_accept_result_with_id()
                .is_none()
        );
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

mod native_h3_listener_live {
    use super::*;
    use std::num::NonZeroUsize;

    use asupersync::web::{
        AsyncCxFnHandler, AsyncCxFnHandler1, Http3StreamResponder, NativeH3Listener,
        NativeH3ListenerConfig,
    };

    async fn connect(
        cx: &Cx,
        server_addr: std::net::SocketAddr,
        peer: u8,
    ) -> (NativeQuicUdpConnection, NativeH3Session) {
        connect_with_config(cx, server_addr, peer, connection_config()).await
    }

    async fn connect_with_config(
        cx: &Cx,
        server_addr: std::net::SocketAddr,
        peer: u8,
        config: NativeQuicConnectionConfig,
    ) -> (NativeQuicUdpConnection, NativeH3Session) {
        let socket = QuicUdpEndpoint::bind(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let mut owner = NativeQuicUdpConnection::connect(
            cx,
            socket,
            server_addr,
            QuicHandshakeDriver::client(
                client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![H3_ALPN.to_vec()]).unwrap(),
                ServerName::try_from("localhost").unwrap(),
                transport_parameters(config),
            )
            .unwrap(),
            ConnectionId::new(format!("listener-init-{peer}").as_bytes()).unwrap(),
            ConnectionId::new(format!("listener-client-{peer}").as_bytes()).unwrap(),
            config,
            H3_ALPN,
        )
        .await
        .expect("public listener authenticates an unknown real UDP peer");
        assert_eq!(owner.negotiated_alpn(), H3_ALPN);
        assert_eq!(owner.peer_addr(), server_addr);
        let mut session = NativeH3Session::client();
        session
            .initialize(cx, owner.connection_mut(), H3Settings::default())
            .unwrap();
        owner.flush(cx).await.unwrap();
        loop {
            owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
            let events = drain_h3_events(cx, &mut session, owner.connection_mut());
            if !events.is_empty() {
                assert_eq!(events, vec![NativeH3Event::Settings(H3Settings::default())]);
                break;
            }
        }
        (owner, session)
    }

    fn request(path: &str) -> H3RequestHead {
        H3RequestHead::new(
            H3PseudoHeaders {
                method: Some("POST".to_owned()),
                scheme: Some("https".to_owned()),
                authority: Some("localhost".to_owned()),
                path: Some(path.to_owned()),
                ..H3PseudoHeaders::default()
            },
            Vec::new(),
        )
        .unwrap()
    }

    async fn response(
        cx: &Cx,
        owner: &mut NativeQuicUdpConnection,
        session: &mut NativeH3Session,
        path: &str,
        expected_head: &H3ResponseHead,
        expected_body: &[u8],
    ) {
        let stream = session
            .send_request(cx, owner.connection_mut(), &request(path), Bytes::new())
            .unwrap();
        owner.flush(cx).await.unwrap();
        receive_response(cx, owner, session, stream, expected_head, expected_body).await;
    }

    async fn receive_response(
        cx: &Cx,
        owner: &mut NativeQuicUdpConnection,
        session: &mut NativeH3Session,
        stream: asupersync::net::quic_native::StreamId,
        expected_head: &H3ResponseHead,
        expected_body: &[u8],
    ) {
        let mut received_head = None;
        let mut received_body = Vec::new();
        loop {
            owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
            for event in drain_h3_events(cx, session, owner.connection_mut()) {
                match event {
                    NativeH3Event::ResponseHeaders { stream_id, head } => {
                        assert_eq!(stream_id, stream);
                        assert!(received_head.replace(head).is_none());
                    }
                    NativeH3Event::Data { stream_id, bytes } => {
                        assert_eq!(stream_id, stream);
                        received_body.extend_from_slice(&bytes);
                        assert!(received_body.len() <= expected_body.len());
                    }
                    NativeH3Event::Finished { stream_id } => {
                        assert_eq!(stream_id, stream);
                        assert_eq!(received_head.as_ref(), Some(expected_head));
                        assert_eq!(received_body, expected_body);
                        return;
                    }
                    other => panic!("unexpected listener response event: {other:?}"),
                }
            }
        }
    }

    async fn acknowledge_shutdown_goaway(
        cx: &Cx,
        owner: &mut NativeQuicUdpConnection,
        session: &mut NativeH3Session,
        expected_goaway: u64,
        cancelled_stream: Option<asupersync::net::quic_native::StreamId>,
    ) {
        loop {
            // Receiving also flushes QUIC ACKs. Keep the peer socket alive
            // until the listener's final GOAWAY is actually acknowledged.
            owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
            let mut goaway = false;
            for event in drain_h3_events(cx, session, owner.connection_mut()) {
                match event {
                    NativeH3Event::Goaway(id) => {
                        assert_eq!(id, expected_goaway);
                        assert!(!goaway);
                        goaway = true;
                    }
                    NativeH3Event::StreamReset {
                        stream_id,
                        error_code,
                        ..
                    } => {
                        assert_eq!(Some(stream_id), cancelled_stream);
                        assert_eq!(error_code, asupersync::http::h3_quic::H3_REQUEST_CANCELLED);
                    }
                    other => panic!("unexpected listener shutdown event: {other:?}"),
                }
            }
            owner.flush(cx).await.unwrap();
            if goaway {
                return;
            }
        }
    }

    /// Runs the listener to its end and then says so to `answer_until_drained`.
    async fn serve_until_drained<T>(serving: impl Future<Output = T>, drained: &AtomicBool) -> T {
        let report = serving.await;
        drained.store(true, Ordering::SeqCst);
        report
    }

    /// Keeps every client reading and acknowledging until the listener has
    /// returned.
    ///
    /// The listener has drained when nothing it sent is in flight. Its event
    /// loop asks the timer before the socket, so after a pause of the thread it
    /// sends a probe first and reads the last acknowledgement second. A client
    /// that has left by then never answers that probe, and the listener waits
    /// for its whole `drain_timeout`.
    async fn answer_until_drained(
        cx: &Cx,
        owners: Vec<&mut NativeQuicUdpConnection>,
        drained: &AtomicBool,
    ) {
        let mut answering: Vec<_> = owners
            .into_iter()
            .map(|owner| {
                Box::pin(async move {
                    while !drained.load(Ordering::SeqCst) {
                        let stop = std::pin::pin!(std::future::poll_fn(|_| {
                            if drained.load(Ordering::SeqCst) {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }));
                        owner
                            .drive_io_once_or_wake(cx, IO_TIMEOUT, stop)
                            .await
                            .unwrap();
                    }
                })
            })
            .collect();
        std::future::poll_fn(|task_cx| {
            answering.retain_mut(|owner| owner.as_mut().poll(task_cx).is_pending());
            if answering.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    struct ProducerRetired(Arc<AtomicUsize>);

    impl Drop for ProducerRetired {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn authenticated_listener_large_request_replenishes_stream_and_connection_credit() {
        use asupersync::http::h3_native::{H3Frame, qpack_encode_request_field_section};
        use asupersync::web::extract::RawBody;

        const INITIAL_WINDOW: u64 = 64;
        const RECEIVE_WINDOW: u64 = 128;
        const BODY_BYTES: usize = 1024;
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let expected_body: Vec<u8> = (0..BODY_BYTES)
                .map(|index| u8::try_from(index % 251).unwrap())
                .collect();
            let handler_body = expected_body.clone();
            let handler_calls = Arc::new(AtomicUsize::new(0));
            let calls_for_handler = Arc::clone(&handler_calls);
            let router = Router::new()
                .route(
                    "/upload",
                    post(AsyncCxFnHandler1::<_, RawBody>::new(
                        move |_cx: Cx, body: RawBody| {
                            let expected = handler_body.clone();
                            let calls = Arc::clone(&calls_for_handler);
                            async move {
                                assert_eq!(body.0.as_ref(), expected.as_slice());
                                calls.fetch_add(1, Ordering::SeqCst);
                                Response::new(StatusCode::OK, body.0)
                            }
                        },
                    )),
                )
                .without_default_trace();
            let transport = NativeQuicConnectionConfig {
                recv_window: INITIAL_WINDOW,
                connection_recv_limit: INITIAL_WINDOW,
                ..connection_config()
            };
            let mut config = NativeH3ListenerConfig::default();
            config.endpoint.max_connections = 1;
            config.endpoint.packet_batch_size = 1;
            config.endpoint.connection_config = transport;
            config.receive_window_bytes = RECEIVE_WINDOW;
            let listener = NativeH3Listener::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                router,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(transport),
                config,
            )
            .await
            .unwrap();
            let address = listener.local_addr();
            let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
            let serving = listener.serve_with_shutdown(&cx, async {
                shutdown_rx.recv(&cx).await.unwrap();
            });
            let drained = AtomicBool::new(false);
            let client = async {
                let (mut owner, mut session) = connect(&cx, address, 21).await;
                let stream = owner.connection_mut().open_bidi_stream(&cx).unwrap();
                assert_eq!(
                    owner
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap()
                        .send_credit
                        .limit(),
                    INITIAL_WINDOW
                );
                assert!(
                    owner
                        .connection()
                        .inner()
                        .streams()
                        .connection_send_remaining()
                        <= INITIAL_WINDOW
                );
                // Frame one logical H3 request, then admit its QUIC byte
                // fragments only as the peer grants stream AND MAX_DATA credit.
                let mut wire = Vec::new();
                H3Frame::Headers(qpack_encode_request_field_section(&request("/upload")).unwrap())
                    .encode(&mut wire)
                    .unwrap();
                H3Frame::Data(expected_body.clone())
                    .encode(&mut wire)
                    .unwrap();
                let mut offset = 0;
                let mut writes = 0;
                while offset < wire.len() {
                    let capacity = {
                        let mut task_cx = Context::from_waker(Waker::noop());
                        match owner.connection_mut().poll_stream_write_ready(
                            &cx,
                            stream,
                            1,
                            &mut task_cx,
                        ) {
                            Poll::Ready(Ok(capacity)) => usize::try_from(capacity).unwrap(),
                            Poll::Ready(Err(error)) => panic!("large request send credit: {error}"),
                            Poll::Pending => 0,
                        }
                    };
                    if capacity > 0 {
                        let end = (offset + capacity.min(RECEIVE_WINDOW as usize)).min(wire.len());
                        owner
                            .connection_mut()
                            .write_stream(
                                &cx,
                                stream,
                                Bytes::copy_from_slice(&wire[offset..end]),
                                end == wire.len(),
                            )
                            .unwrap();
                        offset = end;
                        writes += 1;
                        owner.flush(&cx).await.unwrap();
                    }
                    if offset < wire.len() {
                        assert_eq!(
                            handler_calls.load(Ordering::SeqCst),
                            0,
                            "Router must wait for complete request DATA and FIN"
                        );
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    }
                }
                assert!(writes > 2 && wire.len() > RECEIVE_WINDOW as usize * 4);
                assert!(
                    owner
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap()
                        .send_credit
                        .limit()
                        > INITIAL_WINDOW
                );
                receive_response(
                    &cx,
                    &mut owner,
                    &mut session,
                    stream,
                    &H3ResponseHead::new(200, Vec::new()).unwrap(),
                    &expected_body,
                )
                .await;
                assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
                shutdown_tx.send(&cx, ()).unwrap();
                acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 4, None)
                    .await;
                answer_until_drained(&cx, vec![&mut owner], &drained).await;
            };
            let serving = serve_until_drained(serving, &drained);
            let (report, ()) =
                asupersync::time::timeout(cx.now(), Duration::from_secs(20), zip(serving, client))
                    .await
                    .expect(
                        "request larger than both initial windows must recharge and reach Router",
                    );
            let report = report.unwrap();
            assert_eq!(report.accepted_connections, 1);
            assert_eq!(report.completed_requests, 1);
            assert_eq!(report.failed_connections, 0);
            assert_eq!(report.cancelled_requests, 0);
            assert_eq!(report.refused_requests, 0);
            assert!(!report.drain_timed_out);
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
    }

    /// br-asupersync-nbixp2 M3: the listener grants the peer its pending-request
    /// cap of open request streams and raises the grant with MAX_STREAMS as
    /// requests finish. A client that sends more requests than the cap is held
    /// back by stream credit and every request completes; none is refused with
    /// H3_REQUEST_REJECTED, and none spends the connection's request lifetime.
    #[test]
    fn authenticated_listener_grants_request_stream_credit_as_requests_finish() {
        use asupersync::web::extract::RawBody;
        use std::collections::BTreeMap;

        const CAP: usize = 2;
        const REQUESTS: usize = 6;
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let router =
                Router::new()
                    .route(
                        "/echo",
                        post(AsyncCxFnHandler1::<_, RawBody>::new(
                            |_cx: Cx, body: RawBody| async move {
                                Response::new(StatusCode::OK, body.0)
                            },
                        )),
                    )
                    .without_default_trace();
            let transport = connection_config();
            let mut config = NativeH3ListenerConfig::default();
            config.endpoint.max_connections = 1;
            config.endpoint.connection_config = transport;
            config.router = config
                .router
                .max_pending_requests(CAP)
                .max_in_flight_dispatches(CAP);
            let listener = NativeH3Listener::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                router,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(transport),
                config,
            )
            .await
            .unwrap();
            let address = listener.local_addr();
            let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
            let serving = listener.serve_with_shutdown(&cx, async {
                shutdown_rx.recv(&cx).await.unwrap();
            });
            let drained = AtomicBool::new(false);
            let client = async {
                let (mut owner, mut session) = connect(&cx, address, 31).await;
                let expected_head = H3ResponseHead::new(200, Vec::new()).unwrap();
                let mut open: BTreeMap<_, (u8, Vec<u8>)> = BTreeMap::new();
                let mut sent = 0_u8;
                let mut finished = 0;
                let mut held_back = 0;
                while finished < REQUESTS {
                    while usize::from(sent) < REQUESTS {
                        match session.send_request(
                            &cx,
                            owner.connection_mut(),
                            &request("/echo"),
                            Bytes::from(vec![sent]),
                        ) {
                            Ok(stream) => {
                                open.insert(stream, (sent, Vec::new()));
                                sent += 1;
                            }
                            Err(_) => {
                                held_back += 1;
                                break;
                            }
                        }
                    }
                    owner.flush(&cx).await.unwrap();
                    owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    for event in drain_h3_events(&cx, &mut session, owner.connection_mut()) {
                        match event {
                            NativeH3Event::ResponseHeaders { stream_id, head } => {
                                assert!(open.contains_key(&stream_id));
                                assert_eq!(head, expected_head);
                            }
                            NativeH3Event::Data { stream_id, bytes } => {
                                open.get_mut(&stream_id)
                                    .expect("data for an open request")
                                    .1
                                    .extend_from_slice(&bytes);
                            }
                            NativeH3Event::Finished { stream_id } => {
                                let (index, body) =
                                    open.remove(&stream_id).expect("an open request finishes");
                                assert_eq!(body, vec![index]);
                                finished += 1;
                            }
                            other => panic!("unexpected listener response event: {other:?}"),
                        }
                    }
                }
                assert!(
                    held_back > 0,
                    "the client met the advertised stream credit before MAX_STREAMS raised it"
                );
                shutdown_tx.send(&cx, ()).unwrap();
                acknowledge_shutdown_goaway(
                    &cx,
                    &mut owner,
                    &mut session,
                    4 * u64::try_from(REQUESTS).unwrap(),
                    None,
                )
                .await;
                answer_until_drained(&cx, vec![&mut owner], &drained).await;
            };
            let serving = serve_until_drained(serving, &drained);
            let (report, ()) =
                asupersync::time::timeout(cx.now(), Duration::from_secs(20), zip(serving, client))
                    .await
                    .expect("requests past the stream credit wait for MAX_STREAMS and complete");
            let report = report.unwrap();
            assert_eq!(report.accepted_connections, 1);
            assert_eq!(report.completed_requests, u64::try_from(REQUESTS).unwrap());
            assert_eq!(report.refused_requests, 0);
            assert_eq!(report.cancelled_requests, 0);
            assert_eq!(report.failed_connections, 0);
            assert!(!report.drain_timed_out);
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
    }

    #[test]
    fn authenticated_listener_buffered_response_deadline_reclaims_global_slot() {
        response_deadline_reclaims_global_slot(false);
    }

    #[test]
    fn authenticated_listener_finished_producer_deadline_reclaims_global_slot() {
        response_deadline_reclaims_global_slot(true);
    }

    fn response_deadline_reclaims_global_slot(produced: bool) {
        use asupersync::time::{TimerDriverHandle, VirtualClock};
        use asupersync::types::Time;

        const WINDOW: u64 = 64;
        const BODY_BYTES: usize = 256;
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .with_timer_driver(timer.clone())
            .build()
            .unwrap();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
            let cx = Cx::current().unwrap();
            let body_finished = Arc::new(AtomicUsize::new(0));
            let request_context = Arc::new(std::sync::Mutex::new(None::<Cx>));
            let finished_for_handler = Arc::clone(&body_finished);
            let context_for_handler = Arc::clone(&request_context);
            let router = if produced {
                Router::new().route(
                    "/blocked",
                    post(AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                        move |handler_cx: Cx, responder: Http3StreamResponder| {
                            let finished = Arc::clone(&finished_for_handler);
                            let context = Arc::clone(&context_for_handler);
                            async move {
                                *context.lock().unwrap() = Some(handler_cx);
                                responder.streaming(
                                    StatusCode::OK,
                                    NonZeroUsize::MIN,
                                    NonZeroUsize::new(BODY_BYTES).unwrap(),
                                    move |producer_cx, mut sender| async move {
                                        sender
                                            .send_chunk(&producer_cx, &[0x41; BODY_BYTES])
                                            .await?;
                                        sender.finish(&producer_cx)?;
                                        finished.fetch_add(1, Ordering::SeqCst);
                                        Ok(sender)
                                    },
                                )
                            }
                        },
                    )),
                )
            } else {
                Router::new().route(
                    "/blocked",
                    post(AsyncCxFnHandler::new(move |handler_cx: Cx| {
                        let finished = Arc::clone(&finished_for_handler);
                        let context = Arc::clone(&context_for_handler);
                        async move {
                            *context.lock().unwrap() = Some(handler_cx);
                            finished.fetch_add(1, Ordering::SeqCst);
                            Response::new(StatusCode::OK, vec![0x41; BODY_BYTES])
                        }
                    })),
                )
            }
            .route(
                "/survivor",
                post(FnHandler::new(|| {
                    Response::new(StatusCode::OK, "slot reclaimed")
                })),
            )
            .without_default_trace();
            let mut config = NativeH3ListenerConfig::default();
            config.endpoint.max_connections = 2;
            config.endpoint.packet_batch_size = 1;
            config.endpoint.connection_config = connection_config();
            config.max_concurrent_requests = 1;
            config.request_timeout = Duration::from_secs(1);
            config.request_drain_timeout = Duration::from_secs(1);
            let listener = NativeH3Listener::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                router,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(connection_config()),
                config,
            )
            .await
            .unwrap();
            let address = listener.local_addr();
            let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
            let serving = listener.serve_with_shutdown(&cx, async {
                shutdown_rx.recv(&cx).await.unwrap();
            });
            let drained = AtomicBool::new(false);
            let clients = async {
                let ((mut blocked, mut blocked_h3), (mut survivor, mut survivor_h3)) = zip(
                    connect_with_config(
                        &cx,
                        address,
                        11,
                        NativeQuicConnectionConfig {
                            recv_window: WINDOW,
                            ..connection_config()
                        },
                    ),
                    connect(&cx, address, 12),
                )
                .await;
                let stream = blocked_h3
                    .send_request(
                        &cx,
                        blocked.connection_mut(),
                        &request("/blocked"),
                        Bytes::new(),
                    )
                    .unwrap();
                blocked.flush(&cx).await.unwrap();
                loop {
                    blocked.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    let state = blocked
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap();
                    assert_eq!(
                        state.read_offset, 0,
                        "do not replenish response stream credit"
                    );
                    assert_eq!(state.recv_credit.limit(), WINDOW);
                    assert!(state.final_size.is_none() && state.recv_reset.is_none());
                    if body_finished.load(Ordering::SeqCst) == 1
                        && if produced {
                            state.recv_offset > 0
                        } else {
                            state.recv_offset == WINDOW
                        }
                    {
                        break;
                    }
                }
                // The real response reached its advertised window (buffered)
                // or its HEADERS arrived while its completed DATA producer is
                // blocked by a smaller window. Time has not advanced at all.
                let request_cx = request_context.lock().unwrap().clone().unwrap();
                let region = request_cx.region_id();
                assert_eq!(cx.now(), Time::from_secs(0));
                assert_eq!(request_cx.budget().deadline, Some(Time::from_secs(1)));
                assert!(!request_cx.is_cancel_requested());
                assert!(
                    asupersync::runtime::Runtime::current_handle()
                        .unwrap()
                        .diagnostics()
                        .unwrap()
                        .explain_region_open(region)
                        .region_state
                        .is_some()
                );
                clock.advance_to(Time::from_secs(2));
                let _ = timer.process_timers();
                loop {
                    blocked.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    let state = blocked
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap();
                    if let Some((error_code, final_size)) = state.recv_reset {
                        assert_eq!(error_code, asupersync::http::h3_quic::H3_REQUEST_CANCELLED);
                        assert!(final_size <= WINDOW);
                        break;
                    }
                }
                if produced {
                    assert!(request_cx.cancelled_by(CancelKind::ParentCancelled));
                    assert!(request_cx.any_cause_is(CancelKind::Deadline));
                } else {
                    // The shared server hop has always attributed its own
                    // request-budget timer as Timeout with ASUP-E501. Require
                    // that exact contract rather than a different timer kind.
                    assert!(request_cx.cancelled_by(CancelKind::Timeout));
                    assert_eq!(
                        request_cx.cancel_reason().unwrap().message.as_deref(),
                        Some("[ASUP-E501] server request budget deadline exceeded")
                    );
                }
                let mut closed_seen = false;
                std::future::poll_fn(|task_cx| {
                    if asupersync::runtime::Runtime::current_handle()
                        .unwrap()
                        .diagnostics()
                        .unwrap()
                        .explain_region_open(region)
                        .region_state
                        .is_none()
                    {
                        if closed_seen {
                            return Poll::Ready(());
                        }
                        closed_seen = true;
                    }
                    // Give the listener a turn to publish the real region
                    // close and release its one global request slot.
                    task_cx.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
                response(
                    &cx,
                    &mut survivor,
                    &mut survivor_h3,
                    "/survivor",
                    &H3ResponseHead::new(200, Vec::new()).unwrap(),
                    b"slot reclaimed",
                )
                .await;
                shutdown_tx.send(&cx, ()).unwrap();
                zip(
                    acknowledge_shutdown_goaway(
                        &cx,
                        &mut blocked,
                        &mut blocked_h3,
                        stream.0 + 4,
                        Some(stream),
                    ),
                    acknowledge_shutdown_goaway(&cx, &mut survivor, &mut survivor_h3, 4, None),
                )
                .await;
                answer_until_drained(&cx, vec![&mut blocked, &mut survivor], &drained).await;
            };
            let serving = serve_until_drained(serving, &drained);
            let started = Instant::now();
            let mut workflow = std::pin::pin!(zip(serving, clients));
            let (report, ()) = std::future::poll_fn(|task_cx| {
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "native virtual-time workflow watchdog"
                );
                let result = workflow.as_mut().poll(task_cx);
                if result.is_pending() {
                    task_cx.waker().wake_by_ref();
                }
                result
            })
            .await;
            let report = report.unwrap();
            assert_eq!(body_finished.load(Ordering::SeqCst), 1);
            assert_eq!(report.accepted_connections, 2);
            assert_eq!(report.failed_connections, 0);
            assert_eq!(report.completed_requests, 1);
            assert_eq!(report.cancelled_requests, 1);
            assert_eq!(report.refused_requests, 0);
            assert!(!report.drain_timed_out);
            assert_eq!(timer.pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
    }

    #[test]
    fn authenticated_listener_two_peers_produced_reset_and_quiescence() {
        const FRAME_BYTES: usize = 1024;
        const BODY_FRAMES: u8 = 16;
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let listener_identity = (cx.task_id(), cx.region_id());
            let buffered_calls = Arc::new(AtomicUsize::new(0));
            let buffered_identities = Arc::new(std::sync::Mutex::new(Vec::new()));
            let finite_producer_finished = Arc::new(AtomicUsize::new(0));
            let live_producer_started = Arc::new(AtomicUsize::new(0));
            let live_producer_retired = Arc::new(AtomicUsize::new(0));
            let calls_for_handler = Arc::clone(&buffered_calls);
            let identities_for_handler = Arc::clone(&buffered_identities);
            let finished_for_handler = Arc::clone(&finite_producer_finished);
            let started_for_handler = Arc::clone(&live_producer_started);
            let retired_for_handler = Arc::clone(&live_producer_retired);
            let router = Router::new()
                .route(
                    "/buffered",
                    post(AsyncCxFnHandler::new(move |handler_cx: Cx| {
                        let calls = Arc::clone(&calls_for_handler);
                        let identities = Arc::clone(&identities_for_handler);
                        async move {
                            let identity = (handler_cx.task_id(), handler_cx.region_id());
                            assert_ne!(identity.0, listener_identity.0);
                            assert_ne!(identity.1, listener_identity.1);
                            identities.lock().unwrap().push(identity);
                            calls.fetch_add(1, Ordering::SeqCst);
                            Response::new(StatusCode::OK, "listener exact buffered response")
                                .header("x-listener", "buffered")
                        }
                    })),
                )
                .route(
                    "/produced",
                    post(AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                        move |handler_cx: Cx, responder: Http3StreamResponder| {
                            let finished = Arc::clone(&finished_for_handler);
                            async move {
                                let request_identity = (handler_cx.task_id(), handler_cx.region_id());
                                assert_ne!(request_identity.0, listener_identity.0);
                                assert_ne!(request_identity.1, listener_identity.1);
                                responder
                                    .streaming(
                                        StatusCode::OK,
                                        NonZeroUsize::MIN,
                                        NonZeroUsize::new(FRAME_BYTES).unwrap(),
                                        move |producer_cx, mut sender| async move {
                                            assert_eq!(
                                                (producer_cx.task_id(), producer_cx.region_id()),
                                                request_identity
                                            );
                                            let mut child = producer_cx
                                                .spawn(move |child_cx| async move {
                                                    assert_ne!(child_cx.task_id(), request_identity.0);
                                                    assert_eq!(child_cx.region_id(), request_identity.1);
                                                    42_u8
                                                })
                                                .expect("body producer retains its real request spawn gateway");
                                            assert_eq!(child.join(&producer_cx).await.unwrap(), 42);
                                            for frame in 0..BODY_FRAMES {
                                                sender
                                                    .send_chunk(&producer_cx, &[frame; FRAME_BYTES])
                                                    .await?;
                                            }
                                            sender.finish(&producer_cx)?;
                                            finished.fetch_add(1, Ordering::SeqCst);
                                            Ok(sender)
                                        },
                                    )
                                    .header("x-listener", "produced")
                            }
                        },
                    )),
                )
                .route(
                    "/cancel",
                    post(AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                        move |_handler_cx: Cx, responder: Http3StreamResponder| {
                            let started = Arc::clone(&started_for_handler);
                            let retired = Arc::clone(&retired_for_handler);
                            async move {
                                responder
                                    .streaming(
                                        StatusCode::OK,
                                        NonZeroUsize::MIN,
                                        NonZeroUsize::new(FRAME_BYTES).unwrap(),
                                        move |producer_cx, mut sender| async move {
                                            let _retired = ProducerRetired(retired);
                                            started.fetch_add(1, Ordering::SeqCst);
                                            loop {
                                                sender
                                                    .send_chunk(&producer_cx, &[0x5a; FRAME_BYTES])
                                                    .await?;
                                            }
                                        },
                                    )
                                    .header("x-listener", "cancel")
                            }
                        },
                    )),
                )
                .without_default_trace();
            let mut listener_config = NativeH3ListenerConfig::default();
            listener_config.endpoint = ManagedEndpointConfig {
                max_connections: 2,
                packet_batch_size: 1,
                connection_config: connection_config(),
                ..ManagedEndpointConfig::default()
            };
            let listener = NativeH3Listener::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                router,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(connection_config()),
                listener_config,
            )
            .await
            .expect("bind complete public TLS/HTTP3/Router listener");
            let address = listener.local_addr();
            assert!(address.ip().is_loopback() && address.port() != 0);
            let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
            let serving = listener.serve_with_shutdown(&cx, async {
                shutdown_rx.recv(&cx).await.unwrap();
            });
            let drained = AtomicBool::new(false);
            let clients = async {
                let ((mut a, mut a_h3), (mut b, mut b_h3)) =
                    zip(connect(&cx, address, 1), connect(&cx, address, 2)).await;
                assert_ne!(a.local_addr(), b.local_addr());
                assert_ne!(a.local_connection_id(), b.local_connection_id());
                assert_ne!(a.peer_connection_id(), b.peer_connection_id());
                let buffered_head = H3ResponseHead::new(
                    200,
                    vec![("x-listener".to_owned(), "buffered".to_owned())],
                )
                .unwrap();
                zip(
                    response(
                        &cx,
                        &mut a,
                        &mut a_h3,
                        "/buffered",
                        &buffered_head,
                        b"listener exact buffered response",
                    ),
                    response(
                        &cx,
                        &mut b,
                        &mut b_h3,
                        "/buffered",
                        &buffered_head,
                        b"listener exact buffered response",
                    ),
                )
                .await;
                let expected_body: Vec<u8> = (0..BODY_FRAMES)
                    .flat_map(|frame| [frame; FRAME_BYTES])
                    .collect();
                response(
                    &cx,
                    &mut a,
                    &mut a_h3,
                    "/produced",
                    &H3ResponseHead::new(
                        200,
                        vec![("x-listener".to_owned(), "produced".to_owned())],
                    )
                    .unwrap(),
                    &expected_body,
                )
                .await;
                assert_eq!(finite_producer_finished.load(Ordering::SeqCst), 1);
                let cancelled_stream = a_h3
                    .send_request(&cx, a.connection_mut(), &request("/cancel"), Bytes::new())
                    .unwrap();
                a.flush(&cx).await.unwrap();
                let mut head_seen = false;
                let mut data_seen = false;
                while !head_seen || !data_seen {
                    a.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    for event in drain_h3_events(&cx, &mut a_h3, a.connection_mut()) {
                        match event {
                            NativeH3Event::ResponseHeaders { stream_id, head } => {
                                assert_eq!(stream_id, cancelled_stream);
                                assert!(!head_seen);
                                assert_eq!(
                                    head,
                                    H3ResponseHead::new(
                                        200,
                                        vec![("x-listener".to_owned(), "cancel".to_owned())],
                                    )
                                    .unwrap()
                                );
                                head_seen = true;
                            }
                            NativeH3Event::Data { stream_id, bytes } => {
                                assert_eq!(stream_id, cancelled_stream);
                                assert!(
                                    !bytes.is_empty() && bytes.iter().all(|byte| *byte == 0x5a)
                                );
                                data_seen = true;
                            }
                            other => {
                                panic!("live producer must remain open before reset: {other:?}")
                            }
                        }
                    }
                }
                assert_eq!(live_producer_started.load(Ordering::SeqCst), 1);
                assert_eq!(live_producer_retired.load(Ordering::SeqCst), 0);
                a_h3.cancel_request(&cx, a.connection_mut(), cancelled_stream)
                    .unwrap();
                assert!(a.flush(&cx).await.unwrap() > 0);
                let retired = std::future::poll_fn(|task_cx| {
                    if live_producer_retired.load(Ordering::SeqCst) == 1 {
                        Poll::Ready(())
                    } else {
                        task_cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                });
                asupersync::time::timeout(
                    cx.now(),
                    IO_TIMEOUT,
                    zip(
                        retired,
                        response(
                            &cx,
                            &mut b,
                            &mut b_h3,
                            "/buffered",
                            &buffered_head,
                            b"listener exact buffered response",
                        ),
                    ),
                )
                .await
                .expect("one peer reset must drain its producer while the other peer responds");
                assert_eq!(buffered_calls.load(Ordering::SeqCst), 3);
                assert_eq!(live_producer_retired.load(Ordering::SeqCst), 1);
                shutdown_tx.send(&cx, ()).unwrap();
                zip(
                    acknowledge_shutdown_goaway(
                        &cx,
                        &mut a,
                        &mut a_h3,
                        cancelled_stream.0 + 4,
                        Some(cancelled_stream),
                    ),
                    acknowledge_shutdown_goaway(&cx, &mut b, &mut b_h3, 8, None),
                )
                .await;
                // The last acknowledgement is on its way and the listener has
                // not read it. Its probe timer is due after this pause.
                std::thread::sleep(Duration::from_millis(500));
                answer_until_drained(&cx, vec![&mut a, &mut b], &drained).await;
            };
            let serving = serve_until_drained(serving, &drained);
            let (report, ()) =
                asupersync::time::timeout(cx.now(), Duration::from_secs(30), zip(serving, clients))
                    .await
                    .expect("complete listener workflow must finish within its native watchdog");
            let report = report.expect("listener closes all request regions on shutdown");
            assert_eq!(report.accepted_connections, 2);
            assert_eq!(report.failed_connections, 0);
            assert_eq!(report.completed_requests, 4);
            assert_eq!(report.refused_requests, 0);
            assert_eq!(report.cancelled_requests, 1);
            assert!(!report.drain_timed_out);
            assert_eq!(live_producer_retired.load(Ordering::SeqCst), 1);
            let identities = buffered_identities.lock().unwrap();
            assert_eq!(identities.len(), 3);
            for (index, identity) in identities.iter().enumerate() {
                assert!(
                    identities[index + 1..]
                        .iter()
                        .all(|other| { identity.0 != other.0 && identity.1 != other.1 })
                );
            }
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
    }

    /// An Initial flood from addresses that never answer must not starve real
    /// clients (asupersync-bi2462.107 N6, asupersync-lh8acw). The flood is 256
    /// real ClientHellos with distinct original DCIDs, sent from sockets that
    /// never read, as off-path spoofers would send them. With the default
    /// admission capacity (16), RetryPolicy::UnderPressure lets unvalidated
    /// handshakes hold at most half the slots. Every real client completes
    /// through a Retry and is served.
    #[test]
    fn authenticated_listener_serves_real_clients_through_a_spoofed_initial_flood() {
        const SPOOFED: u32 = 256;
        const CLIENTS: u8 = 3;
        const BODY: &str = "served through the flood";
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let router = Router::new()
                .route(
                    "/flood",
                    post(FnHandler::new(|| Response::new(StatusCode::OK, BODY))),
                )
                .without_default_trace();
            let mut listener_config = NativeH3ListenerConfig::default();
            listener_config.endpoint.connection_config = connection_config();
            assert_eq!(listener_config.max_pending_handshakes, 16);
            let listener = NativeH3Listener::bind(
                &cx,
                "127.0.0.1:0".parse().unwrap(),
                router,
                server_config(
                    vec![parse_one_cert(LEAF_CERT_PEM)],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(connection_config()),
                listener_config,
            )
            .await
            .expect("bind the default-capacity public listener");
            let address = listener.local_addr();
            let spoofers: Vec<std::net::UdpSocket> = (0..8)
                .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .collect();
            let hellos: Vec<Vec<u8>> = (0..SPOOFED)
                .map(|index| {
                    let mut driver = QuicHandshakeDriver::client(
                        client_config(vec![parse_one_cert(CA_CERT_PEM)], vec![H3_ALPN.to_vec()])
                            .unwrap(),
                        ServerName::try_from("localhost").unwrap(),
                        transport_parameters(connection_config()),
                    )
                    .unwrap();
                    let mut original = [0x5f; 8];
                    original[..4].copy_from_slice(&index.to_be_bytes());
                    let original = ConnectionId::new(&original).unwrap();
                    driver.install_initial_keys(original.as_bytes()).unwrap();
                    let segments = driver.pump_outbound().unwrap();
                    driver
                        .assemble_handshake_packet(
                            &segments[0],
                            original,
                            ConnectionId::new(&[0x5e; 8]).unwrap(),
                            0,
                        )
                        .unwrap()
                })
                .collect();
            assert!(hellos.iter().all(|hello| hello.len() >= 1200));
            let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
            let serving = listener.serve_with_shutdown(&cx, async {
                shutdown_rx.recv(&cx).await.unwrap();
            });
            let drained = AtomicBool::new(false);
            let clients = async {
                // The whole flood is on the wire before the first real client.
                for (index, hello) in hellos.iter().enumerate() {
                    spoofers[index % spoofers.len()]
                        .send_to(hello, address)
                        .unwrap();
                }
                let head = H3ResponseHead::new(200, Vec::new()).unwrap();
                let mut served = Vec::new();
                for peer in 0..CLIENTS {
                    let started = Instant::now();
                    let (mut owner, mut session) = connect(&cx, address, 40 + peer).await;
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/flood",
                        &head,
                        BODY.as_bytes(),
                    )
                    .await;
                    eprintln!(
                        "event=h3_initial_flood_client peer={peer} spoofed={SPOOFED} elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                    served.push((owner, session));
                }
                shutdown_tx.send(&cx, ()).unwrap();
                for (owner, session) in &mut served {
                    // One request each, on client bidirectional stream 0.
                    acknowledge_shutdown_goaway(&cx, owner, session, 4, None).await;
                }
                let owners = served.iter_mut().map(|(owner, _)| owner).collect();
                answer_until_drained(&cx, owners, &drained).await;
            };
            let serving = serve_until_drained(serving, &drained);
            let (report, ()) =
                asupersync::time::timeout(cx.now(), Duration::from_secs(30), zip(serving, clients))
                    .await
                    .expect("real clients must be served while the flood holds admission slots");
            let report = report.expect("listener closes all request regions on shutdown");
            assert_eq!(report.accepted_connections, u64::from(CLIENTS));
            assert_eq!(report.completed_requests, u64::from(CLIENTS));
            assert_eq!(report.failed_connections, 0);
            assert_eq!(report.refused_requests, 0);
            assert!(!report.drain_timed_out);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
    }
}

fn managed_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn managed_source_identity() -> serde_json::Value {
    serde_json::json!({
        "test": managed_sha256(include_bytes!("quic_h3_live_udp.rs")),
        "runner": managed_sha256(include_bytes!("../scripts/run_quic_application_data_loopback_e2e.sh")),
        "manager": managed_sha256(include_bytes!("../src/net/quic_native/connection_manager.rs")),
        "managed": managed_sha256(include_bytes!("../src/net/quic_native/managed_endpoint.rs")),
        "owner": managed_sha256(include_bytes!("../src/net/quic_native/udp_connection.rs")),
        "endpoint": managed_sha256(include_bytes!("../src/net/quic_native/endpoint.rs")),
        "application": managed_sha256(include_bytes!("../src/net/quic_native/endpoint_api.rs")),
        "exports": managed_sha256(include_bytes!("../src/net/quic_native/mod.rs")),
        "handshake_driver": managed_sha256(include_bytes!("../src/net/quic_native/handshake_driver.rs")),
    })
}

fn managed_executable_sha256() -> String {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let expected = file.metadata().unwrap().len();
    assert!(
        expected > 0 && expected <= 512 * 1024 * 1024,
        "bounded executable identity"
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(total <= expected);
        hasher.update(&buffer[..count]);
    }
    assert_eq!(total, expected);
    hex::encode(hasher.finalize())
}

/// Bounds how long a managed process waits for another to reach a checkpoint.
/// Loaded RCH workers stalled healthy children for 15 to 34 s inside operations
/// that normally take a millisecond (fsync, runtime construction), so these
/// waits detect hangs, not slowness; the receipts make no performance claim.
const MANAGED_PEER_CHECKPOINT_BUDGET: Duration = Duration::from_secs(60);

fn managed_write_receipt(path: &std::path::Path, value: &serde_json::Value) {
    // These receipts pass state between processes on one host, so the page
    // cache makes them visible; durability adds nothing. An fsync here
    // stalled for tens of seconds on loaded workers and tripped the
    // two-process watchdogs. Publish by rename so a reader never sees a
    // partial receipt, and keep the write-once contract.
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    let partial = path.with_extension("json.partial");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .and_then(|mut file| std::io::Write::write_all(&mut file, &bytes))
        .unwrap();
    assert!(!path.exists(), "receipt {path:?} is written once");
    std::fs::rename(&partial, path).unwrap();
}

/// The `both_settled` of [`managed_exchange`] between two processes: a file of each side.
fn managed_settled_in(
    artifacts: &std::path::Path,
    stage: &str,
    server: bool,
) -> impl FnMut() -> bool + Send + use<> {
    let file = |role: &str| artifacts.join(format!("{stage}-{role}-settled.json"));
    let (own, other) = if server {
        (file("server"), file("client"))
    } else {
        (file("client"), file("server"))
    };
    let mut told = false;
    move || {
        if !told {
            managed_write_receipt(&own, &serde_json::json!({"pid": std::process::id()}));
            told = true;
        }
        other.exists()
    }
}

#[test]
#[ignore = "selected explicitly by the managed two-process parent with a bounded artifact directory"]
fn authenticated_managed_process_peer() {
    let role =
        std::env::var("ASUPERSYNC_MANAGED_QUIC_ROLE").expect("parent supplies the child role");
    assert!(role == "server" || role == "client");
    let server = role == "server";
    let artifacts = std::path::PathBuf::from(
        std::env::var_os("ASUPERSYNC_MANAGED_QUIC_ARTIFACT_DIR")
            .expect("parent artifact directory"),
    );
    assert!(artifacts.is_dir());
    let source = managed_source_identity();
    let executable = managed_executable_sha256();
    let runtime = managed_runtime();
    // This checked Send coercion keeps nested task wrappers from recursively
    // expanding the complete parent type in the strict TLS contributor lane.
    let parent: std::pin::Pin<
        Box<dyn Future<Output = (std::path::PathBuf, String, serde_json::Value)> + Send>,
    > = Box::pin(async move {
        let cx = Cx::current().expect("actual native child-process task Cx");
        assert!(cx.has_timer());
        let socket = QuicUdpEndpoint::bind(
            &cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let local = socket.local_addr();
        let metrics = socket.metrics();
        let server_addr = if server {
            managed_write_receipt(
                &artifacts.join("server-ready.json"),
                &serde_json::json!({
                    "server_addr": local.to_string(), "pid": std::process::id(),
                    "source": source, "executable_sha256": executable,
                }),
            );
            local
        } else {
            let address: std::net::SocketAddr =
                std::env::var("ASUPERSYNC_MANAGED_QUIC_SERVER_ADDR")
                    .expect("parent supplies actual bound server address")
                    .parse()
                    .unwrap();
            assert!(address.ip().is_loopback() && address.port() != 0);
            address
        };
        // The server's handshake gives up after a fixed silence from its peer.
        // Start it only once the client is bound and about to send, so that
        // budget never includes the client's process start: on a loaded worker
        // one client spent 15 s building its runtime.
        let client_bound = artifacts.join("client-bound.json");
        if server {
            let started = Instant::now();
            while !client_bound.exists() {
                assert!(
                    started.elapsed() < MANAGED_PEER_CHECKPOINT_BUDGET,
                    "client never bound; artifacts={artifacts:?}"
                );
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
        } else {
            managed_write_receipt(
                &client_bound,
                &serde_json::json!({"pid": std::process::id(), "local_addr": local.to_string()}),
            );
        }
        let owner = managed_handshake(&cx, socket, server, server_addr).await;
        let peer = owner.peer_addr();
        let local_cid = format!("{:?}", owner.local_connection_id());
        let peer_cid = format!("{:?}", owner.peer_connection_id());
        let handshake_sent = metrics.packets_sent.load(Ordering::SeqCst);
        let handshake_received = metrics.packets_received.load(Ordering::SeqCst);
        assert!(handshake_sent > 0 && handshake_received > 0);
        let mut endpoint = managed_import(&cx, owner, server);
        let mut rounds = Vec::new();
        for round in 0..2 {
            let mut both_settled =
                managed_settled_in(&artifacts, &format!("round-{round}"), server);
            rounds.push(
                managed_exchange(
                    &cx,
                    &mut endpoint,
                    &metrics,
                    server,
                    round,
                    None,
                    &mut both_settled,
                )
                .await,
            );
            if round == 0 {
                let old_proxy = managed_park_drop(&cx, &mut endpoint).await;
                endpoint = managed_cancel_parked(&cx, endpoint).await;
                old_proxy.wake_by_ref();
                // Both peers finish the parked cancellation before the next
                // request. This is process orchestration, not UDP evidence.
                managed_write_receipt(
                    &artifacts.join(format!("{role}-restart-ready.json")),
                    &serde_json::json!({"pid": std::process::id()}),
                );
                let other = artifacts.join(if server {
                    "client-restart-ready.json"
                } else {
                    "server-restart-ready.json"
                });
                let started = Instant::now();
                while !other.exists() {
                    assert!(
                        started.elapsed() < MANAGED_PEER_CHECKPOINT_BUDGET,
                        "other real peer did not complete cancellation; artifacts={artifacts:?}"
                    );
                    asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
                }
            }
        }
        endpoint.shutdown(&cx).await.unwrap();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        let receipt = serde_json::json!({
            "schema": "asupersync.managed_quic.process.v1", "role": role,
            "pid": std::process::id(), "source": source, "executable_sha256": executable,
            "local_addr": local.to_string(), "peer_addr": peer.to_string(),
            "local_cid": local_cid, "peer_cid": peer_cid,
            "alpn": String::from_utf8(MANAGED_ALPN.to_vec()).unwrap(),
            "handshake_packets_sent": handshake_sent, "handshake_packets_received": handshake_received,
            "rounds": rounds, "active_connections_after_shutdown": endpoint.connection_stats().active_connections,
            "parked_cancelled_and_restarted": true,
            "same_router_multi_peer_proof": false, "socket_would_block_proof": false,
            "performance_claim": false,
        });
        (artifacts, role, receipt)
    });
    let receipt = runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
    let (artifacts, role, mut receipt) = receipt;
    receipt["runtime_quiescent"] = serde_json::json!(runtime.is_quiescent());
    managed_write_receipt(&artifacts.join(format!("{role}-receipt.json")), &receipt);
    println!("MANAGED_QUIC_PROCESS {receipt}");
}

struct ManagedChild(std::process::Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            // Only this harness's own child is stopped, and all output files
            // survive a failed assertion or watchdog for independent review.
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn managed_spawn_peer(
    artifacts: &std::path::Path,
    role: &str,
    server_addr: Option<&str>,
) -> ManagedChild {
    let stdout = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(artifacts.join(format!("{role}.stdout.log")))
        .unwrap();
    let stderr = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(artifacts.join(format!("{role}.stderr.log")))
        .unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "authenticated_managed_process_peer",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ASUPERSYNC_MANAGED_QUIC_ROLE", role)
        .env("ASUPERSYNC_MANAGED_QUIC_ARTIFACT_DIR", artifacts)
        .stdout(stdout)
        .stderr(stderr);
    if let Some(address) = server_addr {
        command.env("ASUPERSYNC_MANAGED_QUIC_SERVER_ADDR", address);
    } else {
        command.env_remove("ASUPERSYNC_MANAGED_QUIC_SERVER_ADDR");
    }
    ManagedChild(
        command
            .spawn()
            .expect("spawn the actual current public test executable"),
    )
}

fn managed_print_child_logs(artifacts: &std::path::Path, role: &str) {
    for stream in ["stdout", "stderr"] {
        let path = artifacts.join(format!("{role}.{stream}.log"));
        eprintln!(
            "MANAGED_QUIC_CHILD_LOG {}\n{}",
            path.display(),
            std::fs::read_to_string(&path).unwrap()
        );
    }
}

#[test]
fn authenticated_managed_two_process_public_exchange_cancel_and_restart() {
    let base = std::env::var_os("ASUPERSYNC_MANAGED_QUIC_ARTIFACT_BASE")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let artifacts = base.join(format!(
        "asupersync-managed-quic-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&artifacts).expect("fresh, retained process artifact directory");
    println!("MANAGED_QUIC_ARTIFACTS {}", artifacts.display());
    let expected_source = managed_source_identity();
    let expected_executable = managed_executable_sha256();
    let mut server = managed_spawn_peer(&artifacts, "server", None);
    let started = Instant::now();
    let ready: serde_json::Value = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            managed_print_child_logs(&artifacts, "server");
            panic!("server exited before publishing its actual UDP bind: {status}");
        }
        if let Ok(bytes) = std::fs::read(artifacts.join("server-ready.json")) {
            if let Ok(value) = serde_json::from_slice(&bytes) {
                break value;
            }
        }
        if started.elapsed() >= MANAGED_PEER_CHECKPOINT_BUDGET {
            managed_print_child_logs(&artifacts, "server");
            panic!("server bind watchdog; artifacts={artifacts:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(ready["pid"], server.0.id());
    assert_eq!(ready["source"], expected_source);
    assert_eq!(ready["executable_sha256"], expected_executable);
    let address = ready["server_addr"].as_str().unwrap();
    let mut client = managed_spawn_peer(&artifacts, "client", Some(address));
    assert_ne!(client.0.id(), server.0.id());
    assert_ne!(client.0.id(), std::process::id());
    assert_ne!(server.0.id(), std::process::id());
    loop {
        let server_status = server.0.try_wait().unwrap();
        let client_status = client.0.try_wait().unwrap();
        if server_status.is_some_and(|status| !status.success())
            || client_status.is_some_and(|status| !status.success())
        {
            managed_print_child_logs(&artifacts, "server");
            managed_print_child_logs(&artifacts, "client");
            panic!(
                "actual managed child failure: server={server_status:?} client={client_status:?}; artifacts={artifacts:?}"
            );
        }
        if server_status.is_some() && client_status.is_some() {
            break;
        }
        // Two healthy children can each stall at a checkpoint on a loaded
        // worker; this bounds a hang, not the exchange's speed.
        if started.elapsed() >= 2 * MANAGED_PEER_CHECKPOINT_BUDGET {
            managed_print_child_logs(&artifacts, "server");
            managed_print_child_logs(&artifacts, "client");
            panic!("actual managed two-process watchdog; artifacts={artifacts:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut receipts = Vec::new();
    for (role, pid) in [("client", client.0.id()), ("server", server.0.id())] {
        managed_print_child_logs(&artifacts, role);
        let receipt: serde_json::Value = serde_json::from_slice(
            &std::fs::read(artifacts.join(format!("{role}-receipt.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["pid"], pid);
        assert_eq!(receipt["role"], role);
        assert_eq!(receipt["source"], expected_source);
        assert_eq!(receipt["executable_sha256"], expected_executable);
        assert_eq!(receipt["alpn"], std::str::from_utf8(MANAGED_ALPN).unwrap());
        assert_eq!(receipt["runtime_quiescent"], true);
        assert_eq!(receipt["active_connections_after_shutdown"], 0);
        assert_eq!(receipt["parked_cancelled_and_restarted"], true);
        let rounds = receipt["rounds"].as_array().unwrap();
        assert_eq!(rounds.len(), 2);
        for (index, round) in rounds.iter().enumerate() {
            assert_eq!(round["round"], index);
            assert_eq!(
                round["received_bytes"],
                format!(
                    "managed-public-round-{index}:{}",
                    "abcdef0123456789".repeat(32)
                )
                .len()
            );
            assert!(round["packets_sent"].as_u64().unwrap() > 0);
            assert!(round["packets_received"].as_u64().unwrap() > 0);
            assert!(round["application_polls"].as_u64().unwrap() > 0);
            assert_eq!(round["fin"], true);
        }
        let stdout = std::fs::read_to_string(artifacts.join(format!("{role}.stdout.log"))).unwrap();
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "each helper must actually execute one successful test"
        );
        let emitted = stdout
            .lines()
            .filter_map(|line| {
                line.split_once("MANAGED_QUIC_PROCESS ")
                    .map(|(_, json)| json)
            })
            .map(|json| serde_json::from_str::<serde_json::Value>(json).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(emitted, vec![receipt.clone()]);
        receipts.push(receipt);
    }
    assert_eq!(receipts[0]["local_addr"], receipts[1]["peer_addr"]);
    assert_eq!(receipts[1]["local_addr"], receipts[0]["peer_addr"]);
    assert_eq!(receipts[0]["local_cid"], receipts[1]["peer_cid"]);
    assert_eq!(receipts[1]["local_cid"], receipts[0]["peer_cid"]);
    for round in 0..2 {
        assert_eq!(
            receipts[0]["rounds"][round]["stream"],
            receipts[1]["rounds"][round]["stream"]
        );
    }
    let summary = serde_json::json!({
        "schema": "asupersync.managed_quic.two_process.v1", "children": receipts,
        "actual_child_count": 2, "actual_authenticated_sessions": 1,
        "source": expected_source, "executable_sha256": expected_executable,
        "same_router_multi_peer_proof": false, "socket_would_block_proof": false,
        "performance_claim": false,
    });
    managed_write_receipt(&artifacts.join("summary.json"), &summary);
    println!("MANAGED_QUIC_TWO_PROCESS {summary}");
}

#[test]
#[ignore = "selected by the maintained runner; requires isolated Linux network namespaces and actual kernel EAGAIN"]
fn authenticated_managed_kernel_backpressure() {
    #[cfg(target_os = "linux")]
    managed_kernel_backpressure::run();
    #[cfg(not(target_os = "linux"))]
    panic!(
        "declared_unavailable: authenticated kernel backpressure requires Linux network namespaces"
    );
}

#[cfg(target_os = "linux")]
mod managed_kernel_backpressure {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    const ENTRY: &str = "authenticated_managed_kernel_backpressure";
    const PAYLOAD_LEN: usize = 32 * 1024;

    fn payload() -> Bytes {
        Bytes::from(
            (0..PAYLOAD_LEN)
                .map(|index| u8::try_from(index % 251).unwrap())
                .collect::<Vec<_>>(),
        )
    }

    fn optional_receipt(path: &Path) -> Option<serde_json::Value> {
        match std::fs::read(path) {
            Ok(bytes) => {
                assert!(bytes.len() <= 64 * 1024, "bounded orchestration receipt");
                // A create_new writer may still be completing its first write.
                serde_json::from_slice(&bytes).ok()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("read retained kernel receipt {path:?}: {error}"),
        }
    }

    async fn wait_receipt(cx: &Cx, path: &Path) -> serde_json::Value {
        let started = Instant::now();
        loop {
            if let Some(value) = optional_receipt(path) {
                return value;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "kernel orchestration watchdog: {path:?}"
            );
            // This is bounded external-process orchestration, not an idle-loop
            // or timer-performance observation of the managed driver.
            asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
        }
    }

    #[derive(Default)]
    struct ParkState {
        parked: AtomicBool,
        polls: AtomicUsize,
        wakes: AtomicUsize,
    }

    struct DriverWake {
        parent: Waker,
        state: Arc<ParkState>,
    }

    impl Wake for DriverWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.state.wakes.fetch_add(1, Ordering::SeqCst);
            self.parent.wake_by_ref();
        }
    }

    async fn cancel_after_kernel_wait(
        cx: &Cx,
        mut endpoint: ManagedQuicEndpoint,
        artifacts: &Path,
    ) -> ManagedQuicEndpoint {
        let state = Arc::new(ParkState::default());
        let child_state = Arc::clone(&state);
        let mut task = cx
            .spawn(move |child_cx| {
                let future: std::pin::Pin<
                    Box<
                        dyn Future<Output = (ManagedQuicEndpoint, Result<(), ManagedEndpointError>)>
                            + Send,
                    >,
                > = Box::pin(async move {
                    let mut driver = Box::pin(
                        endpoint.run_event_loop_with_application(&child_cx, |_, _, _| {
                            Poll::<Result<(), ManagedEndpointError>>::Pending
                        }),
                    );
                    let mut wake = None::<Arc<DriverWake>>;
                    let result = std::future::poll_fn(|task_cx| {
                        child_state.parked.store(false, Ordering::SeqCst);
                        let polls = child_state.polls.fetch_add(1, Ordering::SeqCst) + 1;
                        assert!(
                            polls <= 1_000_000,
                            "bounded actual backpressure driver polls"
                        );
                        let wake = wake.get_or_insert_with(|| {
                            Arc::new(DriverWake {
                                parent: task_cx.waker().clone(),
                                state: Arc::clone(&child_state),
                            })
                        });
                        let waker = Waker::from(Arc::clone(wake));
                        let before = child_state.wakes.load(Ordering::SeqCst);
                        let result = driver.as_mut().poll(&mut Context::from_waker(&waker));
                        if result.is_pending() && child_state.wakes.load(Ordering::SeqCst) == before
                        {
                            child_state.parked.store(true, Ordering::SeqCst);
                        }
                        result
                    })
                    .await;
                    drop(driver);
                    (endpoint, result)
                });
                future
            })
            .expect("native task owns the actual authenticated backpressured endpoint");
        let started = Instant::now();
        let witness = loop {
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "real EAGAIN and stable Pending required before abort; artifacts={artifacts:?}"
            );
            if let Some(witness) = optional_receipt(&artifacts.join("kernel-eagain.json")) {
                // This parent and the driver run on the same current-thread
                // runtime. Clearing on every poll excludes an earlier idle
                // Pending while the driver is now making synchronous progress.
                if state.parked.load(Ordering::SeqCst) {
                    break witness;
                }
            }
            asupersync::runtime::yield_now().await;
        };
        assert_eq!(witness["pid"], std::process::id());
        assert_eq!(witness["errno"], "EAGAIN");
        assert!(witness["ciphertext_bytes"].as_u64().unwrap() > 20);
        assert!(witness["accepted_prefix_packets"].as_u64().unwrap() > 0);
        let polls_before = state.polls.load(Ordering::SeqCst);
        let wakes_before = state.wakes.load(Ordering::SeqCst);
        assert!(polls_before > 0);
        task.abort();
        let (endpoint, result) =
            asupersync::time::timeout(cx.now(), Duration::from_secs(5), task.join(cx))
                .await
                .expect("actual parked abort wakes the driver")
                .expect("acknowledged cancellation returns its owned endpoint");
        assert_eq!(result, Err(ManagedEndpointError::Cancelled));
        assert!(
            state.polls.load(Ordering::SeqCst) > polls_before,
            "cancel must cause an actual driver repoll"
        );
        assert!(
            state.wakes.load(Ordering::SeqCst) > wakes_before,
            "cancel must wake the registered parked task"
        );
        assert_eq!(endpoint.connection_stats().active_connections, 1);
        assert!(
            cx.checkpoint().is_ok(),
            "the healthy parent Cx was never cleared or cancelled"
        );
        managed_write_receipt(
            &artifacts.join("kernel-cancelled.json"),
            &serde_json::json!({
                "pid": std::process::id(), "typed_result": "Cancelled", "parked_before_abort": true,
                "polls_before_abort": polls_before, "polls_after_abort": state.polls.load(Ordering::SeqCst),
                "wakes_before_abort": wakes_before, "wakes_after_abort": state.wakes.load(Ordering::SeqCst),
                "retained_connections": endpoint.connection_stats().active_connections,
                "ciphertext_sha256": witness["ciphertext_sha256"],
            }),
        );
        println!(
            "MANAGED_QUIC_KERNEL_CANCEL parked=true syscall=EAGAIN result=Cancelled retained_connections=1"
        );
        endpoint
    }

    async fn finish_payload(
        cx: &Cx,
        endpoint: &mut ManagedQuicEndpoint,
        metrics: &asupersync::net::quic_native::endpoint::EndpointMetrics,
        server: bool,
    ) -> serde_json::Value {
        let (_, client_cid, server_cid) = managed_ids();
        let cid = if server { server_cid } else { client_cid };
        let expected = payload();
        let stream = asupersync::net::quic_native::StreamId(4);
        let mut received = Vec::new();
        let mut fin = false;
        let mut response_queued = !server;
        let mut application_writes = 0_u64;
        let mut send_floor = None;
        let mut polls = 0_u64;
        let started = Instant::now();
        let sent_before = metrics.packets_sent.load(Ordering::SeqCst);
        let received_before = metrics.packets_received.load(Ordering::SeqCst);
        endpoint
            .run_event_loop_with_application(cx, |cx, endpoint, task_cx| {
                polls += 1;
                assert!(
                    polls <= 1_000_000 && started.elapsed() < Duration::from_secs(20),
                    "bounded authenticated retained-payload recovery; server={server}"
                );
                let settled = endpoint
                    .with_connection_mut(cx, cid, |connection| {
                        for _ in 0..32 {
                            let readiness = match connection.poll_next_readable_stream(cx, task_cx)
                            {
                                Poll::Ready(Ok(readiness)) => readiness,
                                Poll::Ready(Err(error)) => {
                                    panic!("live kernel recovery stream readiness: {error}")
                                }
                                Poll::Pending => break,
                            };
                            assert_eq!(readiness.stream_id, stream);
                            assert_eq!(readiness.reset, None);
                            assert_eq!(readiness.receive_stopped, None);
                            let bytes = connection.read_stream(cx, stream, 4096).unwrap();
                            received.extend_from_slice(&bytes);
                            assert!(
                                received.len() <= expected.len(),
                                "no duplicate application bytes"
                            );
                            fin |= connection.is_control_eof(stream).unwrap();
                        }
                        if fin && received.len() == expected.len() {
                            assert_eq!(received.as_slice(), expected.as_ref());
                            send_floor
                                .get_or_insert_with(|| metrics.packets_sent.load(Ordering::SeqCst));
                            if !response_queued {
                                connection
                                    .write_stream(cx, stream, expected.clone(), true)
                                    .unwrap();
                                application_writes += 1;
                                response_queued = true;
                            }
                            !connection.has_pending_stream_frames(stream)
                                && connection.path_stats().bytes_in_flight == 0
                                && metrics.packets_sent.load(Ordering::SeqCst) > send_floor.unwrap()
                        } else {
                            false
                        }
                    })
                    .unwrap();
                if settled {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .await
            .expect(
                "same authenticated owner completes retained bytes after actual kernel recovery",
            );
        let sent = metrics.packets_sent.load(Ordering::SeqCst) - sent_before;
        let ingress = metrics.packets_received.load(Ordering::SeqCst) - received_before;
        assert!(sent > 0 && ingress > 0 && fin && response_queued);
        assert_eq!(received.len(), PAYLOAD_LEN);
        serde_json::json!({
            "stream": stream.0, "received_bytes": received.len(), "sha256": managed_sha256(&received),
            "fin": fin, "packets_sent": sent, "packets_received": ingress,
            "application_polls": polls, "application_self_wake": false,
            "application_writes": application_writes,
            "elapsed_micros": started.elapsed().as_micros(), "performance_claim": false,
        })
    }

    fn peer(role: String, artifacts: PathBuf) {
        // Request the maintained UDP normalization floor through the public config.
        const REQUESTED_SEND_BUFFER_BYTES: usize = 8 * 1024;
        let server = role == "server";
        assert!(server || role == "client");
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = serde_json::Value> + Send>> = Box::pin(
            async move {
                let cx = Cx::current().expect("actual native kernel peer task Cx");
                let socket = QuicUdpEndpoint::bind(
                    &cx,
                    if server { "192.0.2.2:0" } else { "192.0.2.1:0" }
                        .parse()
                        .unwrap(),
                    QuicUdpEndpointConfig {
                        socket_send_buffer_size: Some(REQUESTED_SEND_BUFFER_BYTES),
                        max_batch_size: 1,
                        ..QuicUdpEndpointConfig::default()
                    },
                )
                .await
                .unwrap();
                let local = socket.local_addr();
                let metrics = socket.metrics();
                let buffers = socket.buffer_report();
                assert_eq!(
                    buffers.requested_send_buffer_bytes,
                    Some(REQUESTED_SEND_BUFFER_BYTES)
                );
                assert!(
                    buffers.applied_send_buffer_bytes.unwrap()
                        >= buffers.requested_send_buffer_bytes.unwrap()
                );
                let source = managed_source_identity();
                let executable = managed_executable_sha256();
                let server_addr = if server {
                    managed_write_receipt(
                        &artifacts.join("kernel-server-ready.json"),
                        &serde_json::json!({
                            "pid": std::process::id(), "server_addr": local.to_string(),
                            "source": source, "executable_sha256": executable,
                        }),
                    );
                    local
                } else {
                    std::env::var("ASUPERSYNC_MANAGED_QUIC_SERVER_ADDR")
                        .unwrap()
                        .parse()
                        .unwrap()
                };
                let owner = managed_handshake(&cx, socket, server, server_addr).await;
                let peer = owner.peer_addr();
                let local_cid = owner.local_connection_id();
                let peer_cid = owner.peer_connection_id();
                let mut endpoint = managed_import(&cx, owner, server);
                let mut both_settled = managed_settled_in(&artifacts, "kernel", server);
                let healthy = managed_exchange(
                    &cx,
                    &mut endpoint,
                    &metrics,
                    server,
                    0,
                    None,
                    &mut both_settled,
                )
                .await;
                let identity = serde_json::json!({
                    "pid": std::process::id(), "role": role, "source": source,
                    "executable_sha256": executable, "local_addr": local.to_string(), "peer_addr": peer.to_string(),
                    "local_cid": format!("{local_cid:?}"), "peer_cid": format!("{peer_cid:?}"),
                    "alpn": std::str::from_utf8(endpoint.negotiated_alpn(local_cid).unwrap()).unwrap(),
                    "netns": std::fs::read_link("/proc/self/ns/net").unwrap().to_string_lossy(),
                    "requested_send_buffer": buffers.requested_send_buffer_bytes,
                    "applied_send_buffer": buffers.applied_send_buffer_bytes,
                    "healthy_round": healthy,
                });
                managed_write_receipt(
                    &artifacts.join(format!("kernel-{role}-healthy.json")),
                    &identity,
                );
                let mut application_writes = 0_u64;
                if !server {
                    let blocked = wait_receipt(&cx, &artifacts.join("kernel-blocked.json")).await;
                    assert_eq!(blocked["client_pid"], std::process::id());
                    assert_eq!(blocked["peer_addr"], peer.to_string());
                    let stream = endpoint
                        .with_connection_mut(&cx, local_cid, |connection| {
                            let stream = connection.open_bidi_stream(&cx).unwrap();
                            // Exactly one application write; recovery never recreates
                            // these bytes or clears the cancellation on the old task.
                            connection
                                .write_stream(&cx, stream, payload(), true)
                                .unwrap();
                            application_writes += 1;
                            stream
                        })
                        .unwrap();
                    assert_eq!(stream.0, 4);
                    endpoint = cancel_after_kernel_wait(&cx, endpoint, &artifacts).await;
                    assert_eq!(endpoint.negotiated_alpn(local_cid).unwrap(), MANAGED_ALPN);
                    endpoint
                        .with_connection_mut(&cx, local_cid, |connection| {
                            assert!(connection.can_send_app_data())
                        })
                        .unwrap();
                    let recovered =
                        wait_receipt(&cx, &artifacts.join("kernel-recovered.json")).await;
                    assert_eq!(recovered["client_pid"], std::process::id());
                }
                let recovery = finish_payload(&cx, &mut endpoint, &metrics, server).await;
                application_writes += recovery["application_writes"].as_u64().unwrap();
                assert_eq!(
                    application_writes, 1,
                    "one successful payload publication across cancellation and recovery"
                );
                endpoint.shutdown(&cx).await.unwrap();
                assert_eq!(endpoint.connection_stats().active_connections, 0);
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
                serde_json::json!({
                    "identity": identity, "recovery": recovery,
                    "application_payload_writes": application_writes, "active_connections_after_shutdown": endpoint.connection_stats().active_connections,
                    "pending_timers_after_shutdown": cx.timer_driver().unwrap().pending_count(),
                    "same_router_multi_peer_proof": false, "performance_claim": false,
                })
            },
        );
        let mut receipt = runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        receipt["runtime_quiescent"] = serde_json::json!(runtime.is_quiescent());
        let role = receipt["identity"]["role"].as_str().unwrap();
        let artifacts =
            PathBuf::from(std::env::var_os("ASUPERSYNC_MANAGED_QUIC_KERNEL_DIR").unwrap());
        managed_write_receipt(
            &artifacts.join(format!("kernel-{role}-receipt.json")),
            &receipt,
        );
        println!("MANAGED_QUIC_KERNEL_PEER {receipt}");
    }

    pub fn run() {
        if let Ok(role) = std::env::var("ASUPERSYNC_MANAGED_QUIC_KERNEL_ROLE") {
            peer(
                role,
                PathBuf::from(std::env::var_os("ASUPERSYNC_MANAGED_QUIC_KERNEL_DIR").unwrap()),
            );
            return;
        }
        let base = std::env::var_os("ASUPERSYNC_MANAGED_QUIC_ARTIFACT_BASE")
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let artifacts = base.join(format!(
            "asupersync-managed-quic-kernel-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&artifacts).expect("fresh retained kernel artifact directory");
        let expected = serde_json::json!({
            "pid": std::process::id(), "source": managed_source_identity(),
            "executable_sha256": managed_executable_sha256(),
        });
        managed_write_receipt(&artifacts.join("kernel-parent.json"), &expected);
        println!("MANAGED_QUIC_KERNEL_ARTIFACTS {}", artifacts.display());
        let stdout = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(artifacts.join("kernel-controller.stdout.log"))
            .unwrap();
        let stderr = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(artifacts.join("kernel-controller.stderr.log"))
            .unwrap();
        let runner = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("scripts/run_quic_application_data_loopback_e2e.sh");
        let mut controller = ManagedChild(
            std::process::Command::new("sudo")
                .args([
                    "-n",
                    "timeout",
                    "--signal=TERM",
                    "--kill-after=10s",
                    "55s",
                    "unshare",
                    "--net",
                    "bash",
                ])
                .arg(runner)
                .arg("--kernel-controller")
                .arg(std::env::current_exe().unwrap())
                .arg(&artifacts)
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .expect("start owned isolated kernel controller"),
        );
        let started = Instant::now();
        let status = loop {
            if let Some(status) = controller.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(75),
                "kernel controller watchdog; retained artifacts={artifacts:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        for role in ["controller", "client", "server"] {
            for stream in ["stdout", "stderr"] {
                let path = artifacts.join(format!("kernel-{role}.{stream}.log"));
                if path.exists() {
                    eprintln!(
                        "MANAGED_QUIC_KERNEL_LOG {}\n{}",
                        path.display(),
                        std::fs::read_to_string(&path).unwrap()
                    );
                }
            }
        }
        assert!(
            status.success(),
            "kernel capability/setup/syscall/peer failure: {status}; artifacts={artifacts:?}"
        );
        let summary = optional_receipt(&artifacts.join("kernel-summary.json"))
            .expect("actual controller summary");
        assert_eq!(summary["source"], expected["source"]);
        assert_eq!(summary["executable_sha256"], expected["executable_sha256"]);
        assert_eq!(summary["actual_authenticated_sessions"], 1);
        assert_eq!(summary["actual_child_count"], 2);
        assert_eq!(summary["syscall_errno"], "EAGAIN");
        assert_eq!(summary["same_ciphertext_retry"], true);
        assert_eq!(summary["parked_cancellation_and_recovery"], true);
        for role in ["client", "server"] {
            let receipt =
                optional_receipt(&artifacts.join(format!("kernel-{role}-receipt.json"))).unwrap();
            assert_eq!(receipt["identity"]["source"], expected["source"]);
            assert_eq!(
                receipt["identity"]["executable_sha256"],
                expected["executable_sha256"]
            );
            assert_eq!(receipt["recovery"]["received_bytes"], PAYLOAD_LEN);
            assert_eq!(receipt["recovery"]["sha256"], managed_sha256(&payload()));
            assert_eq!(receipt["recovery"]["fin"], true);
            assert_eq!(receipt["application_payload_writes"], 1);
            assert_eq!(receipt["active_connections_after_shutdown"], 0);
            assert_eq!(receipt["pending_timers_after_shutdown"], 0);
            assert_eq!(receipt["runtime_quiescent"], true);
            let stdout =
                std::fs::read_to_string(artifacts.join(format!("kernel-{role}.stdout.log")))
                    .unwrap();
            assert!(stdout.contains(&format!("test {ENTRY} ...")));
            assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        }
        println!("MANAGED_QUIC_KERNEL_TWO_PROCESS {summary}");
    }
}

// Public, real TLS admission on one retained server socket. File barriers only
// orchestrate owned processes; every application byte and TLS flight uses UDP.
mod managed_multi_peer {
    use super::*;
    use asupersync::net::quic_native::StreamId;
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::pki_types::UnixTime;
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::Mutex;

    const ENTRY: &str = "managed_multi_peer::authenticated_same_socket_process_peer";
    const RECORD_BYTES: usize = 520;
    const LIMIT: Duration = Duration::from_secs(90);
    const ALPN_REFUSAL: &[u8] = b"asupersync-other-required-alpn";

    // Test-only P-256 CA and two distinct clientAuth leaves, generated with
    // OpenSSL on 2026-09-06, valid through 2126. Their private keys are fixtures.
    // Server authentication still uses the original localhost server CA above.
    const CLIENT_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgIUEIMjYN1/OQpW639f3etdK1M0vyUwCgYIKoZIzj0EAwIw
LDEqMCgGA1UEAwwhYXN1cGVyc3luYy1tYW5hZ2VkLWNsaWVudC10ZXN0LWNhMCAX
DTI2MDkwNjAyMzk1NFoYDzIxMjYwODEzMDIzOTU0WjAsMSowKAYDVQQDDCFhc3Vw
ZXJzeW5jLW1hbmFnZWQtY2xpZW50LXRlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQoZx/RH9ebpolIH4QXsplFoSRZXBchn/K31jBxfhVKHNdF5FkCS2vQ
y3t8PwhN/Dbu4Sc3yuhaY2oJbfcPfwATo2MwYTAdBgNVHQ4EFgQU3CRASGP4f/wJ
G5eoDWt5VW0pRXEwHwYDVR0jBBgwFoAU3CRASGP4f/wJG5eoDWt5VW0pRXEwDwYD
VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIh
AJ2Ri/vKPTlHr3VivhgrgxVeQxdRiT/zJhu6mCMNmBCjAiEA2qsH/6O6+oV6lcRp
B0AVxuj0l00L4k/Cvbkl0+SI4LI=
-----END CERTIFICATE-----";
    const CLIENT_A: &str = "-----BEGIN CERTIFICATE-----
MIIBujCCAWCgAwIBAgIDASjhMAoGCCqGSM49BAMCMCwxKjAoBgNVBAMMIWFzdXBl
cnN5bmMtbWFuYWdlZC1jbGllbnQtdGVzdC1jYTAgFw0yNjA5MDYwMjQxNDFaGA8y
MTI2MDgxMzAyNDE0MVowJjEkMCIGA1UEAwwbYXN1cGVyc3luYy1tYW5hZ2VkLWNs
aWVudC1hMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcPdAe3nz/FEBv5k62h8t
KgFu++VsWA9lZR1g+YNi2f9vr+UIpwmTKEs/QXlKP63JCbwX8fxSCWjEYBCcuFQc
yKN1MHMwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYI
KwYBBQUHAwIwHQYDVR0OBBYEFEiiFrGSmg8Sbz6vKjK0OUBQ2V59MB8GA1UdIwQY
MBaAFNwkQEhj+H/8CRuXqA1reVVtKUVxMAoGCCqGSM49BAMCA0gAMEUCIDHVkk9n
5RxjJ557vevZfKhr72qsd5lRyiw0sawqdBXnAiEAsg6QUyCkoWkwYy1fELmmxG1h
Y7gTYbi2PQ+Qp2L0/OU=
-----END CERTIFICATE-----";
    const KEY_A: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxfkvA8LCOsWS87m/
J3+yxpKv9tmiCf9hKa81BENuXKmhRANCAARw90B7efP8UQG/mTraHy0qAW775WxY
D2VlHWD5g2LZ/2+v5QinCZMoSz9BeUo/rckJvBfx/FIJaMRgEJy4VBzI
-----END PRIVATE KEY-----";
    const CLIENT_B: &str = "-----BEGIN CERTIFICATE-----
MIIBujCCAWCgAwIBAgIDASjiMAoGCCqGSM49BAMCMCwxKjAoBgNVBAMMIWFzdXBl
cnN5bmMtbWFuYWdlZC1jbGllbnQtdGVzdC1jYTAgFw0yNjA5MDYwMjQxNDJaGA8y
MTI2MDgxMzAyNDE0MlowJjEkMCIGA1UEAwwbYXN1cGVyc3luYy1tYW5hZ2VkLWNs
aWVudC1iMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEin7EQaQE/jyQMedJCVsC
dZUvqfzmGLdV38dDRsTs8w2mQkpawCV7pPivlMYZqn1psFZM741n2c0BMIv6pg2R
R6N1MHMwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYI
KwYBBQUHAwIwHQYDVR0OBBYEFD9nDyeLuza7LhDn7O/TO/J5szk9MB8GA1UdIwQY
MBaAFNwkQEhj+H/8CRuXqA1reVVtKUVxMAoGCCqGSM49BAMCA0gAMEUCIHhXINXA
VZVhy1c0GI/ngUIqjaLNlD9giaB4pUnHpjyeAiEAr9eIyHhqnKFH2oo0NCnvjWvJ
BI3fS+5xW76cQv+CzQA=
-----END CERTIFICATE-----";
    const KEY_B: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgm6eVm3a91HGqmTuu
os0+hAWMCKuPdEau+XlPDfrjhsmhRANCAASKfsRBpAT+PJAx50kJWwJ1lS+p/OYY
t1Xfx0NGxOzzDaZCSlrAJXuk+K+UxhmqfWmwVkzvjWfZzQEwi/qmDZFH
-----END PRIVATE KEY-----";

    #[derive(Debug)]
    struct VerifiedClient {
        inner: Arc<dyn ClientCertVerifier>,
        signatures: Arc<Mutex<Vec<String>>>,
    }

    impl ClientCertVerifier for VerifiedClient {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            self.inner.root_hint_subjects()
        }
        fn verify_client_cert(
            &self,
            cert: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            self.inner.verify_client_cert(cert, intermediates, now)
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            signature: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, signature)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            signature: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let verified = self
                .inner
                .verify_tls13_signature(message, cert, signature)?;
            self.signatures
                .lock()
                .unwrap()
                .push(managed_sha256(cert.as_ref()));
            Ok(verified)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    fn key(pem: &str) -> PrivateKeyDer<'static> {
        PrivateKeyDer::pem_reader_iter(&mut pem.as_bytes())
            .next()
            .transpose()
            .unwrap()
            .unwrap()
    }

    fn multi_config() -> NativeQuicConnectionConfig {
        NativeQuicConnectionConfig {
            send_window: 8 << 20,
            recv_window: 8 << 20,
            connection_send_limit: 16 << 20,
            connection_recv_limit: 16 << 20,
            ..connection_config()
        }
    }

    fn import(cx: &Cx, owner: NativeQuicUdpConnection, server: bool) -> ManagedQuicEndpoint {
        let local = owner.local_addr();
        let cid = owner.local_connection_id();
        assert_eq!(owner.negotiated_alpn(), MANAGED_ALPN);
        assert!(owner.connection().can_send_app_data());
        let endpoint = owner
            .into_managed(
                cx,
                ManagedEndpointConfig {
                    is_server: server,
                    max_connections: 4,
                    packet_batch_size: 1,
                    connection_config: multi_config(),
                    ..ManagedEndpointConfig::default()
                },
            )
            .unwrap();
        assert_eq!(endpoint.local_addr(), local);
        assert_eq!(endpoint.negotiated_alpn(cid).unwrap(), MANAGED_ALPN);
        assert_eq!(endpoint.connection_stats().active_connections, 1);
        endpoint
    }

    fn server_driver(signatures: &Arc<Mutex<Vec<String>>>) -> QuicHandshakeDriver {
        let provider = Arc::new(asupersync::tls::ring_crypto_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(parse_one_cert(CLIENT_CA)).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        assert!(verifier.offer_client_auth() && verifier.client_auth_mandatory());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(VerifiedClient {
                inner: verifier,
                signatures: Arc::clone(signatures),
            }))
            .with_single_cert(vec![parse_one_cert(LEAF_CERT_PEM)], leaf_key())
            .unwrap();
        config.alpn_protocols = vec![MANAGED_ALPN.to_vec()];
        QuicHandshakeDriver::server(Arc::new(config), transport_parameters(multi_config())).unwrap()
    }

    fn client_driver(identity: Option<bool>) -> QuicHandshakeDriver {
        let provider = Arc::new(asupersync::tls::ring_crypto_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(parse_one_cert(CA_CERT_PEM)).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        let mut config = if let Some(a) = identity {
            builder
                .with_client_auth_cert(
                    vec![parse_one_cert(if a { CLIENT_A } else { CLIENT_B })],
                    key(if a { KEY_A } else { KEY_B }),
                )
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = vec![MANAGED_ALPN.to_vec()];
        QuicHandshakeDriver::client(
            Arc::new(config),
            ServerName::try_from("localhost").unwrap(),
            transport_parameters(multi_config()),
        )
        .unwrap()
    }

    fn ids(attempt: usize) -> (ConnectionId, ConnectionId, ConnectionId) {
        (
            ConnectionId::new(format!("multi-init-{attempt}").as_bytes()).unwrap(),
            ConnectionId::new(format!("multi-client-{attempt}").as_bytes()).unwrap(),
            ConnectionId::new(format!("server-{attempt}").as_bytes()).unwrap(),
        )
    }

    fn maybe(path: &Path) -> Option<serde_json::Value> {
        match std::fs::read(path) {
            Ok(bytes) => {
                assert!(bytes.len() <= 1024 * 1024);
                serde_json::from_slice(&bytes).ok()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("receipt {path:?}: {error}"),
        }
    }

    async fn wait(cx: &Cx, path: &Path) -> serde_json::Value {
        let started = Instant::now();
        loop {
            if let Some(value) = maybe(path) {
                return value;
            }
            assert!(
                started.elapsed() < LIMIT,
                "owned peer barrier timed out: {path:?}"
            );
            asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
        }
    }

    fn record(sequence: usize, tag: u8) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(RECORD_BYTES);
        bytes.extend_from_slice(&u64::try_from(sequence).unwrap().to_be_bytes());
        bytes.extend((0..512).map(|index| tag.wrapping_add(u8::try_from(index % 251).unwrap())));
        bytes
    }

    #[derive(Default)]
    struct Echo {
        bytes: Vec<u8>,
        hashes: Vec<String>,
        fin: bool,
        hold_next_reply: bool,
        held_reply: Option<Vec<u8>>,
    }

    impl Echo {
        fn poll(
            &mut self,
            cx: &Cx,
            endpoint: &mut ManagedQuicEndpoint,
            task_cx: &mut Context<'_>,
            cid: ConnectionId,
            tag: u8,
        ) {
            endpoint
                .with_connection_mut(cx, cid, |connection| {
                    for _ in 0..8 {
                        let ready = match connection.poll_next_readable_stream(cx, task_cx) {
                            Poll::Ready(Ok(ready)) => ready,
                            Poll::Ready(Err(error)) => panic!("real peer stream: {error}"),
                            Poll::Pending => break,
                        };
                        assert_eq!(ready.stream_id, StreamId(0));
                        self.bytes.extend_from_slice(
                            &connection.read_stream(cx, ready.stream_id, 1024).unwrap(),
                        );
                        while self.bytes.len() >= RECORD_BYTES {
                            let bytes: Vec<_> = self.bytes.drain(..RECORD_BYTES).collect();
                            assert!(self.hashes.len() < 8192, "bounded retained real work trace");
                            assert_eq!(bytes, record(self.hashes.len(), tag));
                            self.hashes.push(managed_sha256(&bytes));
                            if self.hold_next_reply {
                                assert!(self.held_reply.is_none());
                                self.hold_next_reply = false;
                                self.held_reply = Some(bytes);
                            } else {
                                assert!(
                                    self.held_reply.is_none(),
                                    "one outstanding A record preserves held echo order"
                                );
                                connection
                                    .write_stream(cx, ready.stream_id, Bytes::from(bytes), false)
                                    .unwrap();
                            }
                        }
                        if connection.is_control_eof(ready.stream_id).unwrap() && !self.fin {
                            assert!(self.bytes.is_empty());
                            assert!(self.held_reply.is_none() && !self.hold_next_reply);
                            self.fin = true;
                            connection
                                .write_stream(cx, ready.stream_id, Bytes::new(), true)
                                .unwrap();
                        }
                    }
                })
                .unwrap();
        }
    }

    // A bounded, deliberately ready control callback services real streams.
    // The managed driver must still give UDP and due timers their turns.
    async fn drive<T>(
        cx: &Cx,
        endpoint: &mut ManagedQuicEndpoint,
        a: &mut Echo,
        mut application: impl FnMut(
            &Cx,
            &mut ManagedQuicEndpoint,
            &mut Context<'_>,
            &mut Echo,
        ) -> Option<T>,
    ) -> T {
        let started = Instant::now();
        endpoint
            .run_event_loop_with_application(cx, |cx, endpoint, task_cx| {
                assert!(
                    started.elapsed() < LIMIT,
                    "same-socket managed progress timeout"
                );
                a.poll(cx, endpoint, task_cx, ids(0).2, b'A');
                if let Some(value) = application(cx, endpoint, task_cx, a) {
                    Poll::Ready(Ok(value))
                } else {
                    task_cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await
            .expect("actual managed server loop")
    }

    async fn server(cx: &Cx, artifacts: &Path) -> serde_json::Value {
        let socket = QuicUdpEndpoint::bind(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let local = socket.local_addr();
        let metrics = socket.metrics();
        let signatures = Arc::new(Mutex::new(Vec::new()));
        managed_write_receipt(
            &artifacts.join("multi-server-ready.json"),
            &serde_json::json!({"address":local.to_string(), "pid":std::process::id(), "source":managed_source_identity(), "executable_sha256":managed_executable_sha256()}),
        );
        let owner = NativeQuicUdpConnection::accept(
            cx,
            socket,
            server_driver(&signatures),
            ids(0).0,
            ids(0).2,
            multi_config(),
            MANAGED_ALPN,
        )
        .await
        .unwrap();
        assert_eq!(owner.local_addr(), local);
        assert_eq!(owner.peer_connection_id(), ids(0).1);
        let a_peer = owner.peer_addr();
        let mut endpoint = import(cx, owner, true);
        let endpoint_id = endpoint.endpoint_id();
        assert_eq!(
            *signatures.lock().unwrap(),
            vec![managed_sha256(parse_one_cert(CLIENT_A).as_ref())]
        );
        managed_write_receipt(
            &artifacts.join("multi-a-admitted.json"),
            &serde_json::json!({"server_addr":local.to_string(), "a_peer":a_peer.to_string(), "endpoint_id":endpoint_id}),
        );
        let mut a = Echo::default();
        let mut attempts = Vec::new();
        let mut timer_witness = None;
        for attempt in 1..=5 {
            let ready_path = artifacts.join(format!("multi-{attempt}-ready.json"));
            let ready = drive(cx, &mut endpoint, &mut a, |_, _, _, _| maybe(&ready_path)).await;
            let peer: SocketAddr = ready["address"].as_str().unwrap().parse().unwrap();
            assert_ne!(peer, a_peer);
            assert!(peer.ip().is_loopback() && peer.port() != 0);
            let (initial, client_cid, server_cid) = ids(attempt);
            assert_ne!(server_cid, ids(0).2);
            if attempt == 1 {
                let refused = endpoint
                    .begin_authenticated_accept(
                        cx,
                        server_driver(&signatures),
                        peer,
                        initial,
                        ids(0).2,
                        MANAGED_ALPN,
                    )
                    .unwrap_err();
                assert!(matches!(refused, ManagedEndpointError::ConnectionRouter(asupersync::net::quic_native::ConnectionRouterError::ConnectionCreationFailed(_))));
                assert!(endpoint.take_authenticated_accept_result().is_none());
                assert_eq!(endpoint.connection_stats().active_connections, 1);
                managed_write_receipt(
                    &artifacts.join("multi-duplicate-cid.json"),
                    &serde_json::json!({"typed_refusal":format!("{refused:?}"), "active_connections":1}),
                );
            }
            let signatures_before = signatures.lock().unwrap().len();
            let a_before = a.hashes.len();
            let received_before = metrics.packets_received.load(Ordering::SeqCst);
            let mut pto_before = endpoint
                .with_connection_mut(cx, ids(0).2, |connection| connection.path_stats().pto_count)
                .unwrap();
            endpoint
                .begin_authenticated_accept(
                    cx,
                    server_driver(&signatures),
                    peer,
                    initial,
                    server_cid,
                    if attempt == 4 {
                        ALPN_REFUSAL
                    } else {
                        MANAGED_ALPN
                    },
                )
                .unwrap();
            managed_write_receipt(
                &artifacts.join(format!("multi-{attempt}-armed.json")),
                &serde_json::json!({"server_addr":local.to_string(), "endpoint_id":endpoint_id, "initial_cid":format!("{initial:?}"), "server_cid":format!("{server_cid:?}")}),
            );
            if attempt == 1 || attempt == 2 {
                // Do not poll the server socket until the client actually
                // sends its Initial and parks. A fast server cannot complete
                // TLS inside the client's first poll before its hold barrier.
                let initial =
                    wait(cx, &artifacts.join(format!("multi-{attempt}-initial.json"))).await;
                assert!(initial["actual_packets_sent"].as_u64().unwrap() > 0);
                assert_eq!(initial["local"], peer.to_string());
                assert_eq!(initial["peer"], local.to_string());
            }
            if attempt == 1 {
                a.hold_next_reply = true;
                let mut probe_send_floor = None;
                let mut held_witness = None;
                let mut released_reply = false;
                let witness = drive(cx, &mut endpoint, &mut a, |cx, endpoint, _, a| {
                    assert!(endpoint.take_authenticated_accept_result().is_none(), "B cannot complete before its held first-flight driver resumes");
                    if !released_reply {
                        let Some(bytes) = a.held_reply.as_ref() else { return None; };
                        assert!(a.hashes.len() > a_before);
                        let sequence = a.hashes.len() - 1;
                        let digest = managed_sha256(bytes);
                        assert_eq!(a.hashes.last().unwrap(), &digest);
                        if held_witness.is_none() {
                            let observed = serde_json::json!({"sequence":sequence, "sha256":digest, "bytes":bytes.len(), "a_records_before":a_before, "b_attempt":1});
                            managed_write_receipt(&artifacts.join("multi-a-observed.json"), &observed);
                            held_witness = Some(observed);
                        }
                        let Some(paused) = maybe(&artifacts.join("multi-a-paused.json")) else { return None; };
                        assert_eq!(paused["sequence"], sequence);
                        assert_eq!(paused["sha256"], digest);
                        assert_eq!(paused["records_written"], sequence + 1);
                        assert_eq!(paused["records_received"], sequence);
                        let bytes = a.held_reply.take().unwrap();
                        endpoint.with_connection_mut(cx, ids(0).2, |connection| {
                            pto_before = connection.path_stats().pto_count;
                            connection.write_stream(cx, StreamId(0), Bytes::from(bytes), false).unwrap();
                        }).unwrap();
                        released_reply = true;
                        return None;
                    }
                    assert!(a.held_reply.is_none() && !a.hold_next_reply);
                    let stats = endpoint.with_connection_mut(cx, ids(0).2, |connection| connection.path_stats()).unwrap();
                    if stats.pto_count <= pto_before { return None; }
                    let sent = metrics.packets_sent.load(Ordering::SeqCst);
                    let floor = probe_send_floor.get_or_insert(sent);
                    if sent <= *floor { return None; }
                    assert!(stats.bytes_in_flight > 0);
                    Some(serde_json::json!({"a_records_before":a_before, "a_records_during_b_handshake":a.hashes.len(), "a_last_record_sha256":a.hashes.last().unwrap(), "a_peer_observed_record":held_witness.as_ref().unwrap(), "a_reply_queued_after_pause":released_reply, "a_pto_before":pto_before, "a_pto_after":stats.pto_count, "sent_after_pto_observation":sent-*floor, "egress_counter_scope":"shared_socket_not_CID_specific_probe_delivery", "b_tls_held_after_real_initial":true}))
                }).await;
                assert!(released_reply && a.held_reply.is_none() && !a.hold_next_reply);
                managed_write_receipt(&artifacts.join("multi-1-continue.json"), &witness);
                timer_witness = Some(witness);
            } else if attempt == 2 {
                drive(cx, &mut endpoint, &mut a, |_, endpoint, _, a| {
                    assert!(endpoint.take_authenticated_accept_result().is_none());
                    (maybe(&artifacts.join("multi-2-initial.json")).is_some()
                        && a.hashes.len() > a_before
                        && metrics.packets_received.load(Ordering::SeqCst) > received_before)
                        .then_some(())
                })
                .await;
                // Actual owner cancellation of a parked loop retains A and
                // refuses only the still-owned B admission. No test Cx forgery.
                endpoint = managed_cancel_parked(cx, endpoint).await;
                assert!(matches!(
                    endpoint.take_authenticated_accept_result(),
                    Some(Err(ManagedEndpointError::Cancelled))
                ));
                assert_eq!(endpoint.connection_stats().active_connections, 1);
                assert_eq!(signatures.lock().unwrap().len(), signatures_before);
                let receipt = serde_json::json!({"attempt":attempt, "result":"cancelled", "actual_initial_sent":true, "a_records_before":a_before, "a_records_after":a.hashes.len(), "active_connections":1, "peer":peer.to_string()});
                managed_write_receipt(
                    &artifacts.join(format!("multi-{attempt}-result.json")),
                    &receipt,
                );
                attempts.push(receipt);
                drive(cx, &mut endpoint, &mut a, |_, _, _, _| {
                    maybe(&artifacts.join(format!("multi-{attempt}-done.json")))
                })
                .await;
                continue;
            }
            let result = drive(cx, &mut endpoint, &mut a, |_, endpoint, _, _| {
                endpoint.take_authenticated_accept_result()
            })
            .await;
            assert_eq!(
                endpoint.local_addr(),
                local,
                "never replace or transplant the server socket"
            );
            assert_eq!(endpoint.endpoint_id(), endpoint_id);
            assert!(metrics.packets_received.load(Ordering::SeqCst) > received_before);
            if attempt == 3 || attempt == 4 {
                let error = result.expect_err("actual no-client-certificate or ALPN rejection");
                let diagnostic = format!("{error:?}");
                if attempt == 3 {
                    assert!(
                        diagnostic.contains("read_hs_fatal_alert"),
                        "exact fatal TLS refusal for the no-client-certificate input: {diagnostic}"
                    );
                    assert_eq!(
                        signatures.lock().unwrap().len(),
                        signatures_before,
                        "a missing certificate cannot gain a verified identity"
                    );
                } else {
                    assert!(
                        diagnostic.to_ascii_lowercase().contains("alpn"),
                        "actual post-TLS required ALPN refusal: {diagnostic}"
                    );
                    assert_eq!(signatures.lock().unwrap().len(), signatures_before + 1);
                }
                assert!(
                    endpoint
                        .with_connection_mut(cx, server_cid, |_| ())
                        .is_err()
                );
                assert_eq!(endpoint.connection_stats().active_connections, 1);
                let receipt = serde_json::json!({"attempt":attempt, "result":if attempt==3 {"client_certificate_refused"} else {"alpn_refused"}, "error":diagnostic, "peer":peer.to_string(), "active_connections":1, "a_records_before":a_before, "a_records_after":a.hashes.len()});
                managed_write_receipt(
                    &artifacts.join(format!("multi-{attempt}-result.json")),
                    &receipt,
                );
                drive(cx, &mut endpoint, &mut a, |_, _, _, _| {
                    maybe(&artifacts.join(format!("multi-{attempt}-done.json")))
                })
                .await;
                attempts.push(receipt);
                continue;
            }
            assert_eq!(result.unwrap(), server_cid);
            assert_eq!(endpoint.connection_stats().active_connections, 2);
            assert_eq!(endpoint.connection_stats().established_connections, 2);
            assert_eq!(endpoint.negotiated_alpn(server_cid).unwrap(), MANAGED_ALPN);
            assert_eq!(signatures.lock().unwrap().len(), signatures_before + 1);
            assert_eq!(
                signatures.lock().unwrap().last().unwrap(),
                &managed_sha256(parse_one_cert(CLIENT_B).as_ref())
            );
            let mut b = Echo::default();
            drive(cx, &mut endpoint, &mut a, |cx, endpoint, task_cx, _| {
                b.poll(cx, endpoint, task_cx, server_cid, b'B');
                (b.fin && maybe(&artifacts.join(format!("multi-{attempt}-payload.json"))).is_some())
                    .then_some(())
            })
            .await;
            assert_eq!(b.hashes, vec![managed_sha256(&record(0, b'B'))]);
            let queued_stream = endpoint
                .with_connection_mut(cx, server_cid, |connection| {
                    let stream = connection.open_bidi_stream(cx).unwrap();
                    connection
                        .write_stream(
                            cx,
                            stream,
                            Bytes::from_static(b"must-not-survive-B-removal"),
                            true,
                        )
                        .unwrap();
                    assert!(connection.has_pending_stream_frames(stream));
                    stream
                })
                .unwrap();
            // No drive call intervenes: this is a real queued application
            // suffix, not a claim about an unobservable kernel ciphertext queue.
            endpoint.remove_connection(cx, server_cid).unwrap();
            assert!(
                endpoint
                    .with_connection_mut(cx, server_cid, |_| ())
                    .is_err()
            );
            assert_eq!(endpoint.connection_stats().active_connections, 1);
            let a_at_removal = a.hashes.len();
            drive(cx, &mut endpoint, &mut a, |_, _, _, a| {
                (a.hashes.len() > a_at_removal).then_some(())
            })
            .await;
            let receipt = serde_json::json!({"attempt":attempt, "result":"accepted_removed", "peer":peer.to_string(), "client_cid":format!("{client_cid:?}"), "server_cid":format!("{server_cid:?}"), "verified_client_sha256":managed_sha256(parse_one_cert(CLIENT_B).as_ref()), "alpn":String::from_utf8(MANAGED_ALPN.to_vec()).unwrap(), "b_records":b.hashes, "b_fin":b.fin, "queued_removed_stream":queued_stream.0, "queued_application_suffix":true, "retained_ciphertext_queue_claim":false, "a_records_before":a_before, "a_records_at_removal":a_at_removal, "a_records_after":a.hashes.len(), "active_connections":1});
            managed_write_receipt(
                &artifacts.join(format!("multi-{attempt}-result.json")),
                &receipt,
            );
            drive(cx, &mut endpoint, &mut a, |_, _, _, _| {
                maybe(&artifacts.join(format!("multi-{attempt}-done.json")))
            })
            .await;
            attempts.push(receipt);
        }
        managed_write_receipt(
            &artifacts.join("multi-stop-a.json"),
            &serde_json::json!({"attempts":attempts.len()}),
        );
        drive(cx, &mut endpoint, &mut a, |_, _, _, a| {
            (a.fin && maybe(&artifacts.join("multi-a-done.json")).is_some()).then_some(())
        })
        .await;
        assert!(!a.hashes.is_empty());
        endpoint.shutdown(cx).await.unwrap();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        serde_json::json!({"role":"server", "server_addr":local.to_string(), "endpoint_id":endpoint_id, "a_peer":a_peer.to_string(), "a_records":a.hashes, "a_fin":a.fin, "attempts":attempts, "timer_witness":timer_witness.unwrap(), "verified_client_signatures":*signatures.lock().unwrap(), "packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "packets_received":metrics.packets_received.load(Ordering::SeqCst), "active_connections_after_shutdown":0, "pending_timers_after_shutdown":0})
    }

    async fn client_records(
        cx: &Cx,
        endpoint: &mut ManagedQuicEndpoint,
        metrics: &asupersync::net::quic_native::endpoint::EndpointMetrics,
        artifacts: &Path,
        attempt: usize,
    ) -> serde_json::Value {
        let a = attempt == 0;
        let tag = if a { b'A' } else { b'B' };
        let cid = ids(attempt).1;
        let stream = endpoint
            .with_connection_mut(cx, cid, |connection| {
                let stream = connection.open_bidi_stream(cx).unwrap();
                assert_eq!(stream, StreamId(0));
                connection
                    .write_stream(cx, stream, Bytes::from(record(0, tag)), !a)
                    .unwrap();
                stream
            })
            .unwrap();
        let mut written = 1;
        let mut hashes = Vec::new();
        let mut received = Vec::new();
        let mut sent_fin = !a;
        let mut received_fin = false;
        let mut paused = false;
        let mut cadence = None;
        let started = Instant::now();
        loop {
            let done = endpoint.run_event_loop_with_application(cx, |cx, endpoint, task_cx| {
                assert!(started.elapsed() < LIMIT, "real client record progress bounded");
                let state = endpoint.with_connection_mut(cx, cid, |connection| {
                    // The real server has received this complete record but
                    // holds its echo until this driver has exited. This is a
                    // peer-observed byte witness, independent of whether an
                    // unrelated ACK changed the socket's send counter.
                    if a && !paused {
                        if let Some(observed) = maybe(&artifacts.join("multi-a-observed.json")) {
                            assert_eq!(observed["sequence"], hashes.len());
                            assert_eq!(written, hashes.len() + 1);
                            assert_eq!(observed["sha256"], managed_sha256(&record(hashes.len(), tag)));
                            assert_eq!(observed["bytes"], RECORD_BYTES);
                            assert!(metrics.packets_sent.load(Ordering::SeqCst) > 0);
                            paused = true;
                            return Some(false);
                        }
                    }
                    for _ in 0..8 {
                        let ready = match connection.poll_next_readable_stream(cx, task_cx) {
                            Poll::Ready(Ok(ready)) => ready,
                            Poll::Ready(Err(error)) => panic!("real client stream: {error}"),
                            Poll::Pending => break,
                        };
                        assert_eq!(ready.stream_id, stream, "removed B suffix must never arrive");
                        received.extend_from_slice(&connection.read_stream(cx, stream, 1024).unwrap());
                        while received.len() >= RECORD_BYTES {
                            let bytes: Vec<_> = received.drain(..RECORD_BYTES).collect();
                            assert!(hashes.len() < written, "no duplicate application delivery");
                            assert_eq!(bytes, record(hashes.len(), tag));
                            hashes.push(managed_sha256(&bytes));
                        }
                        received_fin |= connection.is_control_eof(stream).unwrap();
                    }
                    if a && hashes.len() == written && !sent_fin {
                        if maybe(&artifacts.join("multi-stop-a.json")).is_some() {
                            connection.write_stream(cx, stream, Bytes::new(), true).unwrap();
                            sent_fin = true;
                        } else {
                            // Bound this test's application workload to at
                            // most 50 new records/second, independently of
                            // how often the deliberately ready callback runs.
                            // This is not a managed-runtime polling timer or
                            // a throughput/idle-CPU measurement.
                            let pause = cadence.get_or_insert_with(|| Box::pin(asupersync::time::sleep(cx.now(), Duration::from_millis(20))));
                            if pause.as_mut().poll(task_cx).is_pending() { return None; }
                            cadence = None;
                            assert!(written < 8192, "explicit real stream work bound below negotiated 8 MiB credit");
                            connection.write_stream(cx, stream, Bytes::from(record(written, tag)), false).unwrap();
                            written += 1;
                        }
                    }
                    if received_fin && sent_fin && hashes.len() == written
                        && !connection.has_pending_stream_frames(stream)
                        && connection.path_stats().bytes_in_flight == 0 {
                        assert!(received.is_empty());
                        Some(true)
                    } else { None }
                }).unwrap();
                if let Some(done) = state { Poll::Ready(Ok(done)) }
                else { task_cx.waker().wake_by_ref(); Poll::Pending }
            }).await.unwrap();
            if done {
                break;
            }
            assert!(a && paused && !received_fin);
            managed_write_receipt(
                &artifacts.join("multi-a-paused.json"),
                &serde_json::json!({"actual_packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "sequence":hashes.len(), "sha256":managed_sha256(&record(hashes.len(),tag)), "records_written":written, "records_received":hashes.len(), "stream":stream.0}),
            );
            wait(cx, &artifacts.join("multi-1-continue.json")).await;
        }
        assert!(sent_fin && received_fin);
        serde_json::json!({"attempt":attempt, "records":hashes, "records_written":written, "bytes_received":written*RECORD_BYTES, "fin":received_fin, "packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "packets_received":metrics.packets_received.load(Ordering::SeqCst), "elapsed_micros":started.elapsed().as_micros()})
    }

    async fn client_a(cx: &Cx, artifacts: &Path, server_addr: SocketAddr) -> serde_json::Value {
        let socket = QuicUdpEndpoint::bind(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let local = socket.local_addr();
        let metrics = socket.metrics();
        let owner = NativeQuicUdpConnection::connect(
            cx,
            socket,
            server_addr,
            client_driver(Some(true)),
            ids(0).0,
            ids(0).1,
            multi_config(),
            MANAGED_ALPN,
        )
        .await
        .unwrap();
        assert_eq!(owner.local_addr(), local);
        assert_eq!(owner.peer_addr(), server_addr);
        assert_eq!(owner.peer_connection_id(), ids(0).2);
        let mut endpoint = import(cx, owner, false);
        let mut receipt = client_records(cx, &mut endpoint, &metrics, artifacts, 0).await;
        endpoint.shutdown(cx).await.unwrap();
        assert_eq!(endpoint.connection_stats().active_connections, 0);
        receipt["local_addr"] = serde_json::json!(local.to_string());
        receipt["peer_addr"] = serde_json::json!(server_addr.to_string());
        receipt["active_connections_after_shutdown"] = serde_json::json!(0);
        managed_write_receipt(&artifacts.join("multi-a-done.json"), &receipt);
        receipt
    }

    async fn client_b(
        cx: &Cx,
        artifacts: &Path,
        server_addr: SocketAddr,
    ) -> Vec<serde_json::Value> {
        wait(cx, &artifacts.join("multi-a-admitted.json")).await;
        let mut attempts = Vec::new();
        for attempt in 1..=5 {
            let socket = QuicUdpEndpoint::bind(
                cx,
                "127.0.0.1:0".parse().unwrap(),
                QuicUdpEndpointConfig::default(),
            )
            .await
            .unwrap();
            let local = socket.local_addr();
            let metrics = socket.metrics();
            managed_write_receipt(
                &artifacts.join(format!("multi-{attempt}-ready.json")),
                &serde_json::json!({"address":local.to_string(), "attempt":attempt}),
            );
            let armed = wait(cx, &artifacts.join(format!("multi-{attempt}-armed.json"))).await;
            assert_eq!(armed["server_addr"], server_addr.to_string());
            let mut connecting = Box::pin(NativeQuicUdpConnection::connect(
                cx,
                socket,
                server_addr,
                client_driver((attempt != 3).then_some(false)),
                ids(attempt).0,
                ids(attempt).1,
                multi_config(),
                MANAGED_ALPN,
            ));
            if attempt == 1 || attempt == 2 {
                std::future::poll_fn(|task_cx| {
                    let result = connecting.as_mut().poll(task_cx);
                    assert!(
                        result.is_pending(),
                        "fresh TLS cannot finish in its first owned send turn"
                    );
                    if metrics.packets_sent.load(Ordering::SeqCst) > 0 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                managed_write_receipt(
                    &artifacts.join(format!("multi-{attempt}-initial.json")),
                    &serde_json::json!({"actual_packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "peer":server_addr.to_string(), "local":local.to_string()}),
                );
                if attempt == 2 {
                    let result = wait(cx, &artifacts.join("multi-2-result.json")).await;
                    assert_eq!(result["result"], "cancelled");
                    drop(connecting);
                    let receipt = serde_json::json!({"attempt":attempt, "result":"cancelled", "local_addr":local.to_string(), "initial_packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "owned_connect_future_retired":true});
                    managed_write_receipt(
                        &artifacts.join(format!("multi-{attempt}-done.json")),
                        &receipt,
                    );
                    attempts.push(receipt);
                    continue;
                }
                wait(cx, &artifacts.join("multi-1-continue.json")).await;
            }
            if attempt == 3 {
                let started = Instant::now();
                let mut client_result = None;
                let server_result = std::future::poll_fn(|task_cx| {
                    assert!(started.elapsed() < LIMIT);
                    if client_result.is_none() {
                        if let Poll::Ready(result) = connecting.as_mut().poll(task_cx) {
                            client_result = Some(result);
                        }
                    }
                    if let Some(receipt) = maybe(&artifacts.join("multi-3-result.json")) {
                        return Poll::Ready(receipt);
                    }
                    task_cx.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
                assert_eq!(server_result["result"], "client_certificate_refused");
                let diagnostic = client_result.as_ref().map(|result| format!("{result:?}"));
                drop(connecting);
                // TLS client completion can precede the server's verification
                // of its final flight. The authoritative negative is the
                // server's fatal TLS receipt and absence of an admitted CID.
                if let Some(Ok(owner)) = client_result.take() {
                    let mut endpoint = import(cx, owner, false);
                    endpoint.shutdown(cx).await.unwrap();
                    assert_eq!(endpoint.connection_stats().active_connections, 0);
                }
                assert!(metrics.packets_sent.load(Ordering::SeqCst) > 0);
                assert!(metrics.packets_received.load(Ordering::SeqCst) > 0);
                let receipt = serde_json::json!({"attempt":attempt, "result":"client_certificate_refused", "local_addr":local.to_string(), "client_terminal":diagnostic, "server_refusal":server_result["error"], "packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "packets_received":metrics.packets_received.load(Ordering::SeqCst), "owned_connect_future_retired":true});
                managed_write_receipt(
                    &artifacts.join(format!("multi-{attempt}-done.json")),
                    &receipt,
                );
                attempts.push(receipt);
                continue;
            }
            let owner = connecting.await.unwrap();
            assert_eq!(owner.peer_addr(), server_addr);
            assert_eq!(owner.peer_connection_id(), ids(attempt).2);
            assert_eq!(owner.negotiated_alpn(), MANAGED_ALPN);
            let mut endpoint = import(cx, owner, false);
            let payload = if attempt != 4 {
                let payload = client_records(cx, &mut endpoint, &metrics, artifacts, attempt).await;
                managed_write_receipt(
                    &artifacts.join(format!("multi-{attempt}-payload.json")),
                    &payload,
                );
                Some(payload)
            } else {
                None
            };
            let result = wait(cx, &artifacts.join(format!("multi-{attempt}-result.json"))).await;
            assert_eq!(
                result["result"],
                if attempt == 4 {
                    "alpn_refused"
                } else {
                    "accepted_removed"
                }
            );
            endpoint.shutdown(cx).await.unwrap();
            assert_eq!(endpoint.connection_stats().active_connections, 0);
            let receipt = serde_json::json!({"attempt":attempt, "result":result["result"], "local_addr":local.to_string(), "server_addr":server_addr.to_string(), "client_cid":format!("{:?}",ids(attempt).1), "server_cid":format!("{:?}",ids(attempt).2), "alpn":String::from_utf8(MANAGED_ALPN.to_vec()).unwrap(), "payload":payload, "packets_sent":metrics.packets_sent.load(Ordering::SeqCst), "packets_received":metrics.packets_received.load(Ordering::SeqCst), "active_connections_after_shutdown":0});
            managed_write_receipt(
                &artifacts.join(format!("multi-{attempt}-done.json")),
                &receipt,
            );
            attempts.push(receipt);
        }
        attempts
    }

    async fn clients(cx: &Cx, artifacts: &Path, address: SocketAddr) -> serde_json::Value {
        let a_artifacts = artifacts.to_path_buf();
        let mut a = cx
            .spawn(move |cx| {
                let future: Pin<Box<dyn Future<Output = serde_json::Value> + Send>> =
                    Box::pin(async move { client_a(&cx, &a_artifacts, address).await });
                future
            })
            .unwrap();
        let b_artifacts = artifacts.to_path_buf();
        let mut b = cx
            .spawn(move |cx| {
                let future: Pin<Box<dyn Future<Output = Vec<serde_json::Value>> + Send>> =
                    Box::pin(async move { client_b(&cx, &b_artifacts, address).await });
                future
            })
            .unwrap();
        let (a_result, attempts) = zip(a.join(cx), b.join(cx)).await;
        let task_ids = [a.task_id(), b.task_id()];
        let a = a_result.unwrap();
        let attempts = attempts.unwrap();
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        let sent = a["packets_sent"].as_u64().unwrap()
            + attempts
                .iter()
                .map(|row| {
                    row["packets_sent"]
                        .as_u64()
                        .or_else(|| row["initial_packets_sent"].as_u64())
                        .unwrap()
                })
                .sum::<u64>();
        let received = a["packets_received"].as_u64().unwrap()
            + attempts
                .iter()
                .map(|row| row["packets_received"].as_u64().unwrap_or(0))
                .sum::<u64>();
        serde_json::json!({"role":"clients", "server_addr":address.to_string(), "a":a, "attempts":attempts, "joined_client_tasks":task_ids.map(|id|format!("{id:?}")), "packets_sent":sent, "packets_received":received, "active_connections_after_shutdown":0, "pending_timers_after_shutdown":0})
    }

    #[test]
    #[ignore = "owned subprocess selected exactly by authenticated_same_socket_multi_peer"]
    fn authenticated_same_socket_process_peer() {
        let role = std::env::var("ASUPERSYNC_MULTI_QUIC_ROLE").expect("owned parent role");
        assert!(role == "server" || role == "clients");
        println!(
            "MANAGED_QUIC_MULTI_PEER_START role={role} pid={}",
            std::process::id()
        );
        let artifacts = PathBuf::from(
            std::env::var_os("ASUPERSYNC_MULTI_QUIC_ARTIFACT_DIR").expect("owned artifacts"),
        );
        assert!(artifacts.is_dir());
        let server_addr: Option<SocketAddr> = std::env::var("ASUPERSYNC_MULTI_QUIC_SERVER_ADDR")
            .ok()
            .map(|address| address.parse().unwrap());
        assert_eq!(server_addr.is_some(), role == "clients");
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_sharded_state(true)
            .trace_storage_profile(
                asupersync::runtime::config::TraceStorageProfile::LargeMemory256G,
            )
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        assert_eq!(runtime.config().worker_threads, 2);
        let owned_artifacts = artifacts.clone();
        let owned_role = role.clone();
        let started = Instant::now();
        let parent: Pin<
            Box<
                dyn Future<
                        Output = (
                            serde_json::Value,
                            asupersync::types::TaskId,
                            asupersync::types::RegionId,
                        ),
                    > + Send,
            >,
        > = Box::pin(async move {
            let cx = Cx::current().unwrap();
            let region = cx
                .open_child_region(asupersync::cx::ChildRegionSpec::inherit())
                .await
                .unwrap();
            let region_id = region.region_id();
            let mut task = region
                .cx()
                .spawn(move |cx| {
                    let future: Pin<Box<dyn Future<Output = serde_json::Value> + Send>> =
                        Box::pin(async move {
                            assert!(cx.has_timer());
                            if owned_role == "server" {
                                server(&cx, &owned_artifacts).await
                            } else {
                                clients(&cx, &owned_artifacts, server_addr.unwrap()).await
                            }
                        });
                    future
                })
                .unwrap();
            let receipt = task.join(&cx).await.unwrap();
            let task_id = task.task_id();
            region.close().await.unwrap();
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            (receipt, task_id, region_id)
        });
        let (mut receipt, coordinator, region) = runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
        assert_eq!(runtime.draining_region_count(), 0);
        assert!(
            runtime
                .diagnostics()
                .explain_region_open(region)
                .region_state
                .is_none(),
            "actual owned child region reclaimed after close"
        );
        let trace = runtime.trace_snapshot();
        let mut task_ids = vec![format!("{coordinator:?}")];
        if let Some(ids) = receipt["joined_client_tasks"].as_array() {
            task_ids.extend(ids.iter().map(|id| id.as_str().unwrap().to_owned()));
        }
        let mut terminal_sequences = BTreeMap::new();
        for id in task_ids {
            let completions: Vec<_> = trace.iter().filter(|event| event.kind == asupersync::trace::TraceEventKind::Complete && matches!(event.data, asupersync::trace::TraceData::Task { task, region: actual } if format!("{task:?}")==id && actual==region)).collect();
            assert_eq!(completions.len(), 1, "exact actual task terminal for {id}");
            terminal_sequences.insert(id, completions[0].seq);
        }
        let close: Vec<_> = trace.iter().filter(|event| event.kind == asupersync::trace::TraceEventKind::RegionCloseComplete && matches!(event.data, asupersync::trace::TraceData::Region { region: actual, .. } if actual==region)).collect();
        assert_eq!(close.len(), 1);
        assert!(terminal_sequences.values().all(|seq| *seq < close[0].seq));
        receipt["schema"] = serde_json::json!("asupersync.managed_quic.multi_peer.process.v1");
        receipt["pid"] = serde_json::json!(std::process::id());
        receipt["source"] = managed_source_identity();
        receipt["executable_sha256"] = serde_json::json!(managed_executable_sha256());
        receipt["elapsed_micros"] = serde_json::json!(started.elapsed().as_micros());
        receipt["runtime_quiescent"] = serde_json::json!(runtime.is_quiescent());
        receipt["tasks_after_cleanup"] = serde_json::json!(
            runtime
                .task_inspector(Default::default())
                .list_tasks()
                .len()
        );
        receipt["leaked_obligations_after_cleanup"] =
            serde_json::json!(runtime.diagnostics().find_leaked_obligations().len());
        receipt["draining_regions_after_cleanup"] =
            serde_json::json!(runtime.draining_region_count());
        receipt["owned_region"] = serde_json::json!(format!("{region:?}"));
        receipt["owned_region_reclaimed"] = serde_json::json!(true);
        receipt["actual_terminal_sequences"] = serde_json::json!(terminal_sequences);
        receipt["owned_region_close_sequence"] = serde_json::json!(close[0].seq);
        managed_write_receipt(
            &artifacts.join(format!("multi-{role}-receipt.json")),
            &receipt,
        );
        println!("MANAGED_QUIC_MULTI_PEER_PROCESS {receipt}");
    }

    #[test]
    fn authenticated_same_socket_multi_peer() {
        use std::process::{Command, Stdio};
        let started = Instant::now();
        let executable = std::env::current_exe().unwrap();
        let executable_sha = managed_executable_sha256();
        let source = managed_source_identity();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::var_os("ASUPERSYNC_MANAGED_QUIC_ARTIFACT_BASE")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let artifacts = base.join(format!(
            "asupersync-managed-multi-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&artifacts).unwrap();
        println!(
            "MANAGED_QUIC_MULTI_PEER_ARTIFACT_DIR {}",
            artifacts.display()
        );
        let spawn = |role: &str, address: Option<SocketAddr>| {
            let stdout = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(artifacts.join(format!("{role}.stdout.log")))
                .unwrap();
            let stderr = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(artifacts.join(format!("{role}.stderr.log")))
                .unwrap();
            let mut command = Command::new(&executable);
            command
                .args([
                    "--ignored",
                    "--exact",
                    ENTRY,
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("ASUPERSYNC_MULTI_QUIC_ROLE", role)
                .env("ASUPERSYNC_MULTI_QUIC_ARTIFACT_DIR", &artifacts)
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr));
            if let Some(address) = address {
                command.env("ASUPERSYNC_MULTI_QUIC_SERVER_ADDR", address.to_string());
            }
            ManagedChild(command.spawn().unwrap())
        };
        let mut server = spawn("server", None);
        let ready = loop {
            if let Some(ready) = maybe(&artifacts.join("multi-server-ready.json")) {
                break ready;
            }
            if server.0.try_wait().unwrap().is_some() || started.elapsed() > Duration::from_secs(30)
            {
                managed_print_child_logs(&artifacts, "server");
                panic!("owned server failed before real bind; artifacts={artifacts:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(ready["pid"], server.0.id());
        assert_eq!(ready["source"], source);
        assert_eq!(ready["executable_sha256"], executable_sha);
        let address: SocketAddr = ready["address"].as_str().unwrap().parse().unwrap();
        assert!(address.ip().is_loopback() && address.port() != 0);
        let mut clients = spawn("clients", Some(address));
        assert_ne!(server.0.id(), clients.0.id());
        assert_ne!(server.0.id(), std::process::id());
        assert_ne!(clients.0.id(), std::process::id());
        let mut statuses = [None, None];
        loop {
            statuses[0] = statuses[0].or_else(|| server.0.try_wait().unwrap());
            statuses[1] = statuses[1].or_else(|| clients.0.try_wait().unwrap());
            if statuses
                .iter()
                .any(|status| status.is_some_and(|status| !status.success()))
                || started.elapsed() > Duration::from_secs(120)
            {
                managed_print_child_logs(&artifacts, "server");
                managed_print_child_logs(&artifacts, "clients");
                panic!(
                    "owned multi-peer child failed or whole-process watchdog expired: {statuses:?}; artifacts={artifacts:?}"
                );
            }
            if statuses.iter().all(Option::is_some) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let server_receipt = maybe(&artifacts.join("multi-server-receipt.json")).unwrap();
        let clients_receipt = maybe(&artifacts.join("multi-clients-receipt.json")).unwrap();
        for (role, receipt, pid) in [
            ("server", &server_receipt, server.0.id()),
            ("clients", &clients_receipt, clients.0.id()),
        ] {
            managed_print_child_logs(&artifacts, role);
            assert_eq!(receipt["role"], role);
            assert_eq!(receipt["pid"], pid);
            assert_eq!(receipt["source"], source);
            assert_eq!(receipt["executable_sha256"], executable_sha);
            for field in [
                "tasks_after_cleanup",
                "leaked_obligations_after_cleanup",
                "draining_regions_after_cleanup",
                "active_connections_after_shutdown",
                "pending_timers_after_shutdown",
            ] {
                assert_eq!(receipt[field], 0, "{role} actual {field}");
            }
            assert_eq!(receipt["runtime_quiescent"], true);
            assert_eq!(receipt["owned_region_reclaimed"], true);
            assert!(
                receipt["packets_sent"].as_u64().unwrap() > 0
                    && receipt["packets_received"].as_u64().unwrap() > 0
            );
            assert!(receipt["elapsed_micros"].as_u64().unwrap() > 0);
            let stdout =
                std::fs::read_to_string(artifacts.join(format!("{role}.stdout.log"))).unwrap();
            assert!(stdout.contains(&format!("test {ENTRY} ...")));
            assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
            let rows: Vec<_> = stdout
                .lines()
                .filter_map(|line| {
                    line.strip_prefix("MANAGED_QUIC_MULTI_PEER_PROCESS ")
                        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                })
                .collect();
            assert_eq!(rows, vec![receipt.clone()]);
        }
        assert_eq!(server_receipt["server_addr"], address.to_string());
        assert_eq!(clients_receipt["server_addr"], address.to_string());
        assert_eq!(server_receipt["a_peer"], clients_receipt["a"]["local_addr"]);
        assert_eq!(clients_receipt["a"]["peer_addr"], address.to_string());
        assert_eq!(server_receipt["a_records"], clients_receipt["a"]["records"]);
        assert_eq!(server_receipt["a_fin"], true);
        assert_eq!(clients_receipt["a"]["fin"], true);
        let a_records = server_receipt["a_records"].as_array().unwrap();
        assert!(!a_records.is_empty() && a_records.len() <= 8192);
        for (sequence, digest) in a_records.iter().enumerate() {
            assert_eq!(
                digest,
                &serde_json::json!(managed_sha256(&record(sequence, b'A')))
            );
        }
        let server_attempts = server_receipt["attempts"].as_array().unwrap();
        let client_attempts = clients_receipt["attempts"].as_array().unwrap();
        assert_eq!(server_attempts.len(), 5);
        assert_eq!(client_attempts.len(), 5);
        let expected = [
            "accepted_removed",
            "cancelled",
            "client_certificate_refused",
            "alpn_refused",
            "accepted_removed",
        ];
        for (index, (server, client)) in server_attempts.iter().zip(client_attempts).enumerate() {
            assert_eq!(server["attempt"], index + 1);
            assert_eq!(client["attempt"], index + 1);
            assert_eq!(server["result"], expected[index]);
            assert_eq!(client["result"], expected[index]);
            assert_eq!(server["peer"], client["local_addr"]);
            assert_ne!(server["peer"], server_receipt["a_peer"]);
            assert_eq!(server["active_connections"], 1);
            if index == 0 || index == 4 {
                assert_eq!(server["b_records"], client["payload"]["records"]);
                assert_eq!(
                    server["b_records"],
                    serde_json::json!([managed_sha256(&record(0, b'B'))])
                );
                assert_eq!(server["b_fin"], true);
                assert_eq!(client["payload"]["fin"], true);
                assert_eq!(server["client_cid"], client["client_cid"]);
                assert_eq!(server["server_cid"], client["server_cid"]);
                assert_eq!(
                    server["verified_client_sha256"],
                    managed_sha256(parse_one_cert(CLIENT_B).as_ref())
                );
                assert_eq!(server["queued_application_suffix"], true);
                assert_eq!(server["retained_ciphertext_queue_claim"], false);
                assert!(
                    server["a_records_after"].as_u64().unwrap()
                        > server["a_records_at_removal"].as_u64().unwrap()
                );
            }
        }
        assert_ne!(
            server_attempts[0]["server_cid"],
            server_attempts[4]["server_cid"]
        );
        let witness = &server_receipt["timer_witness"];
        assert!(
            witness["a_records_during_b_handshake"].as_u64().unwrap()
                > witness["a_records_before"].as_u64().unwrap()
        );
        assert!(
            witness["a_pto_after"].as_u64().unwrap() > witness["a_pto_before"].as_u64().unwrap()
        );
        assert!(witness["sent_after_pto_observation"].as_u64().unwrap() > 0);
        assert_eq!(witness["b_tls_held_after_real_initial"], true);
        assert_eq!(witness["a_reply_queued_after_pause"], true);
        let observed = &witness["a_peer_observed_record"];
        let held_sequence = usize::try_from(observed["sequence"].as_u64().unwrap()).unwrap();
        assert_eq!(observed["bytes"], RECORD_BYTES);
        assert_eq!(observed["sha256"], a_records[held_sequence]);
        let paused = maybe(&artifacts.join("multi-a-paused.json")).unwrap();
        assert_eq!(paused["sequence"], observed["sequence"]);
        assert_eq!(paused["sha256"], observed["sha256"]);
        assert_eq!(paused["records_written"], held_sequence + 1);
        assert_eq!(paused["records_received"], held_sequence);
        let a_identity = managed_sha256(parse_one_cert(CLIENT_A).as_ref());
        let b_identity = managed_sha256(parse_one_cert(CLIENT_B).as_ref());
        assert_ne!(a_identity, b_identity);
        assert_eq!(
            server_receipt["verified_client_signatures"],
            serde_json::json!([a_identity, b_identity, b_identity, b_identity])
        );
        let duplicate = maybe(&artifacts.join("multi-duplicate-cid.json")).unwrap();
        assert!(
            duplicate["typed_refusal"]
                .as_str()
                .unwrap()
                .contains("ConnectionCreationFailed")
        );
        let summary = serde_json::json!({"schema":"asupersync.managed_quic.multi_peer.v1", "source":source, "executable_sha256":executable_sha, "actual_children":2, "server":server_receipt, "clients":clients_receipt, "negative_controls":{"duplicate_cid":duplicate, "pending_handshake_cancel":true, "fatal_tls_no_client_certificate":true, "post_tls_alpn_refusal":true}, "same_server_socket":true, "distinct_verified_client_identities":true, "same_router_multi_peer_proof":true, "kernel_would_block_claim":false, "retained_ciphertext_queue_claim":false, "performance_claim":false, "elapsed_micros":started.elapsed().as_micros()});
        managed_write_receipt(&artifacts.join("multi-summary.json"), &summary);
        println!("MANAGED_QUIC_MULTI_PEER {summary}");
    }
}

#[derive(Debug, Clone, Copy)]
enum OwnedClientReply {
    AfterUpload,
    DuringUpload,
    DuringSourceWait,
    Early413,
    Oversized,
    MissingFin,
    Reset,
}

#[derive(Debug, Default)]
struct OwnedClientServerProgress {
    upload_bytes: usize,
    request_headers: Vec<(String, String)>,
    request_trailers: Vec<(String, String)>,
    request_finished: bool,
    response_started: bool,
    application_polls: usize,
}

#[derive(Debug, Default)]
struct OwnedUploadObservation {
    polls: AtomicUsize,
    produced: AtomicUsize,
    largest_read: AtomicUsize,
    peer_bytes: AtomicUsize,
    pending_reads: AtomicUsize,
    eof_reads: AtomicUsize,
    error_reads: AtomicUsize,
    drops: AtomicUsize,
    source_wake: std::sync::Mutex<Option<Waker>>,
    server_wake: std::sync::Mutex<Option<Waker>>,
}

impl OwnedUploadObservation {
    fn record_pending(&self, task: &Context<'_>) {
        *self.source_wake.lock().unwrap() = Some(task.waker().clone());
        if self.pending_reads.fetch_add(1, Ordering::SeqCst) == 0 {
            let wake = self.server_wake.lock().unwrap().clone();
            if let Some(wake) = wake {
                wake.wake();
            }
        }
    }

    fn received_by_peer(&self, count: usize) {
        self.peer_bytes.store(count, Ordering::SeqCst);
        let wake = self.source_wake.lock().unwrap().take();
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum OwnedUploadTail {
    Eof,
    Pending,
    Error,
}

/// Produces bytes on demand, without retaining the full upload. The optional
/// gate refuses to produce the suffix until the actual UDP peer has consumed
/// its prefix, so buffering this reader to EOF before sending would deadlock.
#[derive(Debug)]
struct OwnedUploadReader {
    remaining: usize,
    gate_after: Option<usize>,
    gate_polled: bool,
    tail: OwnedUploadTail,
    observed: Arc<OwnedUploadObservation>,
}

impl OwnedUploadReader {
    fn new(bytes: usize, tail: OwnedUploadTail) -> Self {
        Self {
            remaining: bytes,
            gate_after: None,
            gate_polled: false,
            tail,
            observed: Arc::new(OwnedUploadObservation::default()),
        }
    }
}

impl asupersync::io::AsyncRead for OwnedUploadReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        task: &mut Context<'_>,
        buf: &mut asupersync::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.observed.polls.fetch_add(1, Ordering::SeqCst);
        self.observed
            .largest_read
            .fetch_max(buf.remaining(), Ordering::SeqCst);
        assert!(
            buf.remaining() > 0,
            "a body read needs real EOF-probe capacity"
        );
        if let Some(gate) = self.gate_after
            && self.observed.produced.load(Ordering::SeqCst) >= gate
            && (!self.gate_polled || self.observed.peer_bytes.load(Ordering::SeqCst) < gate)
        {
            self.gate_polled = true;
            self.observed.record_pending(task);
            // Register before rechecking, so consumption racing this poll
            // cannot strand the source behind its peer-progress barrier.
            if self.observed.peer_bytes.load(Ordering::SeqCst) >= gate {
                task.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        if self.remaining != 0 {
            const CHUNK: [u8; 4096] = [b'u'; 4096];
            let count = self.remaining.min(buf.remaining()).min(CHUNK.len());
            buf.put_slice(&CHUNK[..count]);
            self.remaining -= count;
            self.observed.produced.fetch_add(count, Ordering::SeqCst);
            return Poll::Ready(Ok(()));
        }
        match self.tail {
            OwnedUploadTail::Eof => {
                self.observed.eof_reads.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
            OwnedUploadTail::Pending => {
                self.observed.record_pending(task);
                Poll::Pending
            }
            OwnedUploadTail::Error => {
                self.observed.error_reads.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "upload source failed before EOF",
                )))
            }
        }
    }
}

impl Drop for OwnedUploadReader {
    fn drop(&mut self) {
        self.observed.drops.fetch_add(1, Ordering::SeqCst);
    }
}

enum OwnedClientUpload {
    Buffered(usize),
    Streaming {
        reader: OwnedUploadReader,
        content_length: Option<usize>,
    },
}

#[derive(Default)]
struct OwnedClientUploadGate {
    request_finished: std::sync::atomic::AtomicBool,
    sink_parked: std::sync::atomic::AtomicBool,
    sink_wake: std::sync::Mutex<Option<Waker>>,
    server_wake: std::sync::Mutex<Option<Waker>>,
    source_parked: std::sync::atomic::AtomicBool,
    source_released: std::sync::atomic::AtomicBool,
    source_wake: std::sync::Mutex<Option<Waker>>,
    patterned_upload: bool,
    client_addr: std::sync::Mutex<Option<std::net::SocketAddr>>,
}

async fn owned_client_exchange(
    cx: &Cx,
    reply: OwnedClientReply,
    upload_bytes: usize,
    download_bytes: usize,
    config: NativeH3ClientConfig,
) -> (
    Result<NativeH3ClientResponse, NativeH3ClientError>,
    OwnedClientServerProgress,
) {
    owned_client_exchange_with_upload(
        cx,
        reply,
        OwnedClientUpload::Buffered(upload_bytes),
        download_bytes,
        config,
    )
    .await
}

async fn owned_client_exchange_with_upload(
    cx: &Cx,
    reply: OwnedClientReply,
    upload: OwnedClientUpload,
    download_bytes: usize,
    config: NativeH3ClientConfig,
) -> (
    Result<NativeH3ClientResponse, NativeH3ClientError>,
    OwnedClientServerProgress,
) {
    owned_client_exchange_with_upload_using(
        cx,
        reply,
        upload,
        download_bytes,
        config,
        None,
        |client, head, upload| {
            let future: std::pin::Pin<
                Box<
                    dyn Future<Output = Result<NativeH3ClientResponse, NativeH3ClientError>>
                        + Send
                        + '_,
                >,
            > = match upload {
                OwnedClientUpload::Buffered(bytes) => {
                    Box::pin(client.execute(cx, head, Bytes::from(vec![b'u'; bytes])))
                }
                OwnedClientUpload::Streaming { reader, .. } => {
                    Box::pin(client.execute_stream(cx, head, reader))
                }
            };
            future
        },
    )
    .await
}

async fn owned_client_exchange_using<R, F, Fut>(
    cx: &Cx,
    reply: OwnedClientReply,
    upload_bytes: usize,
    download_bytes: usize,
    config: NativeH3ClientConfig,
    upload_gate: Option<Arc<OwnedClientUploadGate>>,
    execute: F,
) -> (Result<R, NativeH3ClientError>, OwnedClientServerProgress)
where
    F: FnOnce(NativeH3Client, H3RequestHead, Bytes) -> Fut,
    Fut: Future<Output = Result<R, NativeH3ClientError>>,
{
    owned_client_exchange_with_upload_using(
        cx,
        reply,
        OwnedClientUpload::Buffered(upload_bytes),
        download_bytes,
        config,
        upload_gate,
        |client, head, upload| {
            let OwnedClientUpload::Buffered(bytes) = upload else {
                unreachable!("the buffered exchange helper owns a buffered upload");
            };
            execute(client, head, Bytes::from(vec![b'u'; bytes]))
        },
    )
    .await
}

/// The server uses the same native poll driver as the public client. Its
/// completion wake comes from the client's terminal result, never a periodic
/// timer or a noop-waker transport pump. Holding it until then also prevents a
/// locally queued response FIN from being mistaken for delivery to the client.
async fn owned_client_exchange_with_upload_using<R, F, Fut>(
    cx: &Cx,
    reply: OwnedClientReply,
    upload: OwnedClientUpload,
    download_bytes: usize,
    config: NativeH3ClientConfig,
    upload_gate: Option<Arc<OwnedClientUploadGate>>,
    execute: F,
) -> (Result<R, NativeH3ClientError>, OwnedClientServerProgress)
where
    F: FnOnce(NativeH3Client, H3RequestHead, OwnedClientUpload) -> Fut,
    Fut: Future<Output = Result<R, NativeH3ClientError>>,
{
    let (content_length, observed) = match &upload {
        OwnedClientUpload::Buffered(bytes) => (Some(*bytes), None),
        OwnedClientUpload::Streaming {
            reader,
            content_length,
        } => (*content_length, Some(Arc::clone(&reader.observed))),
    };
    let (client, server) = live_pair_with_client_session(cx, H3_ALPN, H3_ALPN, false).await;
    let (client, absent_session) = client.expect("authenticated fresh client owner");
    assert!(absent_session.is_none());
    let client_addr = client.local_addr();
    if let Some(gate) = &upload_gate {
        *gate.client_addr.lock().unwrap() = Some(client_addr);
    }
    let client = NativeH3Client::new(client, config).expect("admit verified h3 client");
    let mut server = server.expect("authenticated server owner");
    let server_id = server.local_connection_id();
    let mut session = NativeH3Session::server();
    session
        .enable_streaming_receive(std::num::NonZeroUsize::new(16_384).unwrap())
        .unwrap();
    session
        .initialize(cx, server.connection_mut(), H3Settings::default())
        .unwrap();
    let mut endpoint = server
        .into_managed(
            cx,
            ManagedEndpointConfig {
                is_server: true,
                max_connections: 1,
                ..Default::default()
            },
        )
        .expect("adopt authenticated server without a second handshake");
    let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_wake = Arc::new(std::sync::Mutex::new(None::<Waker>));
    let response_bytes = if matches!(reply, OwnedClientReply::Early413) {
        Bytes::from_static(b"upload rejected; response remains readable")
    } else if matches!(
        reply,
        OwnedClientReply::DuringUpload | OwnedClientReply::DuringSourceWait
    ) {
        Bytes::from(
            (0..download_bytes)
                .map(|index| (index % 251) as u8)
                .collect::<Vec<_>>(),
        )
    } else {
        Bytes::from(vec![b'd'; download_bytes])
    };
    let mut progress = OwnedClientServerProgress::default();
    let mut stream = None;
    let mut writer = None::<asupersync::http::h3::NativeH3ResponseBodyWriter>;
    let mut offset = 0;
    let serving = endpoint.run_event_loop_with_application(cx, |cx, endpoint, task| {
        *server_wake.lock().unwrap() = Some(task.waker().clone());
        if let Some(observed) = &observed {
            *observed.server_wake.lock().unwrap() = Some(task.waker().clone());
        }
        if let Some(gate) = &upload_gate {
            *gate.server_wake.lock().unwrap() = Some(task.waker().clone());
        }
        if completed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        progress.application_polls += 1;
        match endpoint.with_connection_mut(cx, server_id, |connection| {
            for step in 0..32 {
                // Make sink backpressure an observed precondition of reading
                // the rest of this upload, not a scheduling assumption.
                if matches!(reply, OwnedClientReply::DuringUpload)
                    && stream.is_some()
                    && upload_gate
                        .as_ref()
                        .is_some_and(|gate| !gate.sink_parked.load(Ordering::SeqCst))
                {
                    break;
                }
                let event = match session.poll_event(cx, connection, task) {
                    Poll::Pending => break,
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(ManagedEndpointError::UdpEndpoint(
                            error.to_string(),
                        )));
                    }
                    Poll::Ready(Ok(event)) => event,
                };
                match event {
                    NativeH3Event::RequestHeaders { stream_id, head } => {
                        assert!(stream.replace(stream_id).is_none(), "exactly one request");
                        assert_eq!(head.pseudo.path.as_deref(), Some("/owned-exchange"));
                        progress.request_headers = head.headers;
                    }
                    NativeH3Event::Data { stream_id, bytes } => {
                        assert_eq!(Some(stream_id), stream);
                        if upload_gate
                            .as_ref()
                            .is_some_and(|gate| gate.patterned_upload)
                        {
                            assert!(bytes.iter().enumerate().all(|(offset, byte)| *byte
                                == ((progress.upload_bytes + offset) % 251) as u8));
                        } else {
                            assert!(bytes.iter().all(|byte| *byte == b'u'));
                        }
                        progress.upload_bytes += bytes.len();
                        if let Some(observed) = &observed {
                            observed.received_by_peer(progress.upload_bytes);
                        }
                    }
                    NativeH3Event::Trailers { stream_id, fields } => {
                        assert_eq!(Some(stream_id), stream);
                        assert!(progress.request_trailers.is_empty());
                        progress.request_trailers = fields;
                    }
                    NativeH3Event::Finished { stream_id } => {
                        assert_eq!(Some(stream_id), stream);
                        progress.request_finished = true;
                        if let Some(gate) = &upload_gate {
                            gate.request_finished.store(true, Ordering::SeqCst);
                            let wake = gate.sink_wake.lock().unwrap().take();
                            if let Some(wake) = wake {
                                wake.wake();
                            }
                        }
                    }
                    NativeH3Event::Settings(_) | NativeH3Event::StreamReset { .. } => {}
                    other => panic!("unexpected server HTTP/3 event: {other:?}"),
                }
                if step == 31 {
                    task.waker().wake_by_ref();
                }
            }
            let may_respond = stream.is_some()
                && (!matches!(reply, OwnedClientReply::AfterUpload) || progress.request_finished)
                && (!matches!(reply, OwnedClientReply::Early413)
                    || observed
                        .as_ref()
                        .is_none_or(|observed| observed.pending_reads.load(Ordering::SeqCst) != 0));
            if may_respond && !progress.response_started {
                progress.response_started = true;
                let stream = stream.unwrap();
                if matches!(reply, OwnedClientReply::Reset) {
                    connection.reset_stream(cx, stream, 0x10b).unwrap();
                } else {
                    let headers = if matches!(reply, OwnedClientReply::Oversized) {
                        Vec::new()
                    } else {
                        vec![(
                            "content-length".to_owned(),
                            response_bytes.len().to_string(),
                        )]
                    };
                    let status = if matches!(reply, OwnedClientReply::Early413) {
                        413
                    } else {
                        200
                    };
                    writer = Some(
                        session
                            .start_response_body_writer(
                                cx,
                                connection,
                                stream,
                                &H3ResponseHead::new(status, headers).unwrap(),
                                false,
                            )
                            .unwrap(),
                    );
                    if matches!(reply, OwnedClientReply::Early413) {
                        // Admit the response while this request is live, then
                        // stop only its upload before flushing the response.
                        connection.stop_stream_receiving(cx, stream, 0x10c).unwrap();
                    }
                }
            }
            if let Some(writer) = &mut writer {
                for step in 0..32 {
                    if writer.is_finished() {
                        break;
                    }
                    match writer.poll_flush(cx, connection, task) {
                        Poll::Pending => break,
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(ManagedEndpointError::UdpEndpoint(
                                error.to_string(),
                            )));
                        }
                        Poll::Ready(Ok(_)) => {}
                    }
                    if writer.is_finished() {
                        break;
                    }
                    if offset < response_bytes.len() {
                        let end = (offset + 16_384).min(response_bytes.len());
                        writer
                            .queue_data(response_bytes.slice(offset..end))
                            .unwrap();
                        offset = end;
                    } else if matches!(reply, OwnedClientReply::MissingFin) {
                        break;
                    } else if matches!(reply, OwnedClientReply::DuringSourceWait)
                        && !progress.request_finished
                    {
                        // The first response bytes release a parked producer,
                        // but response FIN still requires its actual EOF.
                        break;
                    } else if matches!(
                        reply,
                        OwnedClientReply::AfterUpload
                            | OwnedClientReply::DuringUpload
                            | OwnedClientReply::DuringSourceWait
                    ) {
                        writer
                            .queue_trailers(&[("x-complete".to_owned(), "yes".to_owned())])
                            .unwrap();
                    } else {
                        writer.finish().unwrap();
                    }
                    if step == 31 {
                        task.waker().wake_by_ref();
                    }
                }
            }
            Poll::Pending
        }) {
            Ok(poll) => poll,
            Err(error) => Poll::Ready(Err(error)),
        }
    });
    let request = H3RequestHead::new(
        H3PseudoHeaders {
            method: Some(
                if content_length == Some(0) {
                    "GET"
                } else {
                    "POST"
                }
                .to_owned(),
            ),
            scheme: Some("https".to_owned()),
            authority: Some("localhost".to_owned()),
            path: Some("/owned-exchange".to_owned()),
            ..Default::default()
        },
        content_length
            .map(|length| vec![("content-length".to_owned(), length.to_string())])
            .unwrap_or_default(),
    )
    .unwrap();
    let requesting = async {
        let mut future = Box::pin(execute(client, request, upload));
        let result = future.as_mut().await;
        drop(future);
        completed.store(true, Ordering::SeqCst);
        let wake = server_wake.lock().unwrap().clone();
        if let Some(wake) = wake {
            wake.wake();
        }
        result
    };
    let (result, _server_terminal) =
        asupersync::time::timeout(cx.now(), Duration::from_secs(10), zip(requesting, serving))
            .await
            .expect("owned HTTP/3 exchange and server driver must terminate");
    // Peer closure can end the server driver before it observes the local
    // completion wake. The client result and observed wire progress are the
    // assertions below; both owners must nevertheless be retired here.
    drop(endpoint);
    let rebound =
        bind_released(client_addr).expect("terminal client exchange releases its owned UDP socket");
    drop(rebound);
    (result, progress)
}

#[test]
fn owned_h3_client_streams_upload_and_download_past_initial_credit() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let upload_bytes = 800_000;
        let download_bytes = 900_000;
        assert!(upload_bytes as u64 > connection_config().recv_window);
        assert!(download_bytes as u64 > connection_config().recv_window);
        let (result, progress) = owned_client_exchange(
            &cx,
            OwnedClientReply::AfterUpload,
            upload_bytes,
            download_bytes,
            Default::default(),
        )
        .await;
        let response = result.expect("public owned client completes the actual UDP exchange");
        assert_eq!(progress.upload_bytes, upload_bytes);
        assert!(progress.request_finished);
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body.len(), download_bytes);
        assert!(response.body.iter().all(|byte| *byte == b'd'));
        assert_eq!(
            response.trailers,
            [("x-complete".to_owned(), "yes".to_owned())]
        );
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_streams_async_sources_before_eof_and_resumes_peer_gated_reads() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for (upload_bytes, content_length) in
            [(0, Some(0)), (800_000, None), (800_000, Some(800_000))]
        {
            let mut reader = OwnedUploadReader::new(upload_bytes, OwnedUploadTail::Eof);
            reader.gate_after = (upload_bytes != 0).then_some(8192);
            let observed = Arc::clone(&reader.observed);
            let (result, progress) = owned_client_exchange_with_upload(
                &cx,
                OwnedClientReply::AfterUpload,
                OwnedClientUpload::Streaming {
                    reader,
                    content_length,
                },
                9000,
                NativeH3ClientConfig {
                    max_request_body_bytes: upload_bytes,
                    ..Default::default()
                },
            )
            .await;
            let response = result.expect("a peer-gated AsyncRead upload completes over actual UDP");
            assert_eq!(response.head.status, 200);
            assert_eq!(response.body.len(), 9000);
            assert!(response.body.iter().all(|byte| *byte == b'd'));
            assert_eq!(
                response.trailers,
                [("x-complete".to_owned(), "yes".to_owned())]
            );
            assert_eq!(progress.upload_bytes, upload_bytes);
            assert!(progress.request_finished, "the server observed request FIN");
            assert_eq!(observed.produced.load(Ordering::SeqCst), upload_bytes);
            assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 1);
            assert_eq!(observed.drops.load(Ordering::SeqCst), 1);
            assert!(observed.largest_read.load(Ordering::SeqCst) <= 16 * 1024);
            if upload_bytes != 0 {
                assert!(upload_bytes as u64 > connection_config().recv_window);
                assert!(observed.pending_reads.load(Ordering::SeqCst) > 0);
                assert_eq!(observed.peer_bytes.load(Ordering::SeqCst), upload_bytes);
            }
        }
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_streaming_source_pending_keeps_response_and_deadline_live() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for early_reply in [true, false] {
            // This reader never emits a body byte or self-wakes. The server
            // answers only after its Pending witness has been observed.
            let reader = OwnedUploadReader::new(0, OwnedUploadTail::Pending);
            let observed = Arc::clone(&reader.observed);
            let (result, progress) = owned_client_exchange_with_upload(
                &cx,
                if early_reply {
                    OwnedClientReply::Early413
                } else {
                    OwnedClientReply::AfterUpload
                },
                OwnedClientUpload::Streaming {
                    reader,
                    content_length: None,
                },
                0,
                NativeH3ClientConfig {
                    timeout: if early_reply {
                        IO_TIMEOUT
                    } else {
                        Duration::from_millis(250)
                    },
                    ..Default::default()
                },
            )
            .await;
            assert!(observed.pending_reads.load(Ordering::SeqCst) > 0);
            assert!(
                observed.polls.load(Ordering::SeqCst) < 1024,
                "a parked source must not spin"
            );
            assert_eq!(observed.produced.load(Ordering::SeqCst), 0);
            assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 0);
            assert_eq!(observed.drops.load(Ordering::SeqCst), 1);
            assert!(!progress.request_finished);
            if early_reply {
                assert!(progress.response_started);
                let response =
                    result.expect("a stalled producer cannot block a complete early response");
                assert_eq!(response.head.status, 413);
                assert_eq!(
                    &response.body[..],
                    b"upload rejected; response remains readable"
                );
            } else {
                assert!(!progress.response_started);
                assert!(matches!(result, Err(NativeH3ClientError::TimedOut)));
            }
        }
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_streaming_source_errors_and_length_limits_retire_the_exchange() {
    #[derive(Debug, Clone, Copy)]
    enum Failure {
        Short,
        Long,
        DeclaredZero,
        Limit,
        Read,
    }

    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for failure in [
            Failure::Short,
            Failure::Long,
            Failure::DeclaredZero,
            Failure::Limit,
            Failure::Read,
        ] {
            let (bytes, content_length, tail) = match failure {
                Failure::Short => (3, Some(5), OwnedUploadTail::Eof),
                Failure::Long => (5, Some(3), OwnedUploadTail::Eof),
                Failure::DeclaredZero => (1, Some(0), OwnedUploadTail::Eof),
                Failure::Limit => (5, None, OwnedUploadTail::Eof),
                Failure::Read => (0, None, OwnedUploadTail::Error),
            };
            let reader = OwnedUploadReader::new(bytes, tail);
            let observed = Arc::clone(&reader.observed);
            let mut config = NativeH3ClientConfig::default();
            if matches!(failure, Failure::Limit) {
                config.max_request_body_bytes = 4;
            }
            let (result, progress) = owned_client_exchange_with_upload(
                &cx,
                OwnedClientReply::AfterUpload,
                OwnedClientUpload::Streaming {
                    reader,
                    content_length,
                },
                0,
                config,
            )
            .await;
            match failure {
                Failure::Short => {
                    assert!(matches!(
                        result,
                        Err(NativeH3ClientError::ContentLengthMismatch {
                            expected: 5,
                            actual: 3
                        })
                    ));
                    assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 1);
                }
                Failure::Long => assert!(matches!(
                    result,
                    Err(NativeH3ClientError::ContentLengthMismatch { expected: 3, actual })
                        if actual > 3
                )),
                Failure::DeclaredZero => assert!(matches!(
                    result,
                    Err(NativeH3ClientError::ContentLengthMismatch {
                        expected: 0,
                        actual: 1
                    })
                )),
                Failure::Limit => assert!(matches!(
                    result,
                    Err(NativeH3ClientError::LimitExceeded {
                        resource: "request body",
                        limit: 4
                    })
                )),
                Failure::Read => {
                    assert!(matches!(
                        result,
                        Err(NativeH3ClientError::RequestBody(error))
                            if error.kind() == std::io::ErrorKind::InvalidData
                    ));
                    assert_eq!(observed.error_reads.load(Ordering::SeqCst), 1);
                }
            }
            assert!(
                !progress.request_finished,
                "invalid source must not authorize request FIN: {failure:?}"
            );
            assert!(!progress.response_started);
            assert!(observed.polls.load(Ordering::SeqCst) > 0);
            assert_eq!(observed.drops.load(Ordering::SeqCst), 1);
        }
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_preserves_early_413_after_peer_stop_sending() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let upload_bytes = 2 * 1024 * 1024;
        let (result, progress) = owned_client_exchange(
            &cx,
            OwnedClientReply::Early413,
            upload_bytes,
            0,
            Default::default(),
        )
        .await;
        let response = result.expect("STOP_SENDING must leave the early response readable");
        assert_eq!(response.head.status, 413);
        assert_eq!(
            &response.body[..],
            b"upload rejected; response remains readable"
        );
        assert!(progress.upload_bytes < upload_bytes);
        assert!(
            !progress.request_finished,
            "response completes before the request upload"
        );
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_bounds_unknown_length_body_missing_fin_and_reset() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for reply in [
            OwnedClientReply::Oversized,
            OwnedClientReply::MissingFin,
            OwnedClientReply::Reset,
        ] {
            let config = NativeH3ClientConfig {
                max_response_body_bytes: 4096,
                timeout: if matches!(reply, OwnedClientReply::MissingFin) {
                    Duration::from_millis(250)
                } else {
                    Duration::from_secs(5)
                },
                ..Default::default()
            };
            let download_bytes = if matches!(reply, OwnedClientReply::Oversized) {
                65_536
            } else {
                0
            };
            let (result, progress) =
                owned_client_exchange(&cx, reply, 0, download_bytes, config).await;
            assert!(
                progress.response_started,
                "server actually supplied the scenario: {reply:?}"
            );
            match reply {
                OwnedClientReply::Oversized => assert!(matches!(
                    result,
                    Err(NativeH3ClientError::LimitExceeded {
                        resource: "response body",
                        limit: 4096
                    })
                )),
                OwnedClientReply::MissingFin => {
                    assert!(matches!(result, Err(NativeH3ClientError::TimedOut)));
                    assert!(
                        progress.application_polls < 1024,
                        "idle server must park, not self-wake repeatedly"
                    );
                }
                OwnedClientReply::Reset => assert!(matches!(
                    result,
                    Err(NativeH3ClientError::StreamReset {
                        error_code: 0x10b,
                        ..
                    })
                )),
                _ => unreachable!(),
            }
        }
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

fn owned_client_parked_execution<'a>(
    client: NativeH3Client,
    cx: &'a Cx,
    head: H3RequestHead,
    observed: Option<Arc<OwnedUploadObservation>>,
) -> std::pin::Pin<
    Box<dyn Future<Output = Result<NativeH3ClientResponse, NativeH3ClientError>> + Send + 'a>,
> {
    if let Some(observed) = observed {
        let mut reader = OwnedUploadReader::new(0, OwnedUploadTail::Pending);
        reader.observed = observed;
        Box::pin(client.execute_stream(cx, head, reader))
    } else {
        Box::pin(client.execute(cx, head, Bytes::new()))
    }
}

fn assert_owned_source_pending(observed: &Option<Arc<OwnedUploadObservation>>) {
    if let Some(observed) = observed {
        assert!(
            observed.pending_reads.load(Ordering::SeqCst) > 0,
            "the body source itself must reach Pending before interruption"
        );
        assert_eq!(observed.produced.load(Ordering::SeqCst), 0);
        assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 0);
        assert_eq!(observed.drops.load(Ordering::SeqCst), 0);
    }
}

fn assert_owned_source_retired(observed: &Option<Arc<OwnedUploadObservation>>) {
    if let Some(observed) = observed {
        assert!(observed.pending_reads.load(Ordering::SeqCst) > 0);
        assert_eq!(observed.produced.load(Ordering::SeqCst), 0);
        assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 0);
        assert_eq!(observed.drops.load(Ordering::SeqCst), 1);
    }
}

#[derive(Default)]
struct OwnedClientSink {
    received: usize,
    max_offered: usize,
    flush_polls: usize,
    fail_after: Option<usize>,
    hold_writes: bool,
    hold_flush: bool,
    interrupt_write_once: bool,
    interrupt_flush_once: bool,
    patterned: bool,
    cancel_on_flush: Option<Cx>,
    parked: Arc<std::sync::atomic::AtomicBool>,
    upload_gate: Option<Arc<OwnedClientUploadGate>>,
}

impl asupersync::io::AsyncWrite for OwnedClientSink {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        assert!(!bytes.is_empty(), "empty DATA must not reach the sink");
        if self.patterned {
            assert!(
                bytes
                    .iter()
                    .enumerate()
                    .all(|(offset, byte)| { *byte == ((self.received + offset) % 251) as u8 }),
                "partial writes must neither repeat nor omit any payload prefix"
            );
        } else {
            assert!(bytes.iter().all(|byte| *byte == b'd'));
        }
        self.max_offered = self.max_offered.max(bytes.len());
        if self.interrupt_write_once {
            self.interrupt_write_once = false;
            return Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
        }
        if let Some(gate) = &self.upload_gate {
            *gate.sink_wake.lock().unwrap() = Some(task.waker().clone());
            if !gate.request_finished.load(Ordering::SeqCst) {
                gate.sink_parked.store(true, Ordering::SeqCst);
                let wake = gate.server_wake.lock().unwrap().take();
                if let Some(wake) = wake {
                    wake.wake();
                }
                if !gate.request_finished.load(Ordering::SeqCst) {
                    return Poll::Pending;
                }
            }
        }
        if self.hold_writes {
            self.parked.store(true, Ordering::SeqCst);
            return Poll::Pending;
        }
        let allowance = self
            .fail_after
            .map_or(usize::MAX, |limit| limit - self.received);
        if allowance == 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "intentional destination failure",
            )));
        }
        let count = bytes.len().min(257).min(allowance);
        self.received += count;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _task: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.flush_polls += 1;
        if self.interrupt_flush_once {
            self.interrupt_flush_once = false;
            return Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
        }
        if self.hold_flush {
            self.parked.store(true, Ordering::SeqCst);
            Poll::Pending
        } else {
            if let Some(cx) = self.cancel_on_flush.take() {
                cx.cancel_with(
                    CancelKind::User,
                    Some("sink completed as cancellation arrived"),
                );
            }
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _task: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        panic!("the download client must not shut down a borrowed sink");
    }
}

#[test]
fn owned_h3_client_download_to_sink_keeps_upload_live_under_backpressure() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let gate = Arc::new(OwnedClientUploadGate::default());
        let mut sink = OwnedClientSink {
            upload_gate: Some(Arc::clone(&gate)),
            interrupt_write_once: true,
            interrupt_flush_once: true,
            patterned: true,
            ..Default::default()
        };
        let upload_bytes = 800_000;
        let download_bytes = 900_000;
        assert!(upload_bytes as u64 > connection_config().recv_window);
        assert!(download_bytes as u64 > connection_config().recv_window);
        let (result, progress) = owned_client_exchange_using(
            &cx,
            OwnedClientReply::DuringUpload,
            upload_bytes,
            download_bytes,
            Default::default(),
            Some(Arc::clone(&gate)),
            |client, head, body| client.execute_to(&cx, head, body, &mut sink),
        )
        .await;
        let response = result.expect("pending response sink must not stop request upload");
        assert!(gate.sink_parked.load(Ordering::SeqCst));
        assert!(progress.request_finished);
        assert_eq!(progress.upload_bytes, upload_bytes);
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body_bytes, download_bytes);
        assert_eq!(sink.received, download_bytes);
        assert!(
            sink.max_offered <= 16_384,
            "the peer emits bounded DATA frames"
        );
        assert_eq!(sink.flush_polls, 2);
        assert_eq!(
            response.trailers,
            [("x-complete".to_owned(), "yes".to_owned())]
        );
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_streaming_source_and_sink_resume_independent_backpressure() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let upload_bytes = 800_000;
        let download_bytes = 900_000;
        assert!(upload_bytes as u64 > connection_config().recv_window);
        assert!(download_bytes as u64 > connection_config().recv_window);

        let mut reader = OwnedUploadReader::new(upload_bytes, OwnedUploadTail::Eof);
        reader.gate_after = Some(8192);
        let observed = Arc::clone(&reader.observed);
        let gate = Arc::new(OwnedClientUploadGate::default());
        let mut sink = OwnedClientSink {
            upload_gate: Some(Arc::clone(&gate)),
            interrupt_write_once: true,
            interrupt_flush_once: true,
            patterned: true,
            ..Default::default()
        };

        // The peer refuses to consume the upload until the sink parks, and
        // the sink stays parked until the upload finishes. In between, the
        // source itself must park until the peer consumes its first 8192 bytes.
        let (result, progress) = owned_client_exchange_with_upload_using(
            &cx,
            OwnedClientReply::DuringUpload,
            OwnedClientUpload::Streaming {
                reader,
                content_length: None,
            },
            download_bytes,
            NativeH3ClientConfig {
                max_request_body_bytes: upload_bytes,
                max_response_body_bytes: download_bytes,
                ..Default::default()
            },
            Some(Arc::clone(&gate)),
            |client, head, upload| {
                let OwnedClientUpload::Streaming { reader, .. } = upload else {
                    unreachable!("this exchange owns a streaming source");
                };
                client.execute_stream_to(&cx, head, reader, &mut sink)
            },
        )
        .await;
        let response = result.expect("source and sink backpressure must progress independently");
        assert!(gate.sink_parked.load(Ordering::SeqCst));
        assert!(observed.pending_reads.load(Ordering::SeqCst) > 0);
        assert_eq!(observed.produced.load(Ordering::SeqCst), upload_bytes);
        assert_eq!(observed.peer_bytes.load(Ordering::SeqCst), upload_bytes);
        assert_eq!(observed.eof_reads.load(Ordering::SeqCst), 1);
        assert_eq!(observed.drops.load(Ordering::SeqCst), 1);
        assert!(observed.largest_read.load(Ordering::SeqCst) <= 16_384);
        assert!(progress.request_finished);
        assert_eq!(progress.upload_bytes, upload_bytes);
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body_bytes, download_bytes);
        assert_eq!(sink.received, download_bytes);
        assert!(sink.max_offered <= 16_384);
        assert_eq!(sink.flush_polls, 2);
        assert_eq!(
            response.trailers,
            [("x-complete".to_owned(), "yes".to_owned())]
        );
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_download_sink_failure_and_total_limit_preserve_exact_prefix() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let mut sink = OwnedClientSink {
            fail_after: Some(12_345),
            ..Default::default()
        };
        let (result, progress) = owned_client_exchange_using(
            &cx,
            OwnedClientReply::AfterUpload,
            0,
            65_536,
            Default::default(),
            None,
            |client, head, body| client.execute_to(&cx, head, body, &mut sink),
        )
        .await;
        assert!(progress.response_started);
        assert!(
            matches!(result, Err(NativeH3ClientError::Sink(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(sink.received, 12_345);
        assert_eq!(sink.flush_polls, 0);

        let mut sink = OwnedClientSink::default();
        let (result, _) = owned_client_exchange_using(
            &cx,
            OwnedClientReply::Oversized,
            0,
            65_536,
            NativeH3ClientConfig {
                max_response_body_bytes: 20_000,
                ..Default::default()
            },
            None,
            |client, head, body| client.execute_to(&cx, head, body, &mut sink),
        )
        .await;
        assert!(matches!(
            result,
            Err(NativeH3ClientError::LimitExceeded {
                resource: "response body",
                limit: 20_000
            })
        ));
        assert!(sink.received > 0 && sink.received <= 20_000);
        assert_eq!(sink.flush_polls, 0);
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_download_deadline_bounds_parked_write_and_flush() {
    let runtime = managed_runtime();
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for hold_flush in [false, true] {
            let mut sink = OwnedClientSink {
                hold_writes: !hold_flush,
                hold_flush,
                ..Default::default()
            };
            let (result, progress) = owned_client_exchange_using(
                &cx,
                OwnedClientReply::AfterUpload,
                0,
                4096,
                NativeH3ClientConfig {
                    timeout: Duration::from_millis(750),
                    ..Default::default()
                },
                None,
                |client, head, body| client.execute_to(&cx, head, body, &mut sink),
            )
            .await;
            assert!(progress.response_started);
            assert!(
                sink.parked.load(Ordering::SeqCst),
                "sink must be reached before timeout"
            );
            assert!(matches!(result, Err(NativeH3ClientError::TimedOut)));
            assert_eq!(sink.received, if hold_flush { 4096 } else { 0 });
            assert_eq!(sink.flush_polls > 0, hold_flush);
        }
    });
    runtime.block_on(runtime.handle().spawn(work));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_download_success_survives_cancellation_in_ready_flush() {
    let runtime = managed_runtime();
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let mut child = cx
            .spawn(|child_cx| {
                let future: std::pin::Pin<Box<dyn Future<Output = (usize, usize)> + Send>> =
                    Box::pin(async move {
                        let mut sink = OwnedClientSink {
                            cancel_on_flush: Some(child_cx.clone()),
                            ..Default::default()
                        };
                        let (result, _) = owned_client_exchange_using(
                            &child_cx,
                            OwnedClientReply::AfterUpload,
                            0,
                            4096,
                            Default::default(),
                            None,
                            |client, head, body| {
                                client.execute_to(&child_cx, head, body, &mut sink)
                            },
                        )
                        .await;
                        let response =
                            result.expect("ready sink flush must preserve the validated response");
                        assert_eq!(response.head.status, 200);
                        assert_eq!(response.body_bytes, 4096);
                        assert!(
                            sink.cancel_on_flush.is_none(),
                            "ready flush triggers cancellation"
                        );
                        assert!(child_cx.is_cancel_requested());
                        // The public HTTP result above is already established.
                        // Acknowledge separately for this test task's join policy.
                        assert!(child_cx.checkpoint().is_err());
                        (sink.received, sink.flush_polls)
                    });
                future
            })
            .unwrap();
        let observed = child
            .join(&cx)
            .await
            .expect("acknowledged task preserves its result");
        assert_eq!(observed, (4096, 1));
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

#[test]
fn owned_h3_client_download_abort_wakes_parked_write_and_flush() {
    let runtime = managed_runtime();
    let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        for hold_flush in [false, true] {
            let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let child_parked = Arc::clone(&parked);
            let mut child = cx
                .spawn(move |child_cx| {
                    let future: std::pin::Pin<
                        Box<
                            dyn Future<
                                    Output = (
                                        Result<NativeH3ClientResponseSummary, NativeH3ClientError>,
                                        usize,
                                        usize,
                                    ),
                                > + Send,
                        >,
                    > = Box::pin(async move {
                        let mut sink = OwnedClientSink {
                            hold_writes: !hold_flush,
                            hold_flush,
                            parked: child_parked,
                            ..Default::default()
                        };
                        let (result, _) = owned_client_exchange_using(
                            &child_cx,
                            OwnedClientReply::AfterUpload,
                            0,
                            4096,
                            Default::default(),
                            None,
                            |client, head, body| {
                                client.execute_to(&child_cx, head, body, &mut sink)
                            },
                        )
                        .await;
                        (result, sink.received, sink.flush_polls)
                    });
                    future
                })
                .unwrap();
            let started = Instant::now();
            while !parked.load(Ordering::SeqCst) {
                assert!(
                    started.elapsed() < IO_TIMEOUT,
                    "sink must actually park before abort"
                );
                assert!(!child.is_finished());
                asupersync::runtime::yield_now().await;
            }
            assert!(!child.is_finished());
            child.abort();
            let (result, received, flush_polls) =
                asupersync::time::timeout(cx.now(), IO_TIMEOUT, child.join(&cx))
                    .await
                    .expect("parked sink cancellation must finish")
                    .expect("cooperative cancellation preserves the typed result");
            assert!(matches!(result, Err(NativeH3ClientError::Cancelled)));
            assert_eq!(received, if hold_flush { 4096 } else { 0 });
            assert_eq!(flush_polls > 0, hold_flush);
            assert!(child.is_finished());
        }
    });
    runtime.block_on(runtime.handle().spawn(parent));
    managed_assert_runtime_cleanup(&runtime);
}

mod owned_native_h3_client_drop {
    use super::*;
    use asupersync::http::h3::{NativeH3Client, NativeH3ClientConfig};

    #[test]
    fn parked_owned_http3_execution_drop_releases_its_socket_and_timers() {
        check_parked_execution_drop(false);
    }

    #[test]
    fn parked_owned_http3_streaming_drop_retires_pending_source_socket_and_timers() {
        check_parked_execution_drop(true);
    }

    fn check_parked_execution_drop(streaming: bool) {
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
            let cx = Cx::current().expect("actual native task Cx");
            let (client, server) =
                live_pair_with_client_session(&cx, H3_ALPN, H3_ALPN, false).await;
            let (owner, session) = client.expect("authenticated fresh HTTP/3 client");
            assert!(
                session.is_none(),
                "the consuming client initializes its own session"
            );
            let server = server.expect("authenticated silent HTTP/3 peer");
            let local = owner.local_addr();
            let client = NativeH3Client::new(
                owner,
                NativeH3ClientConfig {
                    timeout: IO_TIMEOUT,
                    ..NativeH3ClientConfig::default()
                },
            )
            .expect("admit fresh authenticated owner");
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("GET".to_owned()),
                    scheme: Some("https".to_owned()),
                    authority: Some("localhost".to_owned()),
                    path: Some("/parked-drop".to_owned()),
                    ..H3PseudoHeaders::default()
                },
                Vec::new(),
            )
            .expect("ordinary GET request");
            let observed = streaming.then(|| Arc::new(OwnedUploadObservation::default()));
            let mut execute = owned_client_parked_execution(client, &cx, head, observed.clone());
            let mut parent = None::<Arc<ManagedParentWake>>;
            let mut attempts = 0;
            std::future::poll_fn(|task_cx| {
                attempts += 1;
                assert!(attempts <= 512, "owned HTTP/3 exchange must actually park");
                let parent = parent.get_or_insert_with(|| {
                    Arc::new(ManagedParentWake {
                        parent: task_cx.waker().clone(),
                        wakes: AtomicUsize::new(0),
                    })
                });
                let waker = Waker::from(Arc::clone(parent));
                let before = parent.wakes.load(Ordering::SeqCst);
                let result = execute.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(
                    result.is_pending(),
                    "a silent peer cannot complete the response: {result:?}"
                );
                if parent.wakes.load(Ordering::SeqCst) == before {
                    if observed
                        .as_ref()
                        .is_none_or(|observed| observed.pending_reads.load(Ordering::SeqCst) > 0)
                    {
                        Poll::Ready(())
                    } else {
                        // A parked handshake or HEADERS flush does not prove
                        // that the upload reader has ever been polled.
                        Poll::Pending
                    }
                } else {
                    task_cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            assert_owned_source_pending(&observed);
            // Negative control: this is a live, exclusively owned UDP socket,
            // not an unpolled future which never acquired its resources.
            std::net::UdpSocket::bind(local)
                .expect_err("the parked execution still owns the real UDP address");
            drop(execute);
            assert_owned_source_retired(&observed);
            let rebound = bind_released(local)
                .expect("dropping the parked consuming future releases its UDP socket");
            assert_eq!(rebound.local_addr().unwrap(), local);
            drop(rebound);
            drop(server);
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
    }
}

mod owned_native_h3_client_cancel {
    use super::*;
    use asupersync::http::h3::{
        NativeH3Client, NativeH3ClientConfig, NativeH3ClientError, NativeH3ClientResponse,
    };

    #[test]
    fn parked_owned_http3_execution_abort_returns_cancelled_and_releases_ownership() {
        check_parked_execution_abort(false);
    }

    #[test]
    fn parked_owned_http3_streaming_abort_returns_cancelled_and_retires_pending_source() {
        check_parked_execution_abort(true);
    }

    fn check_parked_execution_abort(streaming: bool) {
        let runtime = managed_runtime();
        let parent: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
            let cx = Cx::current().expect("actual native task Cx");
            let (client, server) =
                live_pair_with_client_session(&cx, H3_ALPN, H3_ALPN, false).await;
            let (owner, session) = client.expect("authenticated fresh HTTP/3 client");
            assert!(
                session.is_none(),
                "the consuming client initializes its own session"
            );
            let server = server.expect("authenticated silent HTTP/3 peer");
            let local = owner.local_addr();
            let client = NativeH3Client::new(
                owner,
                NativeH3ClientConfig {
                    timeout: IO_TIMEOUT,
                    ..NativeH3ClientConfig::default()
                },
            )
            .expect("admit fresh authenticated owner");
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("GET".to_owned()),
                    scheme: Some("https".to_owned()),
                    authority: Some("localhost".to_owned()),
                    path: Some("/parked-cancel".to_owned()),
                    ..H3PseudoHeaders::default()
                },
                Vec::new(),
            )
            .expect("ordinary GET request");
            let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let child_parked = Arc::clone(&parked);
            let observed = streaming.then(|| Arc::new(OwnedUploadObservation::default()));
            let child_observed = observed.clone();
            let mut child = cx
                .spawn(move |child_cx| {
                    // Keep the native cancellation path's Send boundary
                    // explicit without recursively expanding the parent task.
                    let future: std::pin::Pin<
                        Box<
                            dyn Future<Output = Result<NativeH3ClientResponse, NativeH3ClientError>>
                                + Send,
                        >,
                    > = Box::pin(async move {
                        let mut execute = owned_client_parked_execution(
                            client,
                            &child_cx,
                            head,
                            child_observed.clone(),
                        );
                        let mut parent = None::<Arc<ManagedParentWake>>;
                        let result = std::future::poll_fn(|task_cx| {
                            let parent = parent.get_or_insert_with(|| {
                                Arc::new(ManagedParentWake {
                                    parent: task_cx.waker().clone(),
                                    wakes: AtomicUsize::new(0),
                                })
                            });
                            let waker = Waker::from(Arc::clone(parent));
                            let before = parent.wakes.load(Ordering::SeqCst);
                            let result = execute.as_mut().poll(&mut Context::from_waker(&waker));
                            if result.is_pending()
                                && parent.wakes.load(Ordering::SeqCst) == before
                                && child_observed.as_ref().is_none_or(|observed| {
                                    observed.pending_reads.load(Ordering::SeqCst) > 0
                                })
                            {
                                child_parked.store(true, Ordering::SeqCst);
                            }
                            result
                        })
                        .await;
                        drop(execute);
                        result
                    });
                    future
                })
                .expect("spawn the authenticated HTTP/3 exchange as an owned child task");
            let started = Instant::now();
            while !parked.load(Ordering::SeqCst) {
                assert!(
                    started.elapsed() < IO_TIMEOUT,
                    "native HTTP/3 execution must reach stable Pending before abort"
                );
                assert!(
                    !child.is_finished(),
                    "silent exchange completed before cancellation"
                );
                asupersync::runtime::yield_now().await;
            }
            assert_owned_source_pending(&observed);
            // The child has actually started and still owns a live socket;
            // this must exercise an in-flight cancellation wake, not refusal
            // of a future which was already cancelled before its first poll.
            assert!(!child.is_finished());
            std::net::UdpSocket::bind(local)
                .expect_err("the parked child still owns the real UDP address");
            child.abort();
            let result = asupersync::time::timeout(cx.now(), IO_TIMEOUT, child.join(&cx))
                .await
                .expect("parked HTTP/3 cancellation must wake and finish within the watchdog")
                .expect("Cx-spawned cancellation acknowledgement preserves the typed result");
            assert!(
                matches!(&result, Err(NativeH3ClientError::Cancelled)),
                "the executing client must return its typed cancellation error: {result:?}"
            );
            assert!(child.is_finished());
            drop(child);
            assert_owned_source_retired(&observed);
            let rebound = bind_released(local)
                .expect("cancelled HTTP/3 execution releases its owned UDP socket before join");
            assert_eq!(rebound.local_addr().unwrap(), local);
            drop(rebound);
            drop(server);
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
    }
}

mod owned_native_h3_streaming_upload {
    use super::*;
    use asupersync::bytes::{Buf, BytesCursor, Chain};
    use asupersync::http::{Body, Frame, HeaderMap, HeaderName, HeaderValue, ReaderBody, SizeHint};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::marker::PhantomPinned;
    use std::pin::Pin;

    #[derive(Default)]
    struct Probe {
        polls: AtomicUsize,
        hints: AtomicUsize,
        frames: AtomicUsize,
        eof: AtomicUsize,
        drops: AtomicUsize,
        error_formats: AtomicUsize,
        error_drops: AtomicUsize,
        gate: Arc<OwnedClientUploadGate>,
    }

    impl Probe {
        fn patterned() -> Self {
            Self {
                gate: Arc::new(OwnedClientUploadGate {
                    patterned_upload: true,
                    ..Default::default()
                }),
                ..Default::default()
            }
        }

        fn owner(&self, owner: &Cx) {
            let current = Cx::current().expect("producer callback has its explicit owner");
            assert_eq!(current.task_id(), owner.task_id());
            assert_eq!(current.region_id(), owner.region_id());
        }

        fn retired(&self, owner: &Cx) {
            self.owner(owner);
            let address = self
                .gate
                .client_addr
                .lock()
                .unwrap()
                .expect("real client address");
            drop(
                bind_released(address)
                    .expect("transport is retired before producer destruction or error formatting"),
            );
        }
    }

    struct ProducerFailure {
        owner: Cx,
        probe: Arc<Probe>,
    }

    impl std::fmt::Display for ProducerFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.probe.retired(&self.owner);
            self.probe.error_formats.fetch_add(1, Ordering::SeqCst);
            f.write_str("intentional incremental producer failure")
        }
    }

    impl Drop for ProducerFailure {
        fn drop(&mut self) {
            self.probe.retired(&self.owner);
            self.probe.error_drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ProducerData {
        bytes: Chain<BytesCursor, BytesCursor>,
        owner: Cx,
        probe: Arc<Probe>,
        broken: bool,
        _pin: PhantomPinned,
    }

    impl Buf for ProducerData {
        fn remaining(&self) -> usize {
            self.probe.owner(&self.owner);
            self.bytes.remaining()
        }

        fn chunk(&self) -> &[u8] {
            self.probe.owner(&self.owner);
            self.bytes.chunk()
        }

        fn advance(&mut self, count: usize) {
            self.probe.owner(&self.owner);
            if !self.broken {
                self.bytes.advance(count);
            }
        }

        fn copy_to_bytes(&mut self, count: usize) -> Bytes {
            self.probe.owner(&self.owner);
            if self.broken {
                Bytes::copy_from_slice(&self.bytes.chunk()[..count])
            } else {
                self.bytes.copy_to_bytes(count)
            }
        }
    }

    impl Drop for ProducerData {
        fn drop(&mut self) {
            self.probe.owner(&self.owner);
            if self.broken {
                self.probe.retired(&self.owner);
            }
        }
    }

    enum Step {
        Data {
            start: usize,
            length: usize,
            broken: bool,
        },
        Trailers(&'static str, &'static str),
        Fail,
    }

    struct Producer {
        owner: Cx,
        probe: Arc<Probe>,
        steps: RefCell<VecDeque<Step>>,
        hint: Option<u64>,
        wait_for_response: bool,
        park_at_eof: bool,
        _pin: PhantomPinned,
    }

    impl Producer {
        fn new(owner: &Cx, probe: &Arc<Probe>, steps: Vec<Step>) -> Self {
            Self {
                owner: owner.clone(),
                probe: Arc::clone(probe),
                steps: RefCell::new(steps.into()),
                hint: None,
                wait_for_response: false,
                park_at_eof: false,
                _pin: PhantomPinned,
            }
        }
    }

    impl Body for Producer {
        type Data = ProducerData;
        type Error = ProducerFailure;

        fn poll_frame(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.as_ref().get_ref();
            this.probe.owner(&this.owner);
            this.probe.polls.fetch_add(1, Ordering::SeqCst);
            if (this.wait_for_response && !this.probe.gate.source_released.load(Ordering::SeqCst))
                || (this.park_at_eof && this.steps.borrow().is_empty())
            {
                this.probe.gate.source_parked.store(true, Ordering::SeqCst);
                *this.probe.gate.source_wake.lock().unwrap() = Some(task.waker().clone());
                if this.park_at_eof || !this.probe.gate.source_released.load(Ordering::SeqCst) {
                    return Poll::Pending;
                }
            }
            let frame = match this.steps.borrow_mut().pop_front() {
                Some(Step::Data {
                    start,
                    length,
                    broken,
                }) => {
                    this.probe.frames.fetch_add(1, Ordering::SeqCst);
                    let bytes = Bytes::from(
                        (start..start + length)
                            .map(|offset| (offset % 251) as u8)
                            .collect::<Vec<_>>(),
                    );
                    let split = (length / 3 + 1).min(length);
                    Frame::data(ProducerData {
                        bytes: BytesCursor::new(bytes.slice(..split))
                            .chain(BytesCursor::new(bytes.slice(split..))),
                        owner: this.owner.clone(),
                        probe: Arc::clone(&this.probe),
                        broken,
                        _pin: PhantomPinned,
                    })
                }
                Some(Step::Trailers(name, value)) => {
                    let mut trailers = HeaderMap::new();
                    trailers.append(
                        HeaderName::from_static(name),
                        HeaderValue::from_static(value),
                    );
                    Frame::trailers(trailers)
                }
                Some(Step::Fail) => {
                    return Poll::Ready(Some(Err(ProducerFailure {
                        owner: this.owner.clone(),
                        probe: Arc::clone(&this.probe),
                    })));
                }
                None => {
                    this.probe.eof.fetch_add(1, Ordering::SeqCst);
                    return Poll::Ready(None);
                }
            };
            Poll::Ready(Some(Ok(frame)))
        }

        fn size_hint(&self) -> SizeHint {
            self.probe.owner(&self.owner);
            self.probe.hints.fetch_add(1, Ordering::SeqCst);
            self.hint
                .map_or_else(SizeHint::default, SizeHint::with_exact)
        }

        fn is_end_stream(&self) -> bool {
            self.hint == Some(0)
        }
    }

    impl Drop for Producer {
        fn drop(&mut self) {
            self.probe.retired(&self.owner);
            self.probe.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ReleasingSink {
        inner: OwnedClientSink,
        gate: Arc<OwnedClientUploadGate>,
    }

    impl asupersync::io::AsyncWrite for ReleasingSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            assert!(
                self.gate.source_parked.load(Ordering::SeqCst),
                "the source really parked before response DATA arrived"
            );
            self.gate.source_released.store(true, Ordering::SeqCst);
            if let Some(wake) = self.gate.source_wake.lock().unwrap().take() {
                wake.wake();
            }
            Pin::new(&mut self.inner).poll_write(task, bytes)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(task)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            panic!("borrowed destination must remain open");
        }
    }

    struct CompletionSink {
        bytes: Vec<u8>,
        probe: Arc<Probe>,
        polls_at_fin: Option<usize>,
        flush_turns: usize,
    }

    impl asupersync::io::AsyncWrite for CompletionSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.bytes.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            let polls = self.probe.polls.load(Ordering::SeqCst);
            if let Some(at_fin) = self.polls_at_fin {
                assert_eq!(
                    polls, at_fin,
                    "completed response never polls the stopped producer again"
                );
            } else {
                self.polls_at_fin = Some(polls);
            }
            self.flush_turns += 1;
            if self.flush_turns < 4 {
                task.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            panic!("borrowed destination must remain open");
        }
    }

    #[test]
    fn body_upload_and_download_progress_when_producer_waits_for_response() {
        let runtime = managed_runtime();
        let work: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let probe = Arc::new(Probe::patterned());
            let bytes = 800_000;
            assert!(bytes as u64 > connection_config().recv_window);
            let mut body = Producer::new(
                &cx,
                &probe,
                vec![
                    Step::Data {
                        start: 0,
                        length: bytes,
                        broken: false,
                    },
                    Step::Trailers("x-upload-complete", "yes"),
                ],
            );
            body.hint = Some(bytes as u64);
            body.wait_for_response = true;
            let mut sink = ReleasingSink {
                inner: OwnedClientSink {
                    patterned: true,
                    ..Default::default()
                },
                gate: Arc::clone(&probe.gate),
            };
            let (result, progress) = owned_client_exchange_using(
                &cx,
                OwnedClientReply::DuringSourceWait,
                bytes,
                900_000,
                Default::default(),
                Some(Arc::clone(&probe.gate)),
                |client, mut head, _| {
                    head.headers.clear();
                    client.execute_with_body_to(&cx, head, body, &mut sink)
                },
            )
            .await;
            let response = result.expect("both streaming halves finish through the native driver");
            assert_eq!(progress.upload_bytes, bytes);
            assert!(progress.request_finished);
            assert_eq!(
                progress.request_headers,
                [("content-length".to_owned(), bytes.to_string())]
            );
            assert_eq!(
                progress.request_trailers,
                [("x-upload-complete".to_owned(), "yes".to_owned())]
            );
            assert_eq!(response.body_bytes, 900_000);
            assert_eq!(sink.inner.received, 900_000);
            assert_eq!(probe.frames.load(Ordering::SeqCst), 1);
            assert_eq!(probe.eof.load(Ordering::SeqCst), 1);
            assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
        });
        runtime.block_on(runtime.handle().spawn(work));
        managed_assert_runtime_cleanup(&runtime);
    }

    #[test]
    fn reader_body_upload_works_without_content_length_or_collection() {
        let runtime = managed_runtime();
        let work: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let (result, progress) = owned_client_exchange_using(
                &cx,
                OwnedClientReply::AfterUpload,
                190_001,
                4096,
                Default::default(),
                None,
                |client, mut head, bytes| {
                    head.headers.clear();
                    client.execute_with_body(
                        &cx,
                        head,
                        ReaderBody::with_capacity(std::io::Cursor::new(bytes), 997),
                    )
                },
            )
            .await;
            assert_eq!(result.unwrap().body.len(), 4096);
            assert_eq!(progress.upload_bytes, 190_001);
            assert!(progress.request_finished);
            assert!(progress.request_headers.is_empty());
        });
        runtime.block_on(runtime.handle().spawn(work));
        managed_assert_runtime_cleanup(&runtime);
    }

    #[test]
    fn body_upload_rejects_invalid_frames_and_waits_for_actual_eof() {
        enum Expected {
            Length(u64, usize),
            Limit,
            Invalid(&'static str),
            Source,
            EmptySuccess,
        }
        let runtime = managed_runtime();
        let work: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let data = |length| Step::Data {
                start: 0,
                length,
                broken: false,
            };
            for (declared, hint, limit, steps, expected) in [
                (Some(5), None, 16, vec![data(3)], Expected::Length(5, 3)),
                (Some(3), None, 16, vec![data(4)], Expected::Length(3, 4)),
                (None, None, 3, vec![data(4)], Expected::Limit),
                (None, Some(0), 16, vec![data(1)], Expected::Length(0, 1)),
                (None, Some(0), 16, vec![], Expected::EmptySuccess),
                (
                    None,
                    None,
                    16,
                    vec![Step::Trailers("x-upload", "held-until-eof"), data(1)],
                    Expected::Invalid("request DATA follows trailers"),
                ),
                (
                    None,
                    None,
                    16,
                    vec![
                        Step::Trailers("x-upload", "first"),
                        Step::Trailers("x-upload", "second"),
                    ],
                    Expected::Invalid("multiple request trailer frames"),
                ),
                (
                    None,
                    None,
                    16,
                    vec![Step::Trailers("content-length", "0")],
                    Expected::Invalid("forbidden request trailer field"),
                ),
                (
                    None,
                    None,
                    16,
                    vec![Step::Trailers("x-upload", "must-not-escape"), Step::Fail],
                    Expected::Source,
                ),
                (
                    None,
                    None,
                    16,
                    vec![Step::Data {
                        start: 0,
                        length: 1,
                        broken: true,
                    }],
                    Expected::Invalid("request body buffer did not advance by the emitted length"),
                ),
            ] {
                let probe = Arc::new(Probe::patterned());
                let mut body = Producer::new(&cx, &probe, steps);
                body.hint = hint;
                let (result, progress) = owned_client_exchange_using(
                    &cx,
                    OwnedClientReply::AfterUpload,
                    1,
                    128,
                    NativeH3ClientConfig {
                        max_request_body_bytes: limit,
                        ..Default::default()
                    },
                    Some(Arc::clone(&probe.gate)),
                    |client, mut head, _| {
                        head.headers.clear();
                        if let Some(length) = declared {
                            head.headers
                                .push(("content-length".to_owned(), length.to_string()));
                        }
                        client.execute_with_body(&cx, head, body)
                    },
                )
                .await;
                match expected {
                    Expected::Length(expected, actual) => {
                        assert!(matches!(result,
                            Err(NativeH3ClientError::ContentLengthMismatch { expected: got, actual: bytes })
                            if got == expected && bytes == actual));
                        if actual > expected as usize {
                            assert_eq!(
                                progress.upload_bytes, 0,
                                "offending frame never reaches wire"
                            );
                        }
                    }
                    Expected::Limit => {
                        assert!(matches!(
                            result,
                            Err(NativeH3ClientError::LimitExceeded {
                                resource: "request body",
                                limit: 3,
                            })
                        ));
                        assert_eq!(progress.upload_bytes, 0);
                    }
                    Expected::Invalid(message) => {
                        assert!(
                            matches!(result, Err(NativeH3ClientError::InvalidMessage(got)) if got == message)
                        );
                        assert_eq!(progress.upload_bytes, 0);
                    }
                    Expected::Source => {
                        assert!(matches!(result, Err(NativeH3ClientError::Source(error))
                            if error.to_string() == "intentional incremental producer failure"));
                        assert_eq!(probe.error_formats.load(Ordering::SeqCst), 1);
                        assert_eq!(probe.error_drops.load(Ordering::SeqCst), 1);
                    }
                    Expected::EmptySuccess => {
                        assert_eq!(result.unwrap().body.len(), 128);
                        assert!(progress.request_finished);
                        assert_eq!(
                            probe.eof.load(Ordering::SeqCst),
                            1,
                            "an exact zero hint never substitutes for producer EOF"
                        );
                    }
                }
                assert!(
                    progress.request_trailers.is_empty(),
                    "unvalidated trailers never escape"
                );
                assert_eq!(probe.hints.load(Ordering::SeqCst), 1);
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            }
        });
        runtime.block_on(runtime.handle().spawn(work));
        managed_assert_runtime_cleanup(&runtime);
    }

    #[test]
    fn early_response_retires_a_parked_producer_before_pending_sink_flush() {
        let runtime = managed_runtime();
        let work: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let probe = Arc::new(Probe::patterned());
            let mut body = Producer::new(&cx, &probe, vec![]);
            body.park_at_eof = true;
            let mut sink = CompletionSink {
                bytes: Vec::new(),
                probe: Arc::clone(&probe),
                polls_at_fin: None,
                flush_turns: 0,
            };
            let (result, progress) = owned_client_exchange_using(
                &cx,
                OwnedClientReply::Early413,
                800_000,
                0,
                Default::default(),
                Some(Arc::clone(&probe.gate)),
                |client, head, _| client.execute_with_body_to(&cx, head, body, &mut sink),
            )
            .await;
            let response = result.expect("early rejection does not wait for producer EOF");
            assert_eq!(response.head.status, 413);
            assert_eq!(sink.bytes, b"upload rejected; response remains readable");
            assert!(probe.gate.source_parked.load(Ordering::SeqCst));
            assert_eq!(progress.upload_bytes, 0);
            assert!(!progress.request_finished);
            assert_eq!(probe.eof.load(Ordering::SeqCst), 0);
            assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
            assert_eq!(sink.flush_turns, 4);
        });
        runtime.block_on(runtime.handle().spawn(work));
        managed_assert_runtime_cleanup(&runtime);
    }

    #[test]
    fn producer_wait_is_bounded_by_deadline_and_explicit_cancellation() {
        let runtime = managed_runtime();
        let parent: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            for abort in [false, true] {
                let probe = Arc::new(Probe::patterned());
                let child_probe = Arc::clone(&probe);
                let mut child = cx
                    .spawn(move |child_cx| {
                        let future: Pin<
                            Box<
                                dyn Future<
                                        Output = Result<
                                            NativeH3ClientResponse,
                                            NativeH3ClientError,
                                        >,
                                    > + Send,
                            >,
                        > = Box::pin(async move {
                            let mut body = Producer::new(&child_cx, &child_probe, vec![]);
                            // Both completion hints claim empty, but real EOF
                            // parks: neither hint may prematurely queue FIN.
                            body.hint = Some(0);
                            body.park_at_eof = true;
                            let (result, progress) = owned_client_exchange_using(
                                &child_cx,
                                OwnedClientReply::AfterUpload,
                                0,
                                0,
                                NativeH3ClientConfig {
                                    timeout: if abort {
                                        IO_TIMEOUT
                                    } else {
                                        Duration::from_millis(750)
                                    },
                                    ..Default::default()
                                },
                                Some(Arc::clone(&child_probe.gate)),
                                |client, head, _| client.execute_with_body(&child_cx, head, body),
                            )
                            .await;
                            assert!(!progress.request_finished);
                            result
                        });
                        future
                    })
                    .unwrap();
                let started = Instant::now();
                while !probe.gate.source_parked.load(Ordering::SeqCst) {
                    assert!(
                        started.elapsed() < IO_TIMEOUT,
                        "producer must actually park"
                    );
                    assert!(!child.is_finished());
                    asupersync::runtime::yield_now().await;
                }
                assert!(!child.is_finished());
                if abort {
                    child.abort();
                }
                let result = asupersync::time::timeout(cx.now(), IO_TIMEOUT, child.join(&cx))
                    .await
                    .expect("parked producer must wake for deadline or cancellation")
                    .expect("typed cancellation acknowledgment survives child join");
                if abort {
                    assert!(matches!(result, Err(NativeH3ClientError::Cancelled)));
                } else {
                    assert!(matches!(result, Err(NativeH3ClientError::TimedOut)));
                }
                assert_eq!(probe.eof.load(Ordering::SeqCst), 0);
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
            }
        });
        runtime.block_on(runtime.handle().spawn(parent));
        managed_assert_runtime_cleanup(&runtime);
    }

    #[test]
    fn unpolled_and_parked_body_futures_retire_socket_before_source_drop() {
        let runtime = managed_runtime();
        let work: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
            let cx = Cx::current().unwrap();
            let mut foreign = cx.spawn(|foreign_cx| async move { foreign_cx }).unwrap();
            let foreign = foreign.join(&cx).await.unwrap();
            assert_ne!(foreign.task_id(), cx.task_id());
            for poll_first in [false, true] {
                let (client, server) =
                    live_pair_with_client_session(&cx, H3_ALPN, H3_ALPN, false).await;
                let (connection, session) = client.unwrap();
                assert!(session.is_none());
                let server = server.unwrap();
                let probe = Arc::new(Probe::patterned());
                let local = connection.local_addr();
                *probe.gate.client_addr.lock().unwrap() = Some(local);
                let client = NativeH3Client::new(connection, Default::default()).unwrap();
                let mut body = Producer::new(&cx, &probe, vec![]);
                body.park_at_eof = true;
                let head = H3RequestHead::new(
                    H3PseudoHeaders {
                        method: Some("POST".to_owned()),
                        scheme: Some("https".to_owned()),
                        authority: Some("localhost".to_owned()),
                        path: Some("/drop-body".to_owned()),
                        ..Default::default()
                    },
                    Vec::new(),
                )
                .unwrap();
                let mut future = Box::pin(client.execute_with_body(&cx, head, body));
                if poll_first {
                    let mut turns = 0;
                    std::future::poll_fn(|task| {
                        turns += 1;
                        assert!(turns < 512);
                        assert!(future.as_mut().poll(task).is_pending());
                        if probe.gate.source_parked.load(Ordering::SeqCst) {
                            Poll::Ready(())
                        } else {
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                }
                std::net::UdpSocket::bind(local).expect_err("future still owns actual UDP socket");
                {
                    let _foreign_drop_context = Cx::set_current(Some(foreign.clone()));
                    drop(future);
                    let restored = Cx::current().expect("foreign dropping context is restored");
                    assert_eq!(restored.task_id(), foreign.task_id());
                    assert_eq!(restored.region_id(), foreign.region_id());
                }
                assert_eq!(probe.drops.load(Ordering::SeqCst), 1);
                assert_eq!(probe.hints.load(Ordering::SeqCst), usize::from(poll_first));
                assert_eq!(probe.polls.load(Ordering::SeqCst) > 0, poll_first);
                drop(bind_released(local).unwrap());
                drop(server);
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            }
        });
        runtime.block_on(runtime.handle().spawn(work));
        managed_assert_runtime_cleanup(&runtime);
    }
}
