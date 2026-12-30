//! Native Router HTTP/3 request streaming over authenticated loopback UDP.
//!
//! TLS identities are loaded from the existing shared ATP test fixture.

#![cfg(all(feature = "http3", feature = "tls", not(target_arch = "wasm32")))]
#![allow(missing_docs)]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use std::future::Future;
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use asupersync::bytes::Bytes;
use asupersync::cx::Cx;
use asupersync::http::h3_native::{H3PseudoHeaders, H3RequestHead, H3ResponseHead, H3Settings};
use asupersync::http::h3_quic::{NativeH3Event, NativeH3Session};
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config, server_config,
};
use asupersync::net::quic_native::{
    NativeQuicConnectionConfig, NativeQuicUdpConnection, QuicConnection, QuicUdpEndpoint,
    QuicUdpEndpointConfig,
};
use asupersync::web::{
    AsyncCxFnHandler1, FnHandler, NativeH3Listener, NativeH3ListenerConfig, Response, Router,
    StatusCode, post,
};
use futures_lite::future::zip;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

const H3_ALPN: &[u8] = b"h3";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/atp_native_auth_identities.json")).unwrap()
}

fn certificate(name: &str) -> CertificateDer<'static> {
    let fixtures = fixtures();
    let pem = if name == "ca" {
        fixtures["ca"].as_str().unwrap()
    } else {
        fixtures["identities"][name]["certificate"]
            .as_str()
            .unwrap()
    };
    CertificateDer::pem_reader_iter(&mut BufReader::new(pem.as_bytes()))
        .next()
        .expect("shared test certificate")
        .expect("valid shared certificate PEM")
}

fn leaf_key() -> PrivateKeyDer<'static> {
    let fixtures = fixtures();
    let pem = fixtures["identities"]["server"]["key"].as_str().unwrap();
    PrivateKeyDer::pem_reader_iter(&mut BufReader::new(pem.as_bytes()))
        .next()
        .expect("shared server key")
        .expect("valid shared server key PEM")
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

mod native_h3_listener_live {
    use super::*;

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
        connect_with_settings(cx, server_addr, peer, config, H3Settings::default()).await
    }

    async fn connect_with_settings(
        cx: &Cx,
        server_addr: std::net::SocketAddr,
        peer: u8,
        config: NativeQuicConnectionConfig,
        expected_settings: H3Settings,
    ) -> (NativeQuicUdpConnection, NativeH3Session) {
        connect_with_h3_profile(
            cx,
            server_addr,
            peer,
            config,
            expected_settings,
            asupersync::http::h3_native::H3ConnectionConfig::default(),
            H3Settings::default(),
        )
        .await
    }

    async fn connect_transport(
        cx: &Cx,
        server_addr: std::net::SocketAddr,
        peer: u8,
        config: NativeQuicConnectionConfig,
        parameters: Vec<u8>,
    ) -> NativeQuicUdpConnection {
        let socket = QuicUdpEndpoint::bind(
            cx,
            "127.0.0.1:0".parse().unwrap(),
            QuicUdpEndpointConfig::default(),
        )
        .await
        .unwrap();
        let owner = NativeQuicUdpConnection::connect(
            cx,
            socket,
            server_addr,
            QuicHandshakeDriver::client(
                client_config(vec![certificate("ca")], vec![H3_ALPN.to_vec()]).unwrap(),
                ServerName::try_from("localhost").unwrap(),
                parameters,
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
        owner
    }

    async fn connect_with_h3_profile(
        cx: &Cx,
        server_addr: std::net::SocketAddr,
        peer: u8,
        config: NativeQuicConnectionConfig,
        expected_settings: H3Settings,
        session_config: asupersync::http::h3_native::H3ConnectionConfig,
        local_settings: H3Settings,
    ) -> (NativeQuicUdpConnection, NativeH3Session) {
        let mut owner =
            connect_transport(cx, server_addr, peer, config, transport_parameters(config)).await;
        let mut session = NativeH3Session::with_config(session_config);
        session
            .initialize(cx, owner.connection_mut(), local_settings)
            .unwrap();
        owner.flush(cx).await.unwrap();
        loop {
            owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
            let events = drain_h3_events(cx, &mut session, owner.connection_mut());
            if !events.is_empty() {
                assert_eq!(events, vec![NativeH3Event::Settings(expected_settings)]);
                break;
            }
        }
        (owner, session)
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
        let mut goaway_seen = false;
        loop {
            // GOAWAY closes admission, not the transport. A late answer to
            // STOP_SENDING can still elicit ACK/credit traffic after GOAWAY.
            // Keep driving this authenticated peer until the listener's final
            // CONNECTION_CLOSE proves its normal acknowledgement drain ended.
            owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
            if owner.connection().close_was_peer_initiated() {
                assert!(goaway_seen, "authenticated close must follow GOAWAY");
                assert_eq!(owner.connection().inner().transport().close_code(), Some(0));
                return;
            }
            for event in drain_h3_events(cx, session, owner.connection_mut()) {
                match event {
                    NativeH3Event::Goaway(id) => {
                        assert_eq!(id, expected_goaway);
                        assert!(!goaway_seen);
                        goaway_seen = true;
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
        }
    }

    struct ProducerRetired(Arc<AtomicUsize>);

    impl Drop for ProducerRetired {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    mod streaming_request {
        use super::*;
        use std::pin::Pin;
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;

        use asupersync::bytes::Buf;
        use asupersync::http::body::{Body, Frame};
        use asupersync::http::h1::stream::IncomingBodyError;
        use asupersync::http::h3_native::{H3Frame, qpack_encode_request_field_section};
        use asupersync::net::quic_native::StreamId;
        use asupersync::record::{ObligationAbortReason, ObligationKind};
        use asupersync::runtime::{Runtime, RuntimeHandle};
        use asupersync::trace::{TraceData, TraceEvent, TraceEventKind};
        use asupersync::types::ObligationId;
        use asupersync::web::{RequestBodyPolicy, StreamingRawBody};

        fn run(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
            run_with_state(workers, workers > 1, future);
        }

        fn run_with_state(
            workers: usize,
            sharded: bool,
            future: impl Future<Output = ()> + Send + 'static,
        ) {
            let builder = if workers == 1 {
                asupersync::runtime::RuntimeBuilder::current_thread()
            } else {
                asupersync::runtime::RuntimeBuilder::multi_thread().worker_threads(workers)
            };
            let runtime = builder
                .with_sharded_state(sharded)
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .build()
                .unwrap();
            let parent: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                let cx = Cx::current().unwrap();
                asupersync::time::timeout(cx.now(), Duration::from_secs(30), future)
                    .await
                    .expect("native streaming listener workflow watchdog");
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            });
            runtime.block_on(runtime.handle().spawn(parent));
            managed_assert_runtime_cleanup(&runtime);
            assert_eq!(runtime.draining_region_count(), 0);
        }

        fn body_events<'a>(trace: &'a [TraceEvent], request: &Cx) -> Vec<(usize, &'a TraceEvent)> {
            trace
                .iter()
                .enumerate()
                .filter(|(_, event)| {
                    matches!(event.data,
                        TraceData::Obligation { task, region, kind: ObligationKind::IoOp, .. }
                        if task == request.task_id() && region == request.region_id()
                    )
                })
                .collect()
        }

        fn body_credit_id(events: &[(usize, &TraceEvent)]) -> ObligationId {
            let (_, first) = events.first().expect("checked body reserved one credit");
            assert_eq!(first.kind, TraceEventKind::ObligationReserve);
            let TraceData::Obligation { obligation, .. } = first.data else {
                unreachable!("body event filter retains obligations");
            };
            obligation
        }

        async fn pending_body_credit(request: &Cx) -> ObligationId {
            let runtime = Runtime::current_handle().unwrap();
            loop {
                let trace = runtime.trace_snapshot().expect("native runtime trace");
                let events = body_events(&trace, request);
                if !events.is_empty() {
                    assert_eq!(events.len(), 1, "the parked body has one unsettled credit");
                    let credit = body_credit_id(&events);
                    let holder = runtime
                        .task_inspector(Default::default())
                        .unwrap()
                        .inspect_task(request.task_id())
                        .expect("the actual body holder remains live");
                    assert!(!holder.is_terminal());
                    assert_eq!(holder.region_id, request.region_id());
                    assert!(holder.obligations.contains(&credit));
                    return credit;
                }
                // Admission is checked synchronously; its registry projection
                // follows through the owner mailbox. Wait for that event.
                asupersync::runtime::yield_now().await;
            }
        }

        fn assert_body_settlement(
            trace: &[TraceEvent],
            request: &Cx,
            credit: ObligationId,
            aborted: Option<ObligationAbortReason>,
        ) -> usize {
            let events = body_events(trace, request);
            assert_eq!(
                events.len(),
                2,
                "one body reserve and one terminal settlement"
            );
            assert_eq!(body_credit_id(&events), credit);
            assert_eq!(
                events[1].1.kind,
                if aborted.is_some() {
                    TraceEventKind::ObligationAbort
                } else {
                    TraceEventKind::ObligationCommit
                }
            );
            assert!(matches!(events[1].1.data,
                TraceData::Obligation { obligation, abort_reason, .. }
                if obligation == credit && abort_reason == aborted
            ));
            events[1].0
        }

        async fn settled_body_credit_while_live(
            request: &Cx,
            aborted: Option<ObligationAbortReason>,
        ) -> ObligationId {
            let runtime = Runtime::current_handle().unwrap();
            loop {
                let trace = runtime.trace_snapshot().expect("native runtime trace");
                let events = body_events(&trace, request);
                if events.len() >= 2 {
                    let credit = body_credit_id(&events);
                    assert_body_settlement(&trace, request, credit, aborted);
                    let holder = runtime
                        .task_inspector(Default::default())
                        .unwrap()
                        .inspect_task(request.task_id())
                        .expect("the handler gate retains the original body holder");
                    assert!(!holder.is_terminal());
                    assert!(!holder.obligations.contains(&credit));
                    return credit;
                }
                asupersync::runtime::yield_now().await;
            }
        }

        fn assert_body_holder_retired(
            request: &Cx,
            credit: ObligationId,
            aborted: Option<ObligationAbortReason>,
        ) {
            let runtime = Runtime::current_handle().unwrap();
            let trace = runtime.trace_snapshot().expect("native runtime trace");
            let settled = assert_body_settlement(&trace, request, credit, aborted);
            let retired = trace
                .iter()
                .position(|event| {
                    event.kind == TraceEventKind::Complete
                        && matches!(event.data, TraceData::Task { task, .. }
                            if task == request.task_id())
                })
                .expect("the actual request holder retired");
            assert!(
                settled < retired,
                "body credit must settle before holder retirement"
            );
        }

        fn request_ownership_counts(runtime: &RuntimeHandle) -> (usize, usize) {
            let trace = runtime.trace_snapshot().expect("native runtime trace");
            let regions = trace
                .iter()
                .filter(|event| event.kind == TraceEventKind::RegionCreated)
                .count();
            let credits = trace
                .iter()
                .filter(|event| {
                    event.kind == TraceEventKind::ObligationReserve
                        && matches!(
                            event.data,
                            TraceData::Obligation {
                                kind: ObligationKind::IoOp,
                                ..
                            }
                        )
                })
                .count();
            (regions, credits)
        }

        fn config(queue_bytes: usize) -> NativeH3ListenerConfig {
            let mut config = NativeH3ListenerConfig::default();
            config.endpoint.max_connections = 1;
            config.endpoint.packet_batch_size = 1;
            config.endpoint.connection_config = connection_config();
            config.streaming_request_body_buffer_bytes = NonZeroUsize::new(queue_bytes);
            assert!(config.streaming_request_body_buffer_bytes.is_some());
            config
        }

        async fn bind(cx: &Cx, router: Router, config: NativeH3ListenerConfig) -> NativeH3Listener {
            let transport = config.endpoint.connection_config;
            NativeH3Listener::bind(
                cx,
                "127.0.0.1:0".parse().unwrap(),
                router.without_default_trace(),
                server_config(
                    vec![certificate("server")],
                    leaf_key(),
                    vec![H3_ALPN.to_vec()],
                )
                .unwrap(),
                transport_parameters(transport),
                config,
            )
            .await
            .unwrap()
        }

        async fn open_upload(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            path: &str,
            content_length: Option<usize>,
        ) -> StreamId {
            let head = H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("POST".to_owned()),
                    scheme: Some("https".to_owned()),
                    authority: Some("localhost".to_owned()),
                    path: Some(path.to_owned()),
                    ..H3PseudoHeaders::default()
                },
                content_length
                    .map(|bytes| vec![("content-length".to_owned(), bytes.to_string())])
                    .unwrap_or_default(),
            )
            .unwrap();
            let stream = owner.connection_mut().open_bidi_stream(cx).unwrap();
            let mut wire = Vec::new();
            H3Frame::Headers(qpack_encode_request_field_section(&head).unwrap())
                .encode(&mut wire)
                .unwrap();
            owner
                .connection_mut()
                .write_stream(cx, stream, Bytes::from(wire), false)
                .unwrap();
            owner.flush(cx).await.unwrap();
            stream
        }

        fn data_wire(bytes: &[u8]) -> Vec<u8> {
            let mut wire = Vec::new();
            H3Frame::Data(bytes.to_vec()).encode(&mut wire).unwrap();
            wire
        }

        async fn write_data(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            stream: StreamId,
            bytes: &[u8],
            fin: bool,
        ) {
            owner
                .connection_mut()
                .write_stream(cx, stream, Bytes::from(data_wire(bytes)), fin)
                .unwrap();
            owner.flush(cx).await.unwrap();
        }

        async fn response(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            path: &str,
            expected_head: &H3ResponseHead,
            expected_body: &[u8],
        ) {
            // These tests own the request wire so they can leave uploads open.
            // Keep subsequent stream allocation on that same public QUIC path;
            // NativeH3Session::send_request owns a separate sequential allocator.
            let stream = open_upload(cx, owner, path, None).await;
            owner
                .connection_mut()
                .write_stream(cx, stream, Bytes::new(), true)
                .unwrap();
            owner.flush(cx).await.unwrap();
            receive_response(cx, owner, session, stream, expected_head, expected_body).await;
        }

        fn write_capacity(cx: &Cx, owner: &mut NativeQuicUdpConnection, stream: StreamId) -> usize {
            let mut task_cx = Context::from_waker(Waker::noop());
            match owner
                .connection_mut()
                .poll_stream_write_ready(cx, stream, 1, &mut task_cx)
            {
                Poll::Ready(Ok(capacity)) => usize::try_from(capacity).unwrap(),
                Poll::Ready(Err(error)) => panic!("live upload write credit: {error}"),
                Poll::Pending => 0,
            }
        }

        async fn receive_cancelled(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            expected_stream: StreamId,
            expected_error_code: u64,
        ) {
            loop {
                owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
                let mut reset_seen = false;
                for event in drain_h3_events(cx, session, owner.connection_mut()) {
                    match event {
                        NativeH3Event::StreamReset {
                            stream_id,
                            error_code,
                            ..
                        } => {
                            assert_eq!(stream_id, expected_stream);
                            assert_eq!(error_code, expected_error_code);
                            assert!(!reset_seen);
                            reset_seen = true;
                        }
                        other => panic!("malformed upload must reset only its stream: {other:?}"),
                    }
                }
                if reset_seen {
                    return;
                }
            }
        }

        async fn wait_region_closed(cx: &Cx) {
            let region = cx.region_id();
            std::future::poll_fn(|task_cx| {
                let closed = asupersync::runtime::Runtime::current_handle()
                    .unwrap()
                    .diagnostics()
                    .unwrap()
                    .explain_region_open(region)
                    .region_state
                    .is_none();
                if closed {
                    Poll::Ready(())
                } else {
                    task_cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
        }

        fn incremental_head(path: &str, size: Option<usize>, large_head: bool) -> H3RequestHead {
            let mut headers = size
                .map(|size| vec![("content-length".to_owned(), size.to_string())])
                .unwrap_or_default();
            if large_head {
                headers.push(("x-upload-metadata".to_owned(), "h".repeat(1024)));
            }
            H3RequestHead::new(
                H3PseudoHeaders {
                    method: Some("POST".to_owned()),
                    scheme: Some("https".to_owned()),
                    authority: Some("localhost".to_owned()),
                    path: Some(path.to_owned()),
                    ..H3PseudoHeaders::default()
                },
                headers,
            )
            .unwrap()
        }

        async fn flush_incremental_request(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            writer: &mut asupersync::http::h3::NativeH3RequestWriter,
            received: &mut Vec<NativeH3Event>,
        ) -> (asupersync::http::h3::NativeH3RequestWriteEvent, usize) {
            let mut pending = 0;
            loop {
                let result = writer.poll_flush(
                    cx,
                    owner.connection_mut(),
                    &mut Context::from_waker(Waker::noop()),
                );
                owner.flush(cx).await.unwrap();
                received.extend(drain_h3_events(cx, session, owner.connection_mut()));
                match result {
                    Poll::Ready(Ok(Some(event))) => return (event, pending),
                    Poll::Pending => {
                        pending += 1;
                        owner
                            .drive_io_once(cx, Duration::from_millis(20))
                            .await
                            .unwrap();
                        received.extend(drain_h3_events(cx, session, owner.connection_mut()));
                    }
                    other @ Poll::Ready(_) => {
                        panic!("incremental request must progress: {other:?}")
                    }
                }
            }
        }

        async fn finish_incremental_response(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            stream: StreamId,
            mut events: Vec<NativeH3Event>,
            expected: &[u8],
        ) {
            let mut head_seen = false;
            let mut body = Vec::new();
            loop {
                for event in events.drain(..) {
                    match event {
                        NativeH3Event::ResponseHeaders { stream_id, head } => {
                            assert_eq!(stream_id, stream);
                            assert_eq!(head.status, 200);
                            assert!(!head_seen);
                            head_seen = true;
                        }
                        NativeH3Event::Data { stream_id, bytes } => {
                            assert_eq!(stream_id, stream);
                            assert!(head_seen);
                            body.extend_from_slice(&bytes);
                            assert!(body.len() <= expected.len());
                        }
                        NativeH3Event::Finished { stream_id } => {
                            assert_eq!(stream_id, stream);
                            assert!(head_seen);
                            assert_eq!(body, expected);
                            return;
                        }
                        other => panic!("unexpected incremental response: {other:?}"),
                    }
                }
                owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
                events.extend(drain_h3_events(cx, session, owner.connection_mut()));
            }
        }

        #[test]
        fn authenticated_incremental_request_crosses_both_windows_with_exact_body_and_fin() {
            use asupersync::http::h3::NativeH3RequestWriteEvent;

            for workers in [1, 2] {
                for trailers in [false, true] {
                    run(workers, async move {
                        const WINDOW: u64 = 256;
                        const QUEUE_BYTES: usize = 64;
                        let cx = Cx::current().unwrap();
                        let expected: Vec<u8> = (0_u8..=255).cycle().take(16_384).collect();
                        let handler_expected = expected.clone();
                        let router = Router::new().route(
                            "/incremental",
                            post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                                move |_request_cx: Cx, mut body: StreamingRawBody| {
                                    let expected = handler_expected.clone();
                                    async move {
                                        let mut received = Vec::new();
                                        let mut trailers_seen = false;
                                        while let Some(frame) = std::future::poll_fn(|task_cx| {
                                            Pin::new(&mut body).poll_frame(task_cx)
                                        })
                                        .await
                                        {
                                            match frame.unwrap() {
                                                Frame::Data(bytes) => {
                                                    assert!(!trailers_seen);
                                                    received.extend_from_slice(bytes.chunk());
                                                }
                                                Frame::Trailers(fields) => {
                                                    assert!(trailers && !trailers_seen);
                                                    assert_trailer_fields(
                                                        &fields,
                                                        &[(
                                                            "x-upload-complete".to_owned(),
                                                            "yes".to_owned(),
                                                        )],
                                                    );
                                                    trailers_seen = true;
                                                }
                                            }
                                        }
                                        assert_eq!(trailers_seen, trailers);
                                        assert_eq!(received, expected);
                                        assert!(body.queued_bytes_peak() <= QUEUE_BYTES);
                                        Response::new(StatusCode::OK, "upload complete")
                                    }
                                },
                            )),
                        );
                        let mut listener_config = config(QUEUE_BYTES);
                        listener_config.endpoint.connection_config.recv_window = WINDOW;
                        listener_config
                            .endpoint
                            .connection_config
                            .connection_recv_limit = 512;
                        listener_config.receive_window_bytes = WINDOW;
                        let listener = bind(&cx, router, listener_config).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut owner, mut session) = connect(&cx, address, 102).await;
                            assert_eq!(
                                owner
                                    .connection()
                                    .inner()
                                    .streams()
                                    .initial_send_windows()
                                    .local_bidi,
                                WINDOW
                            );
                            assert!(
                                owner
                                    .connection()
                                    .inner()
                                    .streams()
                                    .connection_send_remaining()
                                    <= 512
                            );
                            let mut writer = session
                                .start_request_writer(
                                    &cx,
                                    owner.connection_mut(),
                                    &incremental_head("/incremental", Some(expected.len()), true),
                                    false,
                                )
                                .unwrap();
                            let stream = writer.stream_id();
                            let mut events = Vec::new();
                            let (event, header_pending) = flush_incremental_request(
                                &cx,
                                &mut owner,
                                &mut session,
                                &mut writer,
                                &mut events,
                            )
                            .await;
                            assert_eq!(
                                event,
                                NativeH3RequestWriteEvent::Headers { end_stream: false }
                            );
                            assert!(
                                header_pending > 0,
                                "HEADERS exceed the negotiated stream window"
                            );
                            writer
                                .queue_data(Bytes::copy_from_slice(&expected))
                                .unwrap();
                            let (event, body_pending) = flush_incremental_request(
                                &cx,
                                &mut owner,
                                &mut session,
                                &mut writer,
                                &mut events,
                            )
                            .await;
                            assert_eq!(
                                event,
                                NativeH3RequestWriteEvent::Data {
                                    payload_bytes: expected.len()
                                }
                            );
                            assert!(
                                body_pending > 1,
                                "one DATA frame exceeds both negotiated windows"
                            );
                            assert!(!writer.is_finished());
                            let terminal = if trailers {
                                writer
                                    .queue_trailers(&[(
                                        "x-upload-complete".to_owned(),
                                        "yes".to_owned(),
                                    )])
                                    .unwrap();
                                NativeH3RequestWriteEvent::Trailers
                            } else {
                                writer.finish().unwrap();
                                NativeH3RequestWriteEvent::Finished
                            };
                            assert_eq!(
                                flush_incremental_request(
                                    &cx,
                                    &mut owner,
                                    &mut session,
                                    &mut writer,
                                    &mut events,
                                )
                                .await
                                .0,
                                terminal
                            );
                            assert!(writer.is_finished());
                            drop(writer);
                            finish_incremental_response(
                                &cx,
                                &mut owner,
                                &mut session,
                                stream,
                                events,
                                b"upload complete",
                            )
                            .await;
                            shutdown_tx.send(&cx, ()).unwrap();
                            acknowledge_shutdown_goaway(
                                &cx,
                                &mut owner,
                                &mut session,
                                stream.0 + 4,
                                None,
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        let report = report.unwrap();
                        assert_eq!(report.completed_requests, 1);
                        assert_eq!(report.cancelled_requests, 0);
                        assert_eq!(report.failed_connections, 0);
                        assert_eq!(report.failed_request_cleanups, 0);
                        assert!(!report.drain_timed_out);
                    });
                }
            }
        }

        #[test]
        fn authenticated_incremental_request_drop_at_flow_pending_cancels_and_reuses_connection() {
            for workers in [1, 2] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked = Arc::new(Mutex::new(Some(parked_tx)));
                    let retired = Arc::new(AtomicUsize::new(0));
                    let handler_retired = Arc::clone(&retired);
                    let router = Router::new()
                        .route(
                            "/abandon-incremental",
                            post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                                move |request_cx: Cx, body: StreamingRawBody| {
                                    let mut parked = parked.lock().unwrap().take();
                                    let retired = Arc::clone(&handler_retired);
                                    async move {
                                        let mut cancelled = std::pin::pin!(request_cx.cancelled());
                                        std::future::poll_fn(|task_cx| {
                                            let poll = cancelled.as_mut().poll(task_cx);
                                            if poll.is_pending()
                                                && let Some(signal) = parked.take()
                                            {
                                                signal
                                                    .send(&request_cx, request_cx.clone())
                                                    .unwrap();
                                            }
                                            poll
                                        })
                                        .await;
                                        assert!(request_cx.checkpoint().is_err());
                                        drop(body);
                                        retired.fetch_add(1, Ordering::SeqCst);
                                        Response::new(
                                            StatusCode::OK,
                                            "cancelled upload cannot succeed",
                                        )
                                    }
                                },
                            )),
                        )
                        .route(
                            "/healthy-incremental",
                            post(FnHandler::new(|| {
                                Response::new(StatusCode::OK, "connection survived")
                            })),
                        );
                    let mut listener_config = config(32);
                    listener_config.endpoint.connection_config.recv_window = 256;
                    listener_config.receive_window_bytes = 256;
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 103).await;
                        let mut writer = session
                            .start_request_writer(
                                &cx,
                                owner.connection_mut(),
                                &incremental_head("/abandon-incremental", None, false),
                                false,
                            )
                            .unwrap();
                        let stream = writer.stream_id();
                        let mut events = Vec::new();
                        flush_incremental_request(
                            &cx,
                            &mut owner,
                            &mut session,
                            &mut writer,
                            &mut events,
                        )
                        .await;
                        assert!(events.is_empty());
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        writer.queue_data(Bytes::from(vec![0x5a; 8192])).unwrap();
                        let mut polls = 0;
                        loop {
                            assert!(
                                writer
                                    .poll_flush(
                                        &cx,
                                        owner.connection_mut(),
                                        &mut Context::from_waker(Waker::noop()),
                                    )
                                    .is_pending()
                            );
                            owner.flush(&cx).await.unwrap();
                            owner
                                .drive_io_once(&cx, Duration::from_millis(20))
                                .await
                                .unwrap();
                            assert!(
                                drain_h3_events(&cx, &mut session, owner.connection_mut())
                                    .is_empty()
                            );
                            polls += 1;
                            assert!(
                                polls < 64,
                                "the unread bounded body must apply backpressure"
                            );
                            if !owner.connection().has_pending_stream_frames(stream)
                                && owner
                                    .connection()
                                    .inner()
                                    .stream_send_credit_remaining(stream)
                                    == 0
                            {
                                break;
                            }
                        }
                        assert!(writer.has_pending_write() && !writer.is_finished());
                        assert!(
                            writer
                                .poll_flush(
                                    &cx,
                                    owner.connection_mut(),
                                    &mut Context::from_waker(Waker::noop()),
                                )
                                .is_pending(),
                            "the empty packet queue must still wait for peer credit"
                        );
                        assert_eq!(retired.load(Ordering::SeqCst), 0);
                        drop(writer);
                        assert!(
                            drain_h3_events(&cx, &mut session, owner.connection_mut()).is_empty()
                        );
                        owner.flush(&cx).await.unwrap();
                        // Continue the authenticated driver until the peer's
                        // cancellation edge is observed, then prove its owner drained.
                        receive_cancelled(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream,
                            asupersync::http::h3::H3_REQUEST_CANCELLED,
                        )
                        .await;
                        wait_region_closed(&request_cx).await;
                        assert_eq!(retired.load(Ordering::SeqCst), 1);
                        let mut healthy = session
                            .start_request_writer(
                                &cx,
                                owner.connection_mut(),
                                &incremental_head("/healthy-incremental", Some(0), false),
                                true,
                            )
                            .unwrap();
                        let healthy_stream = healthy.stream_id();
                        assert_eq!(healthy_stream.0, stream.0 + 4);
                        flush_incremental_request(
                            &cx,
                            &mut owner,
                            &mut session,
                            &mut healthy,
                            &mut events,
                        )
                        .await;
                        assert!(healthy.is_finished());
                        drop(healthy);
                        finish_incremental_response(
                            &cx,
                            &mut owner,
                            &mut session,
                            healthy_stream,
                            events,
                            b"connection survived",
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(
                            &cx,
                            &mut owner,
                            &mut session,
                            healthy_stream.0 + 4,
                            None,
                        )
                        .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 1);
                    assert_eq!(report.failed_connections, 0);
                    assert_eq!(report.failed_request_cleanups, 0);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        async fn send_control_keepalive(cx: &Cx, owner: &mut NativeQuicUdpConnection) {
            // The existing client initializer opens its control stream first
            // (client unidirectional stream 2). An ignored GREASE frame keeps
            // authenticated QUIC traffic flowing without opening a request.
            // This is a legal H3 control frame, not a second SETTINGS frame.
            owner
                .connection_mut()
                .write_stream(cx, StreamId(2), Bytes::from_static(&[0x21, 0]), false)
                .unwrap();
            owner.flush(cx).await.unwrap();
        }

        async fn keep_control_only_connection_open(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            duration: Duration,
        ) {
            let until = cx.now() + duration;
            while cx.now() < until {
                send_control_keepalive(cx, owner).await;
                owner
                    .drive_io_once(cx, Duration::from_millis(20))
                    .await
                    .unwrap();
                assert!(
                    !owner.connection().close_was_peer_initiated(),
                    "active request ownership must suspend application idle retirement"
                );
                assert!(
                    drain_h3_events(cx, session, owner.connection_mut()).is_empty(),
                    "control traffic must not cause a request response or idle GOAWAY"
                );
            }
        }

        async fn receive_application_idle_close(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            session: &mut NativeH3Session,
            expected_goaway: u64,
        ) -> usize {
            let mut goaway = false;
            let mut control_writes = 0;
            loop {
                if !goaway {
                    send_control_keepalive(cx, owner).await;
                    control_writes += 1;
                }
                owner
                    .drive_io_once(cx, Duration::from_millis(20))
                    .await
                    .unwrap();
                if owner.connection().close_was_peer_initiated() {
                    assert!(
                        goaway,
                        "cooperative idle retirement must deliver GOAWAY first"
                    );
                    assert_eq!(
                        owner.connection().inner().transport().close_code(),
                        Some(0x100),
                        "application idleness closes this peer with H3_NO_ERROR"
                    );
                    return control_writes;
                }
                for event in drain_h3_events(cx, session, owner.connection_mut()) {
                    match event {
                        NativeH3Event::Goaway(id) => {
                            assert_eq!(id, expected_goaway);
                            assert!(!goaway, "idle expiry is recorded once");
                            goaway = true;
                        }
                        other => panic!("unexpected idle retirement event: {other:?}"),
                    }
                }
                owner.flush(cx).await.unwrap();
            }
        }

        #[test]
        fn authenticated_listener_application_idle_timeout_ignores_control_traffic_and_is_opt_in() {
            const IDLE: Duration = Duration::from_millis(200);
            for workers in [1, 2] {
                for enabled in [false, true] {
                    run(workers, async move {
                        let cx = Cx::current().unwrap();
                        let mut listener_config = config(8);
                        assert!(listener_config.application_idle_timeout.is_none());
                        if enabled {
                            listener_config.application_idle_timeout = Some(IDLE);
                        }
                        listener_config.request_drain_timeout = Duration::from_secs(1);
                        let listener = bind(&cx, Router::new(), listener_config).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut owner, mut session) = connect(&cx, address, 90).await;
                            // Receiving SETTINGS above witnesses initialized
                            // H3 ownership before testing its idle lifetime.
                            if enabled {
                                let writes = receive_application_idle_close(
                                    &cx,
                                    &mut owner,
                                    &mut session,
                                    0,
                                )
                                .await;
                                assert!(writes > 0, "authenticated control traffic was sent");
                                shutdown_tx.send(&cx, ()).unwrap();
                            } else {
                                keep_control_only_connection_open(
                                    &cx,
                                    &mut owner,
                                    &mut session,
                                    IDLE * 2,
                                )
                                .await;
                                shutdown_tx.send(&cx, ()).unwrap();
                                acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, 0, None)
                                    .await;
                            }
                        };
                        let (report, ()) = zip(serving, client).await;
                        let report = report.unwrap();
                        assert_eq!(report.accepted_connections, 1);
                        assert_eq!(report.idle_connection_timeouts, u64::from(enabled));
                        assert_eq!(report.failed_connections, 0);
                        assert_eq!(report.completed_requests, 0);
                        assert_eq!(report.cancelled_requests, 0);
                        assert_eq!(report.refused_requests, 0);
                        assert!(!report.drain_timed_out);
                    });
                }
            }
        }

        #[test]
        fn authenticated_listener_idle_timer_waits_for_live_body_and_region_cleanup() {
            const IDLE: Duration = Duration::from_millis(200);
            for workers in [1, 2] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let (body_parked_tx, mut body_parked_rx) =
                        asupersync::channel::oneshot::channel();
                    let body_parked = Arc::new(Mutex::new(Some(body_parked_tx)));
                    let (cleanup_parked_tx, mut cleanup_parked_rx) =
                        asupersync::channel::oneshot::channel();
                    let cleanup_parked = Arc::new(Mutex::new(Some(cleanup_parked_tx)));
                    let (cleanup_release_tx, cleanup_release_rx) =
                        asupersync::channel::oneshot::channel::<()>();
                    let cleanup_release = Arc::new(Mutex::new(Some(cleanup_release_rx)));
                    let retired = Arc::new(AtomicUsize::new(0));
                    let handler_retired = Arc::clone(&retired);
                    let router = Router::new().route(
                        "/owned",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let mut body_parked = body_parked.lock().unwrap().take();
                                let mut cleanup_parked = cleanup_parked.lock().unwrap().take();
                                let mut cleanup_release =
                                    cleanup_release.lock().unwrap().take().unwrap();
                                let retired = Arc::clone(&handler_retired);
                                async move {
                                    let mut received = Vec::new();
                                    loop {
                                        let frame = std::future::poll_fn(|task_cx| {
                                            let poll = Pin::new(&mut body).poll_frame(task_cx);
                                            if poll.is_pending()
                                                && let Some(signal) = body_parked.take()
                                            {
                                                signal
                                                    .send(&request_cx, request_cx.clone())
                                                    .unwrap();
                                            }
                                            poll
                                        })
                                        .await;
                                        let Some(frame) = frame else { break };
                                        let Frame::Data(bytes) = frame.unwrap() else {
                                            panic!("idle ownership upload has no trailers");
                                        };
                                        received.extend_from_slice(bytes.chunk());
                                    }
                                    assert_eq!(received, b"owned upload");
                                    let (started_tx, mut started_rx) =
                                        asupersync::channel::oneshot::channel();
                                    let _descendant = request_cx
                                        .spawn(move |child_cx| async move {
                                            let _retired = ProducerRetired(retired);
                                            let mut started = Some(started_tx);
                                            let mut cancelled =
                                                std::pin::pin!(child_cx.cancelled());
                                            std::future::poll_fn(|task_cx| {
                                                let poll = cancelled.as_mut().poll(task_cx);
                                                if poll.is_pending()
                                                    && let Some(signal) = started.take()
                                                {
                                                    signal.send(&child_cx, ()).unwrap();
                                                }
                                                poll
                                            })
                                            .await;
                                            assert!(child_cx.checkpoint().is_err());
                                            std::future::poll_fn(|task_cx| {
                                                let poll = cleanup_release
                                                    .poll_recv_uninterruptible(task_cx);
                                                if poll.is_pending()
                                                    && let Some(signal) = cleanup_parked.take()
                                                {
                                                    signal.send_blocking(child_cx.clone()).unwrap();
                                                }
                                                poll
                                            })
                                            .await
                                            .unwrap();
                                        })
                                        .unwrap();
                                    started_rx.recv(&request_cx).await.unwrap();
                                    Response::new(StatusCode::OK, "owner still draining")
                                }
                            },
                        )),
                    );
                    let mut listener_config = config(16);
                    listener_config.application_idle_timeout = Some(IDLE);
                    listener_config.request_drain_timeout = Duration::from_secs(5);
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 91).await;
                        let stream = open_upload(&cx, &mut owner, "/owned", Some(12)).await;
                        let request_cx: Cx = body_parked_rx.recv(&cx).await.unwrap();
                        assert!(!request_cx.is_cancel_requested());
                        keep_control_only_connection_open(&cx, &mut owner, &mut session, IDLE * 2)
                            .await;
                        assert!(!request_cx.is_cancel_requested());
                        write_data(&cx, &mut owner, stream, b"owned upload", true).await;
                        receive_response(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream,
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"owner still draining",
                        )
                        .await;
                        let child_cx: Cx = cleanup_parked_rx.recv(&cx).await.unwrap();
                        assert_eq!(child_cx.region_id(), request_cx.region_id());
                        assert!(child_cx.is_cancel_requested());
                        assert_eq!(retired.load(Ordering::SeqCst), 0);
                        keep_control_only_connection_open(&cx, &mut owner, &mut session, IDLE * 2)
                            .await;
                        assert_eq!(retired.load(Ordering::SeqCst), 0);
                        cleanup_release_tx.send(&cx, ()).unwrap();
                        wait_region_closed(&request_cx).await;
                        assert_eq!(retired.load(Ordering::SeqCst), 1);
                        receive_application_idle_close(&cx, &mut owner, &mut session, stream.0 + 4)
                            .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 1);
                    assert_eq!(report.idle_connection_timeouts, 1);
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 0);
                    assert_eq!(report.failed_request_cleanups, 0);
                    assert_eq!(report.failed_connections, 0);
                    assert_eq!(report.refused_requests, 0);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        #[test]
        fn authenticated_listener_rejects_zero_application_idle_timeout_before_binding() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let mut listener_config = config(8);
                listener_config.application_idle_timeout = Some(Duration::ZERO);
                let result = NativeH3Listener::bind(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    Router::new(),
                    server_config(
                        vec![certificate("server")],
                        leaf_key(),
                        vec![H3_ALPN.to_vec()],
                    )
                    .unwrap(),
                    transport_parameters(listener_config.endpoint.connection_config),
                    listener_config,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(asupersync::web::NativeH3ListenerError::Endpoint(
                        asupersync::net::quic_native::ManagedEndpointError::InvalidConfig(_)
                    ))
                ));
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            });
        }

        #[test]
        fn authenticated_listener_rejects_excessive_qpack_capacity_before_binding() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let mut listener_config = config(8);
                listener_config.qpack_decoder_table_capacity = NonZeroUsize::new(
                    asupersync::http::h3::NATIVE_H3_MAX_QPACK_DECODER_CAPACITY + 1,
                );
                let result = NativeH3Listener::bind(
                    &cx,
                    "127.0.0.1:0".parse().unwrap(),
                    Router::new(),
                    server_config(
                        vec![certificate("server")],
                        leaf_key(),
                        vec![H3_ALPN.to_vec()],
                    )
                    .unwrap(),
                    transport_parameters(listener_config.endpoint.connection_config),
                    listener_config,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(asupersync::web::NativeH3ListenerError::Endpoint(
                        asupersync::net::quic_native::ManagedEndpointError::InvalidConfig(message)
                    )) if message == "HTTP/3 QPACK decoder table capacity exceeds 64 KiB"
                ));
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            });
        }

        #[test]
        fn authenticated_listener_rejects_excessive_qpack_encoder_capacity_before_binding() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let mut listener_config = config(8);
                listener_config.qpack_encoder_table_capacity = NonZeroUsize::new(
                    asupersync::http::h3::NATIVE_H3_MAX_QPACK_ENCODER_CAPACITY + 1,
                );
                let result = NativeH3Listener::bind(
                    &cx,
                    occupied.local_addr().unwrap(),
                    Router::new(),
                    server_config(
                        vec![certificate("server")],
                        leaf_key(),
                        vec![H3_ALPN.to_vec()],
                    )
                    .unwrap(),
                    transport_parameters(listener_config.endpoint.connection_config),
                    listener_config,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(asupersync::web::NativeH3ListenerError::Endpoint(
                        asupersync::net::quic_native::ManagedEndpointError::InvalidConfig(message)
                    )) if message == "HTTP/3 QPACK encoder table capacity exceeds 64 KiB"
                ));
                assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
            });
        }

        #[test]
        fn authenticated_listener_rejects_invalid_qpack_blocking_before_binding() {
            run(1, async {
                let cx = Cx::current().unwrap();
                // A bind attempt would fail with AddressInUse. Receiving the
                // exact configuration error proves refusal precedes socket I/O.
                let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let address = occupied.local_addr().unwrap();
                for (capacity, blocked_streams, expected) in [
                    (
                        None,
                        1,
                        "HTTP/3 QPACK blocked streams require a decoder table capacity",
                    ),
                    (
                        None,
                        asupersync::http::h3::NATIVE_H3_MAX_QPACK_BLOCKED_STREAMS,
                        "HTTP/3 QPACK blocked streams require a decoder table capacity",
                    ),
                    (
                        NonZeroUsize::new(4096),
                        asupersync::http::h3::NATIVE_H3_MAX_QPACK_BLOCKED_STREAMS + 1,
                        "HTTP/3 QPACK blocked stream limit exceeds sixteen",
                    ),
                    (
                        NonZeroUsize::new(4096),
                        u64::MAX,
                        "HTTP/3 QPACK blocked stream limit exceeds sixteen",
                    ),
                ] {
                    let mut listener_config = config(8);
                    listener_config.qpack_decoder_table_capacity = capacity;
                    listener_config.qpack_decoder_blocked_streams = blocked_streams;
                    let result = NativeH3Listener::bind(
                        &cx,
                        address,
                        Router::new(),
                        server_config(
                            vec![certificate("server")],
                            leaf_key(),
                            vec![H3_ALPN.to_vec()],
                        )
                        .unwrap(),
                        transport_parameters(listener_config.endpoint.connection_config),
                        listener_config,
                    )
                    .await;
                    assert!(matches!(
                        result,
                        Err(asupersync::web::NativeH3ListenerError::Endpoint(
                            asupersync::net::quic_native::ManagedEndpointError::InvalidConfig(message)
                        )) if message == expected
                    ));
                    assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
                }
            });
        }

        #[test]
        fn authenticated_listener_compresses_repeated_response_headers_after_peer_feedback() {
            use asupersync::http::h3_native::{
                H3ConnectionConfig, H3QpackMode, H3UniStreamType, QpackDecoderInstruction,
                QpackInstructionStreamState, qpack_decode_response_field_section,
                qpack_encode_decoder_instruction, qpack_field_section_metadata,
            };

            async fn raw_compressed_response(
                cx: &Cx,
                owner: &mut NativeQuicUdpConnection,
                peer: &mut QpackInstructionStreamState,
                encoder_type_seen: &mut bool,
                stream: StreamId,
            ) -> (Vec<u8>, Vec<u8>) {
                let mut response_wire = Vec::new();
                loop {
                    let encoder = StreamId(7);
                    if owner.connection().inner().streams().stream(encoder).is_ok() {
                        let bytes = owner
                            .connection_mut()
                            .read_stream(cx, encoder, 1024)
                            .unwrap();
                        if !bytes.is_empty() {
                            let instructions = if *encoder_type_seen {
                                bytes.as_ref()
                            } else {
                                assert_eq!(
                                    bytes[0], 2,
                                    "server's second uni stream is its encoder"
                                );
                                *encoder_type_seen = true;
                                &bytes[1..]
                            };
                            peer.feed_encoder_stream_bytes(encoder.0, instructions)
                                .unwrap();
                        }
                    }
                    response_wire.extend_from_slice(
                        &owner
                            .connection_mut()
                            .read_stream(cx, stream, 1024)
                            .unwrap(),
                    );
                    assert!(response_wire.len() <= 4096);
                    if owner.connection().is_stream_eof(stream).unwrap()
                        && peer.received_context().dynamic_table().insertion_counter() == 1
                    {
                        break;
                    }
                    owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
                }
                let mut rest = response_wire.as_slice();
                let mut section = None;
                let mut body = Vec::new();
                while !rest.is_empty() {
                    let (frame, consumed) =
                        H3Frame::decode(rest, &H3ConnectionConfig::default()).unwrap();
                    rest = &rest[consumed..];
                    match frame {
                        H3Frame::Headers(bytes) => assert!(section.replace(bytes).is_none()),
                        H3Frame::Data(bytes) => {
                            assert!(section.is_some());
                            body.extend_from_slice(&bytes);
                        }
                        other => panic!("unexpected compressed response frame: {other:?}"),
                    }
                }
                (section.expect("response HEADERS"), body)
            }

            run(1, async {
                const CONTENT_TYPE: &str = "application/asupersync-live-compressed+json";
                const BODY: &[u8] = b"native response\0payload";
                let cx = Cx::current().unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let handler_calls = Arc::clone(&calls);
                let router = Router::new().route(
                    "/compressed",
                    post(FnHandler::new(move || {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                        Response::new(StatusCode::OK, BODY.to_vec())
                            .header("content-type", CONTENT_TYPE)
                            .header("set-cookie", "private=not-indexed")
                    })),
                );
                let mut listener_config = config(8);
                listener_config.qpack_encoder_table_capacity = NonZeroUsize::new(256);
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let settings = H3Settings {
                        qpack_max_table_capacity: Some(4096),
                        qpack_blocked_streams: Some(0),
                        ..H3Settings::default()
                    };
                    let (mut owner, _session) = connect_with_h3_profile(
                        &cx,
                        address,
                        110,
                        connection_config(),
                        H3Settings::default(),
                        H3ConnectionConfig::default().with_dynamic_qpack(),
                        settings.clone(),
                    )
                    .await;
                    // Observe real encoded response sections before resolving
                    // them. This peer owns its decoder/feedback after SETTINGS.
                    let mut peer = QpackInstructionStreamState::from_local_and_peer_settings(
                        H3QpackMode::DynamicTableAllowed,
                        &settings,
                        &H3Settings::default(),
                    )
                    .unwrap();
                    peer.register_stream(7, H3UniStreamType::QpackEncoder)
                        .unwrap();
                    let first = open_upload(&cx, &mut owner, "/compressed", Some(0)).await;
                    write_data(&cx, &mut owner, first, b"", true).await;
                    let mut encoder_type_seen = false;
                    let (first_section, first_body) = raw_compressed_response(
                        &cx,
                        &mut owner,
                        &mut peer,
                        &mut encoder_type_seen,
                        first,
                    )
                    .await;
                    assert_eq!(first_body, BODY);
                    assert_eq!(
                        qpack_field_section_metadata(
                            &first_section,
                            H3QpackMode::DynamicTableAllowed,
                            Some(peer.received_context()),
                        )
                        .unwrap()
                        .required_insert_count(),
                        0
                    );
                    let first_head = qpack_decode_response_field_section(
                        &first_section,
                        H3QpackMode::DynamicTableAllowed,
                        Some(peer.received_context()),
                    )
                    .unwrap();
                    assert_eq!(first_head.status, 200);
                    assert!(
                        first_head
                            .headers
                            .contains(&("content-type".to_owned(), CONTENT_TYPE.to_owned()))
                    );
                    assert!(
                        first_head
                            .headers
                            .contains(&("set-cookie".to_owned(), "private=not-indexed".to_owned()))
                    );
                    assert_eq!(peer.received_context().dynamic_table().len(), 1);
                    assert_eq!(
                        peer.received_context()
                            .dynamic_table()
                            .get_by_insertion_id(0)
                            .unwrap()
                            .name(),
                        "content-type"
                    );
                    assert_eq!(peer.received_context().dynamic_table().capacity(), 256);

                    let increment = QpackDecoderInstruction::InsertCountIncrement { increment: 1 };
                    peer.apply_local_decoder_instruction(&increment).unwrap();
                    let decoder = owner.connection_mut().open_uni_stream(&cx).unwrap();
                    let mut feedback = vec![3];
                    qpack_encode_decoder_instruction(&mut feedback, &increment).unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, decoder, Bytes::from(feedback), false)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    while owner.connection().inner().transport().bytes_in_flight() != 0 {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    }

                    let second = open_upload(&cx, &mut owner, "/compressed", Some(0)).await;
                    write_data(&cx, &mut owner, second, b"", true).await;
                    let (compressed, second_body) = raw_compressed_response(
                        &cx,
                        &mut owner,
                        &mut peer,
                        &mut encoder_type_seen,
                        second,
                    )
                    .await;
                    assert_eq!(second_body, BODY);
                    assert_eq!(
                        qpack_field_section_metadata(
                            &compressed,
                            H3QpackMode::DynamicTableAllowed,
                            Some(peer.received_context()),
                        )
                        .unwrap()
                        .required_insert_count(),
                        1
                    );
                    assert!(compressed.len() < first_section.len());
                    assert_eq!(
                        qpack_decode_response_field_section(
                            &compressed,
                            H3QpackMode::DynamicTableAllowed,
                            Some(peer.received_context()),
                        )
                        .unwrap(),
                        first_head
                    );
                    peer.submit_received_field_section(second.0, &compressed)
                        .unwrap();
                    let ack = QpackDecoderInstruction::HeaderAcknowledgement {
                        stream_id: second.0,
                    };
                    peer.apply_local_decoder_instruction(&ack).unwrap();
                    let mut feedback = Vec::new();
                    qpack_encode_decoder_instruction(&mut feedback, &ack).unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, decoder, Bytes::from(feedback), false)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    assert_eq!(
                        peer.received_decoder_feedback()
                            .outstanding_reference_count(),
                        0
                    );
                    assert_eq!(calls.load(Ordering::SeqCst), 2);
                    shutdown_tx.send(&cx, ()).unwrap();
                    let mut expected_goaway = Vec::new();
                    H3Frame::Goaway(second.0 + 4)
                        .encode(&mut expected_goaway)
                        .unwrap();
                    let mut goaway = Vec::new();
                    loop {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        if owner.connection().close_was_peer_initiated() {
                            assert_eq!(goaway, expected_goaway);
                            assert_eq!(
                                owner.connection().inner().transport().close_code(),
                                Some(0)
                            );
                            break;
                        }
                        goaway.extend_from_slice(
                            &owner
                                .connection_mut()
                                .read_stream(&cx, StreamId(3), 64)
                                .unwrap(),
                        );
                        assert!(expected_goaway.starts_with(&goaway));
                        owner.flush(&cx).await.unwrap();
                    }
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, 2);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_request_cleanups, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_unblocks_compressed_request_on_encoder_input_alone() {
            use asupersync::http::h3_native::{
                H3ConnectionConfig, H3QpackMode, H3UniStreamType, QpackEncoderInstruction,
                QpackFieldPlan, QpackInstructionStreamState, qpack_decode_response_field_section,
                qpack_encode_encoder_instruction, qpack_encode_field_section_with_context,
                qpack_static_plan_for_request,
            };

            // This peer manually owns its dynamic encoder. Read response frames
            // directly instead of feeding its ACKs to NativeH3Session's static
            // outbound encoder, which correctly rejects unknown dynamic state.
            async fn raw_response(
                cx: &Cx,
                owner: &mut NativeQuicUdpConnection,
                stream: StreamId,
                expected_body: &[u8],
            ) {
                let mut wire = Vec::new();
                loop {
                    wire.extend_from_slice(
                        &owner
                            .connection_mut()
                            .read_stream(cx, stream, 1024)
                            .unwrap(),
                    );
                    assert!(wire.len() <= expected_body.len() + 256);
                    if owner.connection().is_stream_eof(stream).unwrap() {
                        break;
                    }
                    owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
                }
                let mut offset = 0;
                let mut head = None;
                let mut body = Vec::new();
                while offset < wire.len() {
                    let (frame, consumed) =
                        H3Frame::decode(&wire[offset..], &H3ConnectionConfig::default()).unwrap();
                    offset += consumed;
                    match frame {
                        H3Frame::Headers(section) => {
                            assert!(head.is_none(), "one final response head");
                            head = Some(
                                qpack_decode_response_field_section(
                                    &section,
                                    H3QpackMode::StaticOnly,
                                    None,
                                )
                                .unwrap(),
                            );
                        }
                        H3Frame::Data(bytes) => {
                            assert!(head.is_some(), "response HEADERS precede DATA");
                            body.extend_from_slice(&bytes);
                        }
                        other => panic!("unexpected raw listener response: {other:?}"),
                    }
                }
                assert_eq!(head, Some(H3ResponseHead::new(200, Vec::new()).unwrap()));
                assert_eq!(body, expected_body);
            }

            run(1, async {
                const BODY: &[u8] = b"before insert\0after FIN";
                let cx = Cx::current().unwrap();
                let blocked_hits = Arc::new(AtomicUsize::new(0));
                let healthy_hits = Arc::new(AtomicUsize::new(0));
                let blocked_handler_hits = Arc::clone(&blocked_hits);
                let healthy_handler_hits = Arc::clone(&healthy_hits);
                let router = Router::new()
                    .route(
                        "/blocked",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |_request_cx: Cx, mut body: StreamingRawBody| {
                                let hits = Arc::clone(&blocked_handler_hits);
                                async move {
                                    assert_eq!(hits.fetch_add(1, Ordering::SeqCst), 0);
                                    let mut received = Vec::new();
                                    while let Some(frame) = std::future::poll_fn(|task_cx| {
                                        Pin::new(&mut body).poll_frame(task_cx)
                                    })
                                    .await
                                    {
                                        let Frame::Data(bytes) = frame.unwrap() else {
                                            panic!("blocked upload has no trailers");
                                        };
                                        received.extend_from_slice(bytes.chunk());
                                    }
                                    assert_eq!(received, BODY);
                                    assert!(body.queued_bytes_peak() <= 8);
                                    Response::new(StatusCode::OK, received)
                                }
                            },
                        )),
                    )
                    .route(
                        "/healthy",
                        post(FnHandler::new(move || {
                            healthy_handler_hits.fetch_add(1, Ordering::SeqCst);
                            Response::new(StatusCode::OK, "healthy while blocked")
                        })),
                    );
                let mut listener_config = config(8);
                listener_config.qpack_decoder_table_capacity = NonZeroUsize::new(4096);
                listener_config.qpack_decoder_blocked_streams = 1;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let settings = H3Settings {
                        qpack_max_table_capacity: Some(4096),
                        qpack_blocked_streams: Some(1),
                        max_field_section_size: Some(
                            asupersync::http::h3::NATIVE_H3_MAX_QPACK_FIELD_SECTION_SIZE,
                        ),
                        ..H3Settings::default()
                    };
                    let (mut owner, _session) = connect_with_settings(
                        &cx,
                        address,
                        109,
                        connection_config(),
                        settings.clone(),
                    )
                    .await;
                    let mut peer = QpackInstructionStreamState::from_local_and_peer_settings(
                        H3QpackMode::DynamicTableAllowed,
                        &H3Settings::default(),
                        &settings,
                    )
                    .unwrap();
                    let mut encoder_wire = vec![2];
                    for instruction in [
                        QpackEncoderInstruction::SetDynamicTableCapacity { capacity: 4096 },
                        QpackEncoderInstruction::InsertWithoutNameReference {
                            name: ":path".to_owned(),
                            value: "/blocked".to_owned(),
                        },
                    ] {
                        peer.apply_local_encoder_instruction(&instruction).unwrap();
                        qpack_encode_encoder_instruction(&mut encoder_wire, &instruction).unwrap();
                    }
                    let blocked = owner.connection_mut().open_bidi_stream(&cx).unwrap();
                    let mut plan = qpack_static_plan_for_request(&incremental_head(
                        "/blocked",
                        Some(BODY.len()),
                        false,
                    ));
                    let path = plan
                        .iter_mut()
                        .find(|field| {
                            matches!(field, QpackFieldPlan::Literal { name, .. } if name == ":path")
                        })
                        .unwrap();
                    *path = QpackFieldPlan::DynamicIndex(0);
                    let section =
                        qpack_encode_field_section_with_context(&plan, Some(peer.context()))
                            .unwrap();
                    peer.submit_field_section(blocked.0, &section).unwrap();
                    let mut blocked_wire = Vec::new();
                    H3Frame::Headers(section).encode(&mut blocked_wire).unwrap();
                    H3Frame::Data(BODY.to_vec())
                        .encode(&mut blocked_wire)
                        .unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, blocked, Bytes::from(blocked_wire), true)
                        .unwrap();
                    let healthy = owner.connection_mut().open_bidi_stream(&cx).unwrap();
                    let mut healthy_wire = Vec::new();
                    H3Frame::Headers(
                        qpack_encode_request_field_section(&incremental_head(
                            "/healthy",
                            Some(0),
                            false,
                        ))
                        .unwrap(),
                    )
                    .encode(&mut healthy_wire)
                    .unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, healthy, Bytes::from(healthy_wire), true)
                        .unwrap();
                    // Both request streams enter the same flushed batch, with
                    // lower-ID compressed HEADERS, DATA and FIN already queued.
                    owner.flush(&cx).await.unwrap();
                    raw_response(&cx, &mut owner, healthy, b"healthy while blocked").await;
                    assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);
                    assert_eq!(blocked_hits.load(Ordering::SeqCst), 0);
                    assert!(
                        owner
                            .connection_mut()
                            .read_stream(&cx, blocked, 1)
                            .unwrap()
                            .is_empty()
                    );
                    assert!(!owner.connection().is_stream_eof(blocked).unwrap());

                    // No request bytes or FIN are sent after this barrier. The
                    // encoder stream alone must resume routing and body delivery.
                    let encoder = owner.connection_mut().open_uni_stream(&cx).unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, encoder, Bytes::from(encoder_wire), false)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    raw_response(&cx, &mut owner, blocked, BODY).await;
                    assert_eq!(blocked_hits.load(Ordering::SeqCst), 1);

                    // Server stream 3 is its control stream; the lazily opened
                    // decoder stream is 7. Feed real ACKs to the peer encoder.
                    let decoder = StreamId(7);
                    peer.register_stream(decoder.0, H3UniStreamType::QpackDecoder)
                        .unwrap();
                    let mut decoder_type_seen = false;
                    loop {
                        if owner.connection().inner().streams().stream(decoder).is_ok() {
                            let bytes = owner
                                .connection_mut()
                                .read_stream(&cx, decoder, 1024)
                                .unwrap();
                            if !bytes.is_empty() {
                                let instructions = if decoder_type_seen {
                                    bytes.as_ref()
                                } else {
                                    assert_eq!(bytes[0], 3);
                                    decoder_type_seen = true;
                                    &bytes[1..]
                                };
                                peer.feed_decoder_stream_bytes(decoder.0, instructions)
                                    .unwrap();
                            }
                        }
                        if peer
                            .decoder_feedback()
                            .acknowledged_stream_ids()
                            .contains(&blocked.0)
                        {
                            assert_eq!(peer.known_received_count(), 1);
                            assert_eq!(peer.decoder_feedback().outstanding_reference_count(), 0);
                            break;
                        }
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    }
                    shutdown_tx.send(&cx, ()).unwrap();
                    let mut expected_goaway = Vec::new();
                    H3Frame::Goaway(8).encode(&mut expected_goaway).unwrap();
                    let mut goaway = Vec::new();
                    loop {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        if owner.connection().close_was_peer_initiated() {
                            assert_eq!(goaway, expected_goaway);
                            assert_eq!(
                                owner.connection().inner().transport().close_code(),
                                Some(0),
                            );
                            break;
                        }
                        goaway.extend_from_slice(
                            &owner
                                .connection_mut()
                                .read_stream(&cx, StreamId(3), 64)
                                .unwrap(),
                        );
                        assert!(expected_goaway.starts_with(&goaway));
                        owner.flush(&cx).await.unwrap();
                    }
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, 2);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_request_cleanups, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_streams_prefix_before_fin_current_thread() {
            prefix_before_fin(1);
        }

        #[test]
        fn authenticated_listener_streams_prefix_before_fin_multi_worker() {
            prefix_before_fin(2);
        }

        fn prefix_before_fin(workers: usize) {
            // Both declared and unknown lengths must expose the same live
            // frames. Payload resembling HTTP/1 chunk syntax remains payload.
            for declared in [false, true] {
                run(workers, async move {
                    const PREFIX: &[u8] = b"3\r\nabc\r\n0\r\n\r\n";
                    const TAIL: &[u8] = b"\0tail after the parked read\xff";
                    const QUEUE_BYTES: usize = 8;
                    let cx = Cx::current().unwrap();
                    let expected: Vec<u8> = PREFIX.iter().chain(TAIL).copied().collect();
                    let expected_handler = expected.clone();
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                    let (eof_tx, mut eof_rx) = asupersync::channel::oneshot::channel();
                    let eof_slot = Arc::new(Mutex::new(Some(eof_tx)));
                    let (release_tx, release_rx) = asupersync::channel::oneshot::channel();
                    let release_slot = Arc::new(Mutex::new(Some(release_rx)));
                    let router = Router::new().route(
                        "/live",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let mut parked = parked_slot.lock().unwrap().take();
                                let eof = eof_slot.lock().unwrap().take().unwrap();
                                let mut release = release_slot.lock().unwrap().take().unwrap();
                                let expected = expected_handler.clone();
                                async move {
                                    let mut received = Vec::new();
                                    loop {
                                        let frame = std::future::poll_fn(|task_cx| {
                                            let poll = Pin::new(&mut body).poll_frame(task_cx);
                                            if poll.is_pending() && received.len() == PREFIX.len() {
                                                assert_eq!(received, PREFIX);
                                                assert!(!body.is_end_stream());
                                                if let Some(signal) = parked.take() {
                                                    signal
                                                        .send(&request_cx, request_cx.clone())
                                                        .unwrap();
                                                }
                                            }
                                            poll
                                        })
                                        .await;
                                        let Some(frame) = frame else { break };
                                        let Frame::Data(bytes) = frame.unwrap() else {
                                            panic!("upload has no trailers");
                                        };
                                        received.extend_from_slice(bytes.chunk());
                                    }
                                    assert_eq!(received, expected);
                                    assert!(body.queued_bytes_peak() <= QUEUE_BYTES);
                                    assert!(
                                        parked.is_none(),
                                        "prefix was consumed before client FIN"
                                    );
                                    eof.send(&request_cx, ()).unwrap();
                                    release.recv(&request_cx).await.unwrap();
                                    Response::new(StatusCode::OK, received)
                                }
                            },
                        )),
                    );
                    let listener = bind(&cx, router, config(QUEUE_BYTES)).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 61).await;
                        let stream = open_upload(
                            &cx,
                            &mut owner,
                            "/live",
                            declared.then_some(expected.len()),
                        )
                        .await;
                        write_data(&cx, &mut owner, stream, PREFIX, false).await;
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        assert_ne!(request_cx.task_id(), cx.task_id());
                        assert_ne!(request_cx.region_id(), cx.region_id());
                        assert!(!request_cx.is_cancel_requested());
                        let credit = pending_body_credit(&request_cx).await;
                        write_data(&cx, &mut owner, stream, TAIL, true).await;
                        eof_rx.recv(&cx).await.unwrap();
                        assert_eq!(
                            settled_body_credit_while_live(&request_cx, None).await,
                            credit,
                        );
                        release_tx.send(&cx, ()).unwrap();
                        receive_response(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream,
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            &expected,
                        )
                        .await;
                        wait_region_closed(&request_cx).await;
                        assert_body_holder_retired(&request_cx, credit, None);
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream.0 + 4,
                            None,
                        )
                        .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 1);
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 0);
                    assert_eq!(report.refused_requests, 0);
                    assert_eq!(report.failed_connections, 0);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        #[test]
        fn authenticated_listener_zero_content_length_waits_for_explicit_fin() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                let router = Router::new().route(
                    "/empty",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let mut parked = parked_slot.lock().unwrap().take();
                            async move {
                                let terminal = std::future::poll_fn(|task_cx| {
                                    let poll = Pin::new(&mut body).poll_frame(task_cx);
                                    if poll.is_pending() {
                                        assert!(!body.is_end_stream());
                                        if let Some(signal) = parked.take() {
                                            signal.send(&request_cx, request_cx.clone()).unwrap();
                                        }
                                    }
                                    poll
                                })
                                .await;
                                assert!(terminal.is_none());
                                assert!(parked.is_none(), "zero length must not synthesize FIN");
                                Response::new(StatusCode::OK, "explicit FIN")
                            }
                        },
                    )),
                );
                let listener = bind(&cx, router, config(8)).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 62).await;
                    let stream = open_upload(&cx, &mut owner, "/empty", Some(0)).await;
                    let request_cx = parked_rx.recv(&cx).await.unwrap();
                    let credit = pending_body_credit(&request_cx).await;
                    owner
                        .connection_mut()
                        .write_stream(&cx, stream, Bytes::new(), true)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"explicit FIN",
                    )
                    .await;
                    wait_region_closed(&request_cx).await;
                    assert_body_holder_retired(&request_cx, credit, None);
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 4, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        /// The drain deadline is the listener's only bound on a handler that
        /// never finishes on its own. It must cancel the request, reset its
        /// stream, close the region and return a timed-out report; it must not
        /// return early or keep serving the parked request.
        #[test]
        fn authenticated_listener_drain_deadline_cancels_a_parked_request() {
            const DRAIN: Duration = Duration::from_millis(300);
            for workers in [1, 2] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                    let wait_result = Arc::new(Mutex::new(None));
                    let handler_result = Arc::clone(&wait_result);
                    let router = Router::new().route(
                        "/park",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, body: StreamingRawBody| {
                                let parked = parked_slot.lock().unwrap().take();
                                let handler_result = Arc::clone(&handler_result);
                                async move {
                                    let _open_upload = body;
                                    // Nothing ever sends on `release`: only
                                    // cancellation can end this wait.
                                    let (release, mut released) =
                                        asupersync::channel::oneshot::channel::<()>();
                                    if let Some(signal) = parked {
                                        signal.send(&request_cx, request_cx.clone()).unwrap();
                                    }
                                    let result = released.recv(&request_cx).await;
                                    *handler_result.lock().unwrap() = Some(result);
                                    drop(release);
                                    Response::new(StatusCode::OK, "must not be emitted")
                                }
                            },
                        )),
                    );
                    let mut listener_config = config(8);
                    listener_config.drain_timeout = DRAIN;
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 70).await;
                        let stream = open_upload(&cx, &mut owner, "/park", None).await;
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        assert!(!request_cx.is_cancel_requested());
                        let shutdown_at = Instant::now();
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream.0 + 4,
                            Some(stream),
                        )
                        .await;
                        wait_region_closed(&request_cx).await;
                        assert!(request_cx.is_cancel_requested());
                        shutdown_at
                    };
                    let (report, shutdown_at) = zip(serving, client).await;
                    let waited = shutdown_at.elapsed();
                    let report = report.unwrap();
                    eprintln!(
                        "event=h3_drain_deadline workers={workers} waited_ms={} completed={} cancelled={} timed_out={}",
                        waited.as_millis(),
                        report.completed_requests,
                        report.cancelled_requests,
                        report.drain_timed_out,
                    );
                    assert!(
                        matches!(
                            *wait_result.lock().unwrap(),
                            Some(Err(asupersync::channel::oneshot::RecvError::Cancelled))
                        ),
                        "only the drain deadline's cancellation may end the parked handler",
                    );
                    assert!(
                        waited >= DRAIN,
                        "drain returned before its deadline: {waited:?}"
                    );
                    assert_eq!(report.accepted_connections, 1);
                    assert_eq!(report.completed_requests, 0);
                    assert_eq!(report.cancelled_requests, 1);
                    assert_eq!(report.refused_requests, 0);
                    assert_eq!(report.failed_connections, 0);
                    assert!(report.drain_timed_out);
                });
            }
        }

        /// A request that arrives while `max_concurrent_requests` handlers run
        /// never reaches a handler, so its stream is reset with
        /// H3_REQUEST_REJECTED and the client knows a retry is safe (RFC 9114
        /// section 4.1.1). The running request is not disturbed.
        #[test]
        fn authenticated_listener_concurrency_cap_rejects_the_excess_request() {
            for workers in [1, 2] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                    let (release_tx, release_rx) = asupersync::channel::oneshot::channel::<()>();
                    let release_slot = Arc::new(Mutex::new(Some(release_rx)));
                    let router = Router::new().route(
                        "/park",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, body: StreamingRawBody| {
                                let parked = parked_slot.lock().unwrap().take();
                                let release = release_slot.lock().unwrap().take();
                                async move {
                                    let _open_upload = body;
                                    if let Some(signal) = parked {
                                        signal.send(&request_cx, request_cx.clone()).unwrap();
                                    }
                                    if let Some(mut release) = release {
                                        release.recv(&request_cx).await.unwrap();
                                    }
                                    Response::new(StatusCode::OK, "parked request completed")
                                }
                            },
                        )),
                    );
                    let mut listener_config = config(8);
                    listener_config.max_concurrent_requests = 1;
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 74).await;
                        let parked = open_upload(&cx, &mut owner, "/park", None).await;
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        let excess = open_upload(&cx, &mut owner, "/park", None).await;
                        receive_cancelled(
                            &cx,
                            &mut owner,
                            &mut session,
                            excess,
                            asupersync::http::h3_quic::H3_REQUEST_REJECTED,
                        )
                        .await;
                        assert!(!request_cx.is_cancel_requested());
                        owner
                            .connection_mut()
                            .write_stream(&cx, parked, Bytes::new(), true)
                            .unwrap();
                        owner.flush(&cx).await.unwrap();
                        release_tx.send(&cx, ()).unwrap();
                        receive_response(
                            &cx,
                            &mut owner,
                            &mut session,
                            parked,
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"parked request completed",
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(
                            &cx,
                            &mut owner,
                            &mut session,
                            excess.0 + 4,
                            None,
                        )
                        .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 1);
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 0);
                    assert_eq!(report.refused_requests, 1);
                    assert_eq!(report.failed_connections, 0);
                });
            }
        }

        #[test]
        fn authenticated_listener_streaming_backpressure_preserves_sibling_and_buffered_resume() {
            run(2, async {
                const QUEUE_BYTES: usize = 8;
                const WINDOW: u64 = 128;
                const BODY_BYTES: usize = 4096;
                let cx = Cx::current().unwrap();
                let expected: Vec<u8> = (0..BODY_BYTES)
                    .map(|index| u8::try_from(index % 251).unwrap())
                    .collect();
                let expected_handler = expected.clone();
                let (admitted_tx, mut admitted_rx) = asupersync::channel::oneshot::channel();
                let admitted_slot = Arc::new(Mutex::new(Some(admitted_tx)));
                let (resume_tx, resume_rx) = asupersync::channel::oneshot::channel();
                let resume_slot = Arc::new(Mutex::new(Some(resume_rx)));
                let (drained_tx, mut drained_rx) = asupersync::channel::oneshot::channel();
                let drained_slot = Arc::new(Mutex::new(Some(drained_tx)));
                let sibling_calls = Arc::new(AtomicUsize::new(0));
                let sibling_handler = Arc::clone(&sibling_calls);
                let router = Router::new()
                    .route(
                        "/blocked",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let admitted = admitted_slot.lock().unwrap().take().unwrap();
                                let mut resume = resume_slot.lock().unwrap().take().unwrap();
                                let mut drained = drained_slot.lock().unwrap().take();
                                let expected = expected_handler.clone();
                                async move {
                                    admitted.send(&request_cx, ()).unwrap();
                                    // The client fills the queue and proves its stream
                                    // has no credit while this consumer remains gated.
                                    let buffered_payload_bytes: usize =
                                        resume.recv(&request_cx).await.unwrap();
                                    let queued = body.queued_bytes();
                                    assert!(queued > 0 && queued <= QUEUE_BYTES);
                                    let mut received = Vec::new();
                                    while let Some(frame) = std::future::poll_fn(|task_cx| {
                                        Pin::new(&mut body).poll_frame(task_cx)
                                    })
                                    .await
                                    {
                                        let Frame::Data(bytes) = frame.unwrap() else {
                                            panic!("upload has no trailers");
                                        };
                                        received.extend_from_slice(bytes.chunk());
                                        if received.len() == buffered_payload_bytes {
                                            if let Some(signal) = drained.take() {
                                                signal.send(&request_cx, ()).unwrap();
                                            }
                                        }
                                    }
                                    assert!(drained.is_none());
                                    assert_eq!(received, expected);
                                    assert!(body.queued_bytes_peak() <= QUEUE_BYTES);
                                    Response::new(StatusCode::OK, received)
                                }
                            },
                        )),
                    )
                    .route(
                        "/sibling",
                        post(FnHandler::new(move || {
                            sibling_handler.fetch_add(1, Ordering::SeqCst);
                            Response::new(StatusCode::OK, "sibling progressed")
                        })),
                    );
                let mut listener_config = config(QUEUE_BYTES);
                listener_config.endpoint.connection_config.recv_window = WINDOW;
                listener_config.receive_window_bytes = WINDOW;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 63).await;
                    let stream = open_upload(&cx, &mut owner, "/blocked", None).await;
                    admitted_rx.recv(&cx).await.unwrap();
                    let wire = data_wire(&expected);
                    let framing_bytes = wire.len() - expected.len();
                    let mut offset = 0;
                    let mut probes = 0_u64;
                    let last_stream = loop {
                        let capacity = write_capacity(&cx, &mut owner, stream);
                        if capacity > 0 {
                            let end = (offset + capacity).min(wire.len());
                            owner
                                .connection_mut()
                                .write_stream(
                                    &cx,
                                    stream,
                                    Bytes::copy_from_slice(&wire[offset..end]),
                                    false,
                                )
                                .unwrap();
                            offset = end;
                            owner.flush(&cx).await.unwrap();
                        }
                        assert!(
                            offset < wire.len(),
                            "gated consumer must bound transport read-ahead"
                        );
                        assert_eq!(write_capacity(&cx, &mut owner, stream), 0);
                        let sibling_stream = open_upload(&cx, &mut owner, "/sibling", None).await;
                        owner
                            .connection_mut()
                            .write_stream(&cx, sibling_stream, Bytes::new(), true)
                            .unwrap();
                        owner.flush(&cx).await.unwrap();
                        receive_response(
                            &cx,
                            &mut owner,
                            &mut session,
                            sibling_stream,
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"sibling progressed",
                        )
                        .await;
                        probes += 1;
                        assert_eq!(sibling_calls.load(Ordering::SeqCst), probes as usize);
                        assert!(
                            probes <= 8,
                            "blocked queue must reach a stable finite credit ceiling"
                        );
                        if write_capacity(&cx, &mut owner, stream) == 0 {
                            break sibling_stream;
                        }
                    };
                    assert!(offset > framing_bytes + QUEUE_BYTES);
                    assert!(offset <= WINDOW as usize * 2 + QUEUE_BYTES * 2);
                    let existing_payload_bytes = offset - framing_bytes;
                    resume_tx.send(&cx, existing_payload_bytes).unwrap();
                    // No client flush, receive, or new packet occurs while
                    // awaiting this signal. Queue credit alone must wake the
                    // server and release DATA already in its native receive buffer.
                    drained_rx.recv(&cx).await.unwrap();
                    while offset < wire.len() {
                        let capacity = write_capacity(&cx, &mut owner, stream);
                        if capacity == 0 {
                            owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                            continue;
                        }
                        let end = (offset + capacity).min(wire.len());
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
                        owner.flush(&cx).await.unwrap();
                    }
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        &expected,
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(
                        &cx,
                        &mut owner,
                        &mut session,
                        last_stream.0 + 4,
                        None,
                    )
                    .await;
                    probes
                };
                let (report, probes) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, probes + 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_streaming_bad_lengths_fail_only_the_upload() {
            for workers in [1, 2] {
                for (declared, bytes, fin) in [
                    (Some(4), b"abc".as_slice(), true),
                    (Some(2), b"abc".as_slice(), false),
                    (Some(0), b"x".as_slice(), false),
                ] {
                    failed_upload(
                        workers,
                        declared,
                        bytes,
                        fin,
                        None,
                        IncomingBodyError::BadContentLength,
                    );
                }
            }
        }

        #[test]
        fn authenticated_listener_streaming_route_limit_fails_live_unknown_length() {
            failed_upload(
                2,
                None,
                b"abcde",
                false,
                Some(4),
                IncomingBodyError::BodyTooLarge {
                    actual: Some(5),
                    limit: 4,
                },
            );
        }

        fn failed_upload(
            workers: usize,
            declared: Option<usize>,
            bytes: &'static [u8],
            fin: bool,
            route_limit: Option<usize>,
            expected_error: IncomingBodyError,
        ) {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let terminal = Arc::new(Mutex::new(None));
                let handler_terminal = Arc::clone(&terminal);
                let retired = Arc::new(AtomicUsize::new(0));
                let handler_retired = Arc::clone(&retired);
                let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                let mut route = post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                    move |request_cx: Cx, mut body: StreamingRawBody| {
                        let mut parked = parked_slot.lock().unwrap().take();
                        let terminal = Arc::clone(&handler_terminal);
                        let retired = Arc::clone(&handler_retired);
                        async move {
                            let _retired = ProducerRetired(retired);
                            loop {
                                let frame = std::future::poll_fn(|task_cx| {
                                    let poll = Pin::new(&mut body).poll_frame(task_cx);
                                    if poll.is_pending() {
                                        if let Some(signal) = parked.take() {
                                            signal.send(&request_cx, request_cx.clone()).unwrap();
                                        }
                                    }
                                    poll
                                })
                                .await;
                                match frame {
                                    Some(Ok(Frame::Data(_))) => {}
                                    Some(Ok(Frame::Trailers(_))) => {
                                        panic!("unexpected upload trailers")
                                    }
                                    Some(Err(error)) => {
                                        // Record the exact domain result independently of the
                                        // now-cancelled request's effect capabilities.
                                        *terminal.lock().unwrap() = Some(error);
                                        break;
                                    }
                                    None => {
                                        panic!("malformed upload must never publish successful EOF")
                                    }
                                }
                            }
                            // Catching a body failure cannot make the listener publish success.
                            Response::new(StatusCode::OK, "must not be emitted")
                        }
                    },
                ));
                if let Some(limit) = route_limit {
                    route =
                        route.with_body_policy(RequestBodyPolicy::new().max_total_body_size(limit));
                }
                let router = Router::new().route("/invalid", route).route(
                    "/survivor",
                    post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                );
                let mut listener_config = config(8);
                listener_config.max_concurrent_requests = 1;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 64).await;
                    let stream = open_upload(&cx, &mut owner, "/invalid", declared).await;
                    let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                    assert!(!request_cx.is_cancel_requested());
                    write_data(&cx, &mut owner, stream, bytes, fin).await;
                    let reset_code = if expected_error == IncomingBodyError::BadContentLength {
                        0x10e // RFC 9114 H3_MESSAGE_ERROR for a valid frame with a bad length.
                    } else {
                        asupersync::http::h3_quic::H3_REQUEST_CANCELLED
                    };
                    receive_cancelled(&cx, &mut owner, &mut session, stream, reset_code).await;
                    wait_region_closed(&request_cx).await;
                    assert_eq!(*terminal.lock().unwrap(), Some(expected_error));
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    assert!(request_cx.is_cancel_requested());
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/survivor",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"survived",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 8, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 1);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_streaming_declared_route_limit_refuses_before_handler() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let handler_calls = Arc::clone(&calls);
                let router = Router::new()
                    .route(
                        "/limited",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |_request_cx: Cx, _body: StreamingRawBody| {
                                handler_calls.fetch_add(1, Ordering::SeqCst);
                                async { Response::new(StatusCode::OK, "must not be admitted") }
                            },
                        ))
                        .with_body_policy(RequestBodyPolicy::new().max_total_body_size(4)),
                    )
                    .route(
                        "/survivor",
                        post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                    );
                let listener = bind(&cx, router, config(8)).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 65).await;
                    let runtime = Runtime::current_handle().unwrap();
                    let ownership = request_ownership_counts(&runtime);
                    let stream = open_upload(&cx, &mut owner, "/limited", Some(5)).await;
                    receive_cancelled(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                    )
                    .await;
                    assert_eq!(calls.load(Ordering::SeqCst), 0);
                    assert_eq!(request_ownership_counts(&runtime), ownership);
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/survivor",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"survived",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 8, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 1);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_streaming_reset_wakes_parked_body_and_reclaims_owner() {
            for workers in [1, 2] {
                run(workers, async {
                    let cx = Cx::current().unwrap();
                    let terminal = Arc::new(Mutex::new(None));
                    let handler_terminal = Arc::clone(&terminal);
                    let retired = Arc::new(AtomicUsize::new(0));
                    let handler_retired = Arc::clone(&retired);
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                    let router = Router::new()
                        .route(
                            "/reset",
                            post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                                move |request_cx: Cx, mut body: StreamingRawBody| {
                                    let mut parked = parked_slot.lock().unwrap().take();
                                    let terminal = Arc::clone(&handler_terminal);
                                    let retired = Arc::clone(&handler_retired);
                                    async move {
                                        let _retired = ProducerRetired(retired);
                                        let frame = std::future::poll_fn(|task_cx| {
                                            let poll = Pin::new(&mut body).poll_frame(task_cx);
                                            if poll.is_pending() {
                                                if let Some(signal) = parked.take() {
                                                    signal.send(&request_cx, request_cx.clone()).unwrap();
                                                }
                                            }
                                            poll
                                        })
                                        .await;
                                        match frame {
                                            Some(Err(error)) => *terminal.lock().unwrap() = Some(error),
                                            other => panic!("peer reset must terminate the parked read: {other:?}"),
                                        }
                                        Response::new(StatusCode::OK, "must not be emitted")
                                    }
                                },
                            )),
                        )
                        .route(
                            "/survivor",
                            post(FnHandler::new(|| Response::new(StatusCode::OK, "owner reclaimed"))),
                        );
                    let mut listener_config = config(8);
                    listener_config.max_concurrent_requests = 1;
                    // One live request reserves its eight-byte body queue and
                    // one eight-byte pending frame. A successful sibling after
                    // reset therefore proves both ownership and byte credit
                    // were released, not only that a wire reset was emitted.
                    listener_config.router = listener_config
                        .router
                        .max_in_flight_dispatches(1)
                        .max_total_buffered_body_bytes(16);
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut owner, mut session) = connect(&cx, address, 66).await;
                        let stream = open_upload(&cx, &mut owner, "/reset", None).await;
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        assert!(!request_cx.is_cancel_requested());
                        let credit = pending_body_credit(&request_cx).await;
                        owner
                            .connection_mut()
                            .reset_stream(
                                &cx,
                                stream,
                                asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                            )
                            .unwrap();
                        owner.flush(&cx).await.unwrap();
                        asupersync::time::timeout(
                            cx.now(),
                            Duration::from_secs(2),
                            wait_region_closed(&request_cx),
                        )
                        .await
                        .expect("peer reset must retire the parked body without another packet");
                        assert_body_holder_retired(
                            &request_cx,
                            credit,
                            Some(ObligationAbortReason::Error),
                        );
                        assert_eq!(
                            *terminal.lock().unwrap(),
                            Some(IncomingBodyError::ClientAborted)
                        );
                        assert_eq!(retired.load(Ordering::SeqCst), 1);
                        asupersync::time::timeout(
                            cx.now(),
                            Duration::from_secs(2),
                            receive_cancelled(
                                &cx,
                                &mut owner,
                                &mut session,
                                stream,
                                asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                            ),
                        )
                        .await
                        .expect("peer reset must also terminate the independent response half");
                        response(
                            &cx,
                            &mut owner,
                            &mut session,
                            "/survivor",
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"owner reclaimed",
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(
                            &cx,
                            &mut owner,
                            &mut session,
                            stream.0 + 8,
                            None,
                        )
                        .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 1);
                    assert_eq!(report.refused_requests, 0);
                    assert_eq!(report.failed_connections, 0);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        #[test]
        fn authenticated_listener_body_panic_settles_before_a_suspended_pump_observes_retirement() {
            for workers in [1, 2] {
                for sharded in [false, true] {
                    run_with_state(workers, sharded, async {
                        let cx = Cx::current().unwrap();
                        let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                        let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                        let (panic_tx, panic_rx) = asupersync::channel::oneshot::channel();
                        let panic_slot = Arc::new(Mutex::new(Some(panic_rx)));
                        let retired = Arc::new(AtomicUsize::new(0));
                        let handler_retired = Arc::clone(&retired);
                        let router = Router::new()
                            .route(
                                "/panic",
                                post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                                    move |request_cx: Cx, mut body: StreamingRawBody| {
                                        let mut parked = parked_slot.lock().unwrap().take();
                                        let mut panic = panic_slot.lock().unwrap().take().unwrap();
                                        let retired = Arc::clone(&handler_retired);
                                        async move {
                                            let _retired = ProducerRetired(retired);
                                            let mut panic_wait =
                                                std::pin::pin!(panic.recv(&request_cx));
                                            std::future::poll_fn(|task_cx| {
                                                assert!(
                                                    Pin::new(&mut body)
                                                        .poll_frame(task_cx)
                                                        .is_pending()
                                                );
                                                if let Some(parked) = parked.take() {
                                                    parked
                                                        .send(&request_cx, request_cx.clone())
                                                        .unwrap();
                                                }
                                                match panic_wait.as_mut().poll(task_cx) {
                                                    Poll::Pending => Poll::<()>::Pending,
                                                    Poll::Ready(Ok(())) => {
                                                        panic!("causal H3 body holder panic")
                                                    }
                                                    Poll::Ready(Err(error)) => {
                                                        panic!("panic gate disconnected: {error}")
                                                    }
                                                }
                                            })
                                            .await;
                                            Response::new(StatusCode::OK, "must not be emitted")
                                        }
                                    },
                                )),
                            )
                            .route(
                                "/survivor",
                                post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                            );
                        let listener = bind(&cx, router, config(8)).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let pump_paused = AtomicBool::new(false);
                        let pump_waker = Mutex::new(None::<Waker>);
                        let serving = async {
                            let mut serving =
                                std::pin::pin!(listener.serve_with_shutdown(&cx, async {
                                    shutdown_rx.recv(&cx).await.unwrap();
                                }));
                            std::future::poll_fn(|task_cx| {
                                if pump_paused.load(Ordering::Acquire) {
                                    *pump_waker.lock().unwrap() = Some(task_cx.waker().clone());
                                    Poll::Pending
                                } else {
                                    serving.as_mut().poll(task_cx)
                                }
                            })
                            .await
                        };
                        let client = async {
                            let (mut owner, mut session) = connect(&cx, address, 69).await;
                            let stream = open_upload(&cx, &mut owner, "/panic", None).await;
                            let request_cx = parked_rx.recv(&cx).await.unwrap();
                            let credit = pending_body_credit(&request_cx).await;
                            // Stop polling the public serve future while the
                            // independently scheduled request unwinds. The
                            // published writer cannot repair the credit from
                            // its connection callback before holder retirement.
                            pump_paused.store(true, Ordering::Release);
                            panic_tx.send(&cx, ()).unwrap();
                            let runtime = Runtime::current_handle().unwrap();
                            std::future::poll_fn(|task_cx| {
                                let trace = runtime.trace_snapshot().expect("native runtime trace");
                                let completed = trace.iter().any(|event| {
                                    event.kind == TraceEventKind::Complete
                                        && matches!(event.data, TraceData::Task { task, .. }
                                            if task == request_cx.task_id())
                                });
                                if completed {
                                    Poll::Ready(())
                                } else {
                                    task_cx.waker().wake_by_ref();
                                    Poll::Pending
                                }
                            })
                            .await;
                            assert_eq!(retired.load(Ordering::SeqCst), 1);
                            assert_body_holder_retired(
                                &request_cx,
                                credit,
                                Some(ObligationAbortReason::Error),
                            );
                            assert!(
                                runtime
                                    .diagnostics()
                                    .unwrap()
                                    .explain_region_open(request_cx.region_id())
                                    .region_state
                                    .is_some()
                            );
                            pump_paused.store(false, Ordering::Release);
                            let wake = pump_waker.lock().unwrap().take();
                            if let Some(wake) = wake {
                                wake.wake();
                            }
                            receive_cancelled(
                                &cx,
                                &mut owner,
                                &mut session,
                                stream,
                                asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                            )
                            .await;
                            wait_region_closed(&request_cx).await;
                            response(
                                &cx,
                                &mut owner,
                                &mut session,
                                "/survivor",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"survived",
                            )
                            .await;
                            shutdown_tx.send(&cx, ()).unwrap();
                            acknowledge_shutdown_goaway(
                                &cx,
                                &mut owner,
                                &mut session,
                                stream.0 + 8,
                                None,
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        let report = report.unwrap();
                        assert_eq!(report.completed_requests, 1);
                        assert_eq!(report.cancelled_requests, 1);
                        assert_eq!(report.refused_requests, 0);
                        assert_eq!(report.failed_connections, 0);
                        assert_eq!(report.failed_request_cleanups, 0);
                        assert!(!report.drain_timed_out);
                    });
                }
            }
        }

        #[test]
        fn authenticated_listener_streaming_early_drop_preserves_response_without_fin() {
            run(2, async {
                let cx = Cx::current().unwrap();
                let (dropped_tx, mut dropped_rx) = asupersync::channel::oneshot::channel();
                let dropped_slot = Arc::new(Mutex::new(Some(dropped_tx)));
                let (release_tx, release_rx) = asupersync::channel::oneshot::channel();
                let release_slot = Arc::new(Mutex::new(Some(release_rx)));
                let router = Router::new()
                    .route(
                        "/early",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, body: StreamingRawBody| {
                                let dropped = dropped_slot.lock().unwrap().take().unwrap();
                                let mut release = release_slot.lock().unwrap().take().unwrap();
                                async move {
                                    assert!(!body.is_end_stream());
                                    drop(body);
                                    dropped.send(&request_cx, request_cx.clone()).unwrap();
                                    // A completed response must not conceal a false
                                    // cancellation when the peer acknowledges input stop.
                                    release.recv(&request_cx).await.unwrap();
                                    Response::new(StatusCode::OK, "early response retained")
                                }
                            },
                        )),
                    )
                    .route(
                        "/survivor",
                        post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                    );
                let listener = bind(&cx, router, config(8)).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 67).await;
                    // No DATA or FIN is sent. The application abandons input
                    // before it is permitted to produce the response.
                    let stream = open_upload(&cx, &mut owner, "/early", None).await;
                    let request_cx: Cx = dropped_rx.recv(&cx).await.unwrap();
                    loop {
                        let stopped = owner
                            .connection()
                            .inner()
                            .streams()
                            .stream(stream)
                            .unwrap()
                            .stop_sending_error_code;
                        if let Some(error_code) = stopped {
                            assert_eq!(
                                error_code, 0x100,
                                "early response stops input with H3_NO_ERROR"
                            );
                            break;
                        }
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        assert!(
                            drain_h3_events(&cx, &mut session, owner.connection_mut()).is_empty()
                        );
                    }
                    let state = owner.connection().inner().streams().stream(stream).unwrap();
                    assert_eq!(state.send_reset, Some((0x100, state.send_offset)));
                    assert!(
                        owner.connection().path_stats().bytes_in_flight > 0,
                        "the native client automatically sent RESET_STREAM after STOP_SENDING"
                    );
                    // Drive the actual RESET_STREAM acknowledgement while the
                    // handler is gated; no successful response can overtake it.
                    while owner.connection().path_stats().bytes_in_flight > 0 {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        assert!(
                            drain_h3_events(&cx, &mut session, owner.connection_mut()).is_empty()
                        );
                    }
                    assert!(
                        !request_cx.is_cancel_requested(),
                        "acknowledging input stop must preserve response ownership"
                    );
                    let credit = settled_body_credit_while_live(
                        &request_cx,
                        Some(ObligationAbortReason::Error),
                    )
                    .await;
                    release_tx.send(&cx, ()).unwrap();
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"early response retained",
                    )
                    .await;
                    wait_region_closed(&request_cx).await;
                    assert_body_holder_retired(
                        &request_cx,
                        credit,
                        Some(ObligationAbortReason::Error),
                    );
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/survivor",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"survived",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 8, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.completed_requests, 2);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        /// br-asupersync-1u6l5r item 1: the handler gives its unread body to a
        /// task it spawned in the request region and answers at once. The
        /// listener stops input and fails the body with ParentCancelled; the
        /// reader then observes that failure, and the listener used to count
        /// the finished request as cancelled and reset its stream with
        /// H3_REQUEST_CANCELLED after the response had ended.
        #[test]
        fn authenticated_listener_streaming_response_before_a_spawned_reader_ends_completes() {
            run(2, async {
                let cx = Cx::current().unwrap();
                let (started_tx, mut started_rx) = asupersync::channel::oneshot::channel();
                let started_slot = Arc::new(Mutex::new(Some(started_tx)));
                let reader_end = Arc::new(Mutex::new(None));
                let reader_end_handler = Arc::clone(&reader_end);
                let router = Router::new().route(
                    "/early",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let started = started_slot.lock().unwrap().take().unwrap();
                            let reader_end = Arc::clone(&reader_end_handler);
                            async move {
                                let _reader = request_cx
                                    .spawn(move |_reader_cx| async move {
                                        let end = loop {
                                            let frame = std::future::poll_fn(|task_cx| {
                                                Pin::new(&mut body).poll_frame(task_cx)
                                            })
                                            .await;
                                            match frame {
                                                Some(Ok(_)) => {}
                                                Some(Err(error)) => break Some(error),
                                                None => break None,
                                            }
                                        };
                                        *reader_end.lock().unwrap() = Some(end);
                                    })
                                    .unwrap();
                                started.send(&request_cx, request_cx.clone()).unwrap();
                                Response::new(StatusCode::OK, "answered before the upload ended")
                            }
                        },
                    )),
                );
                let listener = bind(&cx, router, config(8)).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 85).await;
                    // The upload never sends DATA or FIN.
                    let stream = open_upload(&cx, &mut owner, "/early", None).await;
                    let request_cx: Cx = started_rx.recv(&cx).await.unwrap();
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"answered before the upload ended",
                    )
                    .await;
                    wait_region_closed(&request_cx).await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    // No StreamReset may follow the finished response.
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 4, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert!(
                    matches!(
                        *reader_end.lock().unwrap(),
                        Some(Some(IncomingBodyError::Cancelled { .. }))
                    ),
                    "the spawned reader observed the stop: {:?}",
                    reader_end.lock().unwrap()
                );
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[cfg(feature = "test-internals")]
        #[test]
        fn authenticated_listener_finalizer_failure_preserves_parked_peer_and_admission() {
            use asupersync::web::AsyncCxFnHandler;

            for workers in [1, 2] {
                for streaming in [false, true] {
                    run(workers, async move {
                        let started = Instant::now();
                        let cx = Cx::current().unwrap();
                        let finalizers = Arc::new(AtomicUsize::new(0));
                        let handler_finalizers = Arc::clone(&finalizers);
                        let (fault_ready_tx, mut fault_ready_rx) =
                            asupersync::channel::oneshot::channel();
                        let fault_ready = Arc::new(Mutex::new(Some(fault_ready_tx)));
                        let (fault_release_tx, fault_release_rx) =
                            asupersync::channel::oneshot::channel();
                        let fault_release = Arc::new(Mutex::new(Some(fault_release_rx)));
                        let (peer_parked_tx, mut peer_parked_rx) =
                            asupersync::channel::oneshot::channel();
                        let peer_parked = Arc::new(Mutex::new(Some(peer_parked_tx)));
                        let (peer_release_tx, peer_release_rx) =
                            asupersync::channel::oneshot::channel();
                        let peer_release = Arc::new(Mutex::new(Some(peer_release_rx)));
                        let router = Router::new()
                            .route(
                                "/bad-cleanup",
                                post(AsyncCxFnHandler::new(move |request_cx: Cx| {
                                    let ready = fault_ready.lock().unwrap().take().unwrap();
                                    let mut release = fault_release.lock().unwrap().take().unwrap();
                                    let finalizers = Arc::clone(&handler_finalizers);
                                    async move {
                                        assert!(asupersync::runtime::Runtime::current_handle()
                                            .unwrap()
                                            .register_sync_finalizer_for_testing(
                                                request_cx.region_id(),
                                                move || {
                                                    finalizers.fetch_add(1, Ordering::SeqCst);
                                                    panic!("intentional HTTP/3 request finalizer failure");
                                                },
                                            ));
                                        ready.send(&request_cx, request_cx.clone()).unwrap();
                                        release.recv(&request_cx).await.unwrap();
                                        Response::new(StatusCode::OK, "cleanup still has to run")
                                    }
                                })),
                            )
                            .route(
                                "/parked-peer",
                                post(AsyncCxFnHandler::new(move |request_cx: Cx| {
                                    let mut parked = peer_parked.lock().unwrap().take();
                                    let mut release = peer_release.lock().unwrap().take().unwrap();
                                    async move {
                                        std::future::poll_fn(|task_cx| {
                                            let poll = release.poll_recv_uninterruptible(task_cx);
                                            if poll.is_pending() {
                                                if let Some(signal) = parked.take() {
                                                    signal.send(&request_cx, request_cx.clone()).unwrap();
                                                }
                                            }
                                            poll
                                        })
                                        .await
                                        .unwrap();
                                        assert!(!request_cx.is_cancel_requested());
                                        Response::new(StatusCode::OK, "peer survived finalizer failure")
                                    }
                                })),
                            )
                            .route(
                                "/later",
                                post(FnHandler::new(|| Response::new(StatusCode::OK, "still accepting"))),
                            );
                        let mut listener_config = config(8);
                        listener_config.endpoint.max_connections = 2;
                        listener_config.max_concurrent_requests = 2;
                        listener_config.router = listener_config
                            .router
                            .max_in_flight_dispatches(1)
                            .max_total_buffered_body_bytes(16);
                        if !streaming {
                            listener_config.streaming_request_body_buffer_bytes = None;
                        }
                        let listener = bind(&cx, router, listener_config).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut peer, mut peer_h3) = connect(&cx, address, 81).await;
                            let peer_stream =
                                open_upload(&cx, &mut peer, "/parked-peer", Some(0)).await;
                            peer.connection_mut()
                                .write_stream(&cx, peer_stream, Bytes::new(), true)
                                .unwrap();
                            peer.flush(&cx).await.unwrap();
                            let peer_cx: Cx = peer_parked_rx.recv(&cx).await.unwrap();
                            let (mut fault, mut fault_h3) = connect(&cx, address, 82).await;
                            let fault_stream =
                                open_upload(&cx, &mut fault, "/bad-cleanup", Some(0)).await;
                            fault
                                .connection_mut()
                                .write_stream(&cx, fault_stream, Bytes::new(), true)
                                .unwrap();
                            fault.flush(&cx).await.unwrap();
                            let fault_cx: Cx = fault_ready_rx.recv(&cx).await.unwrap();
                            assert_ne!(fault_cx.region_id(), peer_cx.region_id());
                            assert!(!peer_cx.is_cancel_requested());
                            fault_release_tx.send(&cx, ()).unwrap();
                            asupersync::time::timeout(cx.now(), Duration::from_secs(2), async {
                                loop {
                                    fault.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                                    for event in drain_h3_events(&cx, &mut fault_h3, fault.connection_mut()) {
                                        match event {
                                            NativeH3Event::StreamReset { stream_id, error_code, .. } => {
                                                assert_eq!(stream_id, fault_stream);
                                                assert_eq!(error_code, 0x102, "failed cleanup resets only its response with H3_INTERNAL_ERROR");
                                                return;
                                            }
                                            NativeH3Event::ResponseHeaders { stream_id, .. }
                                            | NativeH3Event::Data { stream_id, .. }
                                            | NativeH3Event::Finished { stream_id } => {
                                                assert_eq!(stream_id, fault_stream);
                                            }
                                            other => panic!("unexpected cleanup failure event: {other:?}"),
                                        }
                                    }
                                }
                            })
                            .await
                            .expect("a failed finalizer must produce a scoped reset, not stop the listener");
                            wait_region_closed(&fault_cx).await;
                            assert_eq!(finalizers.load(Ordering::SeqCst), 1);
                            assert!(
                                !peer_cx.is_cancel_requested(),
                                "other connection's parked region remains live"
                            );
                            peer_release_tx.send(&cx, ()).unwrap();
                            receive_response(
                                &cx,
                                &mut peer,
                                &mut peer_h3,
                                peer_stream,
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"peer survived finalizer failure",
                            )
                            .await;
                            wait_region_closed(&peer_cx).await;
                            response(
                                &cx,
                                &mut fault,
                                &mut fault_h3,
                                "/later",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"still accepting",
                            )
                            .await;
                            shutdown_tx.send(&cx, ()).unwrap();
                            zip(
                                acknowledge_shutdown_goaway(
                                    &cx,
                                    &mut peer,
                                    &mut peer_h3,
                                    peer_stream.0 + 4,
                                    None,
                                ),
                                acknowledge_shutdown_goaway(
                                    &cx,
                                    &mut fault,
                                    &mut fault_h3,
                                    fault_stream.0 + 8,
                                    None,
                                ),
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        let report =
                            report.expect("request cleanup failure must not fail the endpoint");
                        assert_eq!(report.accepted_connections, 2);
                        assert_eq!(report.completed_requests, 2);
                        assert_eq!(report.cancelled_requests, 1);
                        assert_eq!(report.failed_request_cleanups, 1);
                        assert_eq!(report.failed_connections, 0);
                        assert_eq!(report.refused_requests, 0);
                        assert!(!report.drain_timed_out);
                        eprintln!(
                            "event=h3_cleanup_isolated workers={workers} streaming={streaming} completed={} cancelled={} cleanup_failures={} elapsed_ms={}",
                            report.completed_requests,
                            report.cancelled_requests,
                            report.failed_request_cleanups,
                            started.elapsed().as_millis(),
                        );
                    });
                }
            }
        }

        #[test]
        fn authenticated_listener_buffered_response_budget_covers_peers_and_backing_allocations() {
            use asupersync::web::AsyncCxFnHandler;

            const BODY_BYTES: usize = 512;
            const WINDOW: u64 = 64;
            for workers in [1, 2] {
                run(workers, async move {
                    let started = Instant::now();
                    let cx = Cx::current().unwrap();
                    let (body_ready_tx, mut body_ready_rx) =
                        asupersync::channel::oneshot::channel();
                    let body_ready = Arc::new(Mutex::new(Some(body_ready_tx)));
                    let rejected_handler_calls = Arc::new(AtomicUsize::new(0));
                    let rejection_calls = Arc::clone(&rejected_handler_calls);
                    let router = Router::new()
                        .route(
                            "/blocked-response",
                            post(AsyncCxFnHandler::new(move |request_cx: Cx| {
                                let ready = body_ready.lock().unwrap().take().unwrap();
                                async move {
                                    ready.send(&request_cx, request_cx.clone()).unwrap();
                                    Response::new(StatusCode::OK, vec![0x41; BODY_BYTES])
                                }
                            })),
                        )
                        .route(
                            "/over-budget",
                            post(FnHandler::new(move || {
                                rejection_calls.fetch_add(1, Ordering::SeqCst);
                                Response::new(StatusCode::OK, vec![0x42; BODY_BYTES])
                            })),
                        )
                        .route(
                            "/large-backing",
                            post(FnHandler::new(|| {
                                let mut allocation = Vec::with_capacity(BODY_BYTES * 2);
                                allocation.extend_from_slice(b"small view");
                                let retained = Bytes::from(allocation);
                                Response::new(StatusCode::OK, retained.slice(0..1))
                            })),
                        )
                        .route(
                            "/reuse-credit",
                            post(FnHandler::new(|| {
                                Response::new(StatusCode::OK, vec![0x43; BODY_BYTES])
                            })),
                        );
                    let mut listener_config = config(8);
                    listener_config.endpoint.max_connections = 2;
                    listener_config.max_concurrent_requests = 4;
                    listener_config.max_buffered_response_bytes = BODY_BYTES;
                    listener_config.max_total_buffered_response_bytes = BODY_BYTES;
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut blocked, mut blocked_h3) = connect_with_config(
                            &cx,
                            address,
                            83,
                            NativeQuicConnectionConfig {
                                recv_window: WINDOW,
                                ..connection_config()
                            },
                        )
                        .await;
                        let blocked_stream =
                            open_upload(&cx, &mut blocked, "/blocked-response", Some(0)).await;
                        blocked
                            .connection_mut()
                            .write_stream(&cx, blocked_stream, Bytes::new(), true)
                            .unwrap();
                        blocked.flush(&cx).await.unwrap();
                        let request_cx: Cx = body_ready_rx.recv(&cx).await.unwrap();
                        loop {
                            blocked.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                            let stream = blocked
                                .connection()
                                .inner()
                                .streams()
                                .stream(blocked_stream)
                                .unwrap();
                            assert_eq!(
                                stream.read_offset, 0,
                                "do not consume or replenish response credit"
                            );
                            assert_eq!(stream.recv_credit.limit(), WINDOW);
                            assert!(stream.final_size.is_none() && stream.recv_reset.is_none());
                            if stream.recv_offset == WINDOW {
                                break;
                            }
                        }
                        let (mut peer, mut peer_h3) = connect(&cx, address, 84).await;
                        let over_budget =
                            open_upload(&cx, &mut peer, "/over-budget", Some(0)).await;
                        peer.connection_mut()
                            .write_stream(&cx, over_budget, Bytes::new(), true)
                            .unwrap();
                        peer.flush(&cx).await.unwrap();
                        asupersync::time::timeout(
                            cx.now(),
                            Duration::from_secs(2),
                            receive_cancelled(&cx, &mut peer, &mut peer_h3, over_budget, asupersync::http::h3_quic::H3_REQUEST_CANCELLED),
                        )
                        .await
                        .expect("response budget admission must reject without waiting for a blocked peer");
                        assert_eq!(rejected_handler_calls.load(Ordering::SeqCst), 1);
                        assert!(
                            !request_cx.is_cancel_requested(),
                            "budget refusal must preserve the retained response"
                        );
                        blocked
                            .connection_mut()
                            .stop_stream_receiving(
                                &cx,
                                blocked_stream,
                                asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                            )
                            .unwrap();
                        blocked.flush(&cx).await.unwrap();
                        asupersync::time::timeout(
                            cx.now(),
                            Duration::from_secs(2),
                            wait_region_closed(&request_cx),
                        )
                        .await
                        .expect("reset must release the flow-blocked response and its byte credit");
                        let large_backing =
                            open_upload(&cx, &mut peer, "/large-backing", Some(0)).await;
                        peer.connection_mut()
                            .write_stream(&cx, large_backing, Bytes::new(), true)
                            .unwrap();
                        peer.flush(&cx).await.unwrap();
                        receive_cancelled(
                            &cx,
                            &mut peer,
                            &mut peer_h3,
                            large_backing,
                            asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                        )
                        .await;
                        response(
                            &cx,
                            &mut peer,
                            &mut peer_h3,
                            "/reuse-credit",
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            &[0x43; BODY_BYTES],
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        zip(
                            acknowledge_shutdown_goaway(
                                &cx,
                                &mut blocked,
                                &mut blocked_h3,
                                blocked_stream.0 + 4,
                                Some(blocked_stream),
                            ),
                            acknowledge_shutdown_goaway(
                                &cx,
                                &mut peer,
                                &mut peer_h3,
                                large_backing.0 + 8,
                                None,
                            ),
                        )
                        .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 2);
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 3);
                    assert_eq!(report.rejected_buffered_responses, 2);
                    assert_eq!(report.peak_buffered_response_bytes, BODY_BYTES);
                    assert_eq!(report.failed_request_cleanups, 0);
                    assert_eq!(report.failed_connections, 0);
                    assert_eq!(report.refused_requests, 0);
                    assert!(!report.drain_timed_out);
                    eprintln!(
                        "event=h3_response_retention workers={workers} limit={BODY_BYTES} peak={} rejected={} elapsed_ms={}",
                        report.peak_buffered_response_bytes,
                        report.rejected_buffered_responses,
                        started.elapsed().as_millis(),
                    );
                });
            }
        }

        struct TightenQueuedBody {
            admitted: Mutex<Option<asupersync::channel::oneshot::Sender<Cx>>>,
            resume: Mutex<Option<asupersync::channel::oneshot::Receiver<()>>>,
            terminal: Arc<Mutex<Option<IncomingBodyError>>>,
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
                Box::pin(async move {
                    admitted.send(&request_cx, request_cx.clone()).unwrap();
                    resume.recv(&request_cx).await.unwrap();
                    // Model authentication or application policy tightening
                    // after the transport admitted the body, using public APIs.
                    request
                        .extensions
                        .insert_typed(RequestBodyPolicy::new().max_total_body_size(4));
                    let mut body = StreamingRawBody::from_request(request).unwrap();
                    assert_eq!(body.queued_bytes(), 8);
                    let frame =
                        std::future::poll_fn(|task_cx| Pin::new(&mut body).poll_frame(task_cx))
                            .await;
                    match frame {
                        Some(Err(error)) => *terminal.lock().unwrap() = Some(error),
                        other => panic!("tightened body policy must fail queued DATA: {other:?}"),
                    }
                    // This ordinary-looking response must not hide the failure
                    // from the listener's retained body lifecycle observer.
                    Response::new(StatusCode::OK, "must not be emitted")
                })
            }
        }

        #[test]
        fn authenticated_listener_streaming_caught_queued_body_error_cannot_complete_request() {
            run(2, async {
                const WINDOW: u64 = 64;
                let cx = Cx::current().unwrap();
                let terminal = Arc::new(Mutex::new(None));
                let (admitted_tx, mut admitted_rx) = asupersync::channel::oneshot::channel();
                let (resume_tx, resume_rx) = asupersync::channel::oneshot::channel();
                let router = Router::new()
                    .route(
                        "/tighten",
                        post(TightenQueuedBody {
                            admitted: Mutex::new(Some(admitted_tx)),
                            resume: Mutex::new(Some(resume_rx)),
                            terminal: Arc::clone(&terminal),
                        }),
                    )
                    .route(
                        "/survivor",
                        post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                    );
                let mut listener_config = config(16);
                listener_config.endpoint.connection_config.recv_window = WINDOW;
                listener_config.receive_window_bytes = WINDOW;
                listener_config.max_concurrent_requests = 1;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 68).await;
                    let stream = open_upload(&cx, &mut owner, "/tighten", None).await;
                    let request_cx: Cx = admitted_rx.recv(&cx).await.unwrap();
                    write_data(&cx, &mut owner, stream, b"12345678", true).await;
                    let sent = owner
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap()
                        .send_offset;
                    loop {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        let peer_credit = owner
                            .connection()
                            .inner()
                            .streams()
                            .stream(stream)
                            .unwrap()
                            .send_credit
                            .limit();
                        if peer_credit >= sent + WINDOW {
                            break;
                        }
                    }
                    // MAX_STREAM_DATA derived from the server's read offset
                    // witnesses transport consumption while extraction is gated.
                    assert!(terminal.lock().unwrap().is_none());
                    resume_tx.send(&cx, ()).unwrap();
                    receive_cancelled(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                    )
                    .await;
                    wait_region_closed(&request_cx).await;
                    assert_eq!(
                        *terminal.lock().unwrap(),
                        Some(IncomingBodyError::BodyTooLarge {
                            actual: Some(8),
                            limit: 4,
                        })
                    );
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/survivor",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"survived",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 8, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 1);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_streaming_mid_frame_fin_closes_connection_with_frame_error() {
            run(2, async {
                let cx = Cx::current().unwrap();
                let terminal = Arc::new(Mutex::new(None));
                let handler_terminal = Arc::clone(&terminal);
                let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                let router = Router::new()
                    .route(
                        "/truncated",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let mut parked = parked_slot.lock().unwrap().take();
                                let terminal = Arc::clone(&handler_terminal);
                                async move {
                                    loop {
                                        let frame = std::future::poll_fn(|task_cx| {
                                            let poll = Pin::new(&mut body).poll_frame(task_cx);
                                            if poll.is_pending() {
                                                if let Some(signal) = parked.take() {
                                                    signal.send(&request_cx, request_cx.clone()).unwrap();
                                                }
                                            }
                                            poll
                                        })
                                        .await;
                                        match frame {
                                            Some(Ok(Frame::Data(_))) => {}
                                            Some(Err(error)) => {
                                                *terminal.lock().unwrap() = Some(error);
                                                break;
                                            }
                                            other => panic!("truncated wire frame has no successful EOF: {other:?}"),
                                        }
                                    }
                                    Response::new(StatusCode::OK, "must not be emitted")
                                }
                            },
                        )),
                    )
                    .route(
                        "/healthy",
                        post(FnHandler::new(|| Response::new(StatusCode::OK, "listener retained"))),
                    );
                let mut listener_config = config(8);
                listener_config.endpoint.max_connections = 2;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, _session) = connect(&cx, address, 69).await;
                    let stream = open_upload(&cx, &mut owner, "/truncated", None).await;
                    let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                    let mut wire = data_wire(b"truncated");
                    wire.truncate(wire.len() - 2);
                    owner
                        .connection_mut()
                        .write_stream(&cx, stream, Bytes::from(wire), true)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    while !owner.connection().close_was_peer_initiated() {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    }
                    assert_eq!(
                        owner.connection().inner().transport().close_code(),
                        Some(0x106),
                        "RFC 9114 H3_FRAME_ERROR closes the connection for FIN inside a frame"
                    );
                    wait_region_closed(&request_cx).await;
                    assert_eq!(
                        *terminal.lock().unwrap(),
                        Some(IncomingBodyError::ClientAborted)
                    );
                    // A malformed frame cannot preserve sibling streams on its
                    // connection. A separately authenticated peer still works.
                    let (mut healthy, mut healthy_h3) = connect(&cx, address, 70).await;
                    response(
                        &cx,
                        &mut healthy,
                        &mut healthy_h3,
                        "/healthy",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"listener retained",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut healthy, &mut healthy_h3, 4, None).await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 2);
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 1);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 1);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_buffered_listener_closes_a_protocol_violation_with_an_h3_code() {
            run(1, async {
                let cx = Cx::current().unwrap();
                let router = Router::new().route(
                    "/healthy",
                    post(FnHandler::new(|| {
                        Response::new(StatusCode::OK, "listener retained")
                    })),
                );
                // The buffered default, which used to drop the connection
                // without telling the peer why.
                let mut listener_config = config(8);
                listener_config.streaming_request_body_buffer_bytes = None;
                listener_config.endpoint.max_connections = 2;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, _session) = connect(&cx, address, 71).await;
                    // A dynamic-table insert on the peer's QPACK encoder
                    // stream, which the static-only session refuses.
                    let encoder = owner.connection_mut().open_uni_stream(&cx).unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, encoder, Bytes::from_static(&[0x02, 0xC0, 0x00]), false)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    for _ in 0..4 {
                        if owner.connection().close_was_peer_initiated() {
                            break;
                        }
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                    }
                    assert!(
                        owner.connection().close_was_peer_initiated(),
                        "the listener tells the peer it closed the connection"
                    );
                    assert_eq!(
                        owner.connection().inner().transport().close_code(),
                        Some(0x101),
                        "RFC 9114 H3_GENERAL_PROTOCOL_ERROR"
                    );
                    let (mut healthy, mut healthy_h3) = connect(&cx, address, 72).await;
                    response(
                        &cx,
                        &mut healthy,
                        &mut healthy_h3,
                        "/healthy",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"listener retained",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut healthy, &mut healthy_h3, 4, None).await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 2);
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.failed_connections, 1);
                assert!(!report.drain_timed_out);
            });
        }

        /// The code of the listener's CONNECTION_CLOSE, or `None` when none
        /// comes within `IO_TIMEOUT`.
        async fn listener_close_code(cx: &Cx, owner: &mut NativeQuicUdpConnection) -> Option<u64> {
            let until = cx.now() + IO_TIMEOUT;
            while !owner.connection().close_was_peer_initiated() {
                if cx.now() >= until {
                    return None;
                }
                owner
                    .drive_io_once(cx, Duration::from_millis(50))
                    .await
                    .unwrap();
            }
            owner.connection().inner().transport().close_code()
        }

        #[test]
        fn authenticated_listener_closes_a_connection_it_cannot_initialize() {
            for workers in [1, 2] {
                run(workers, async {
                    let cx = Cx::current().unwrap();
                    let router = Router::new().route(
                        "/healthy",
                        post(FnHandler::new(|| {
                            Response::new(StatusCode::OK, "listener retained")
                        })),
                    );
                    let mut listener_config = config(8);
                    listener_config.endpoint.max_connections = 2;
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        // RFC 9114 section 6.2 asks a peer to allow three
                        // unidirectional streams. Without one the listener has
                        // no control stream.
                        let mut refused = connection_config();
                        refused.max_local_uni = 0;
                        let mut owner = connect_transport(
                            &cx,
                            address,
                            101,
                            connection_config(),
                            transport_parameters(refused),
                        )
                        .await;
                        assert_eq!(
                            listener_close_code(&cx, &mut owner).await,
                            Some(0x102),
                            "RFC 9114 H3_INTERNAL_ERROR"
                        );
                        let (mut healthy, mut healthy_h3) = connect(&cx, address, 102).await;
                        response(
                            &cx,
                            &mut healthy,
                            &mut healthy_h3,
                            "/healthy",
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"listener retained",
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(&cx, &mut healthy, &mut healthy_h3, 4, None)
                            .await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 1);
                    assert_eq!(report.failed_connections, 1);
                    assert_eq!(report.completed_requests, 1);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        #[test]
        fn authenticated_listener_tells_a_peer_that_it_has_no_place_for_it() {
            for workers in [1, 2] {
                run(workers, async move {
                    let cx = Cx::current().unwrap();
                    let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                    let parked = Arc::new(Mutex::new(Some(parked_tx)));
                    let (release_tx, release_rx) = asupersync::channel::oneshot::channel::<()>();
                    let release = Arc::new(Mutex::new(Some(release_rx)));
                    let router = Router::new()
                        .route(
                            "/owned",
                            post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                                move |request_cx: Cx, _body: StreamingRawBody| {
                                    let mut parked = parked.lock().unwrap().take();
                                    let mut release = release.lock().unwrap().take().unwrap();
                                    async move {
                                        // Work that outlives its client: it
                                        // ends when it is released.
                                        std::future::poll_fn(|task_cx| {
                                            let poll = release.poll_recv_uninterruptible(task_cx);
                                            if poll.is_pending()
                                                && let Some(signal) = parked.take()
                                            {
                                                signal
                                                    .send(&request_cx, request_cx.clone())
                                                    .unwrap();
                                            }
                                            poll
                                        })
                                        .await
                                        .unwrap();
                                        Response::new(StatusCode::OK, "nobody reads this")
                                    }
                                },
                            )),
                        )
                        .route(
                            "/healthy",
                            post(FnHandler::new(|| {
                                Response::new(StatusCode::OK, "listener retained")
                            })),
                        );
                    // One place. The endpoint gives the route of a peer that
                    // has left away after the drain period, the listener keeps
                    // the place until the request has ended.
                    let mut listener_config = config(8);
                    assert_eq!(listener_config.endpoint.max_connections, 1);
                    listener_config
                        .endpoint
                        .connection_config
                        .drain_timeout_micros = 200_000;
                    listener_config.request_drain_timeout = Duration::from_secs(20);
                    let listener = bind(&cx, router, listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut first, _session) = connect(&cx, address, 103).await;
                        open_upload(&cx, &mut first, "/owned", None).await;
                        let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                        first.close(&cx, 0x100).await.unwrap();

                        let mut second = connect_transport(
                            &cx,
                            address,
                            104,
                            connection_config(),
                            transport_parameters(connection_config()),
                        )
                        .await;
                        assert_eq!(
                            listener_close_code(&cx, &mut second).await,
                            Some(0x100),
                            "the listener tells the peer that it will not serve it"
                        );
                        assert!(request_cx.is_cancel_requested());

                        release_tx.send(&cx, ()).unwrap();
                        wait_region_closed(&request_cx).await;
                        let (mut third, mut third_h3) = connect(&cx, address, 105).await;
                        response(
                            &cx,
                            &mut third,
                            &mut third_h3,
                            "/healthy",
                            &H3ResponseHead::new(200, Vec::new()).unwrap(),
                            b"listener retained",
                        )
                        .await;
                        shutdown_tx.send(&cx, ()).unwrap();
                        acknowledge_shutdown_goaway(&cx, &mut third, &mut third_h3, 4, None).await;
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 2);
                    assert_eq!(report.failed_connections, 0);
                    assert_eq!(report.completed_requests, 1);
                    assert_eq!(report.cancelled_requests, 1);
                    assert_eq!(report.failed_request_cleanups, 0);
                    assert!(!report.drain_timed_out);
                });
            }
        }

        #[test]
        fn authenticated_listener_counts_only_failures_as_failed_connections() {
            // How the first peer leaves, and whether that is a failure.
            for (leave, failed) in [
                (Some(0x100), 0), // H3_NO_ERROR
                (Some(0), 0),
                (Some(0x102), 1), // H3_INTERNAL_ERROR
                (None, 0),        // silent, with no request open
            ] {
                run(1, async move {
                    let cx = Cx::current().unwrap();
                    let mut listener_config = config(8);
                    assert_eq!(listener_config.endpoint.max_connections, 1);
                    listener_config.endpoint.connection_idle_timeout_micros = 300_000;
                    listener_config
                        .endpoint
                        .connection_config
                        .drain_timeout_micros = 200_000;
                    let listener = bind(&cx, Router::new(), listener_config).await;
                    let address = listener.local_addr();
                    let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                    let serving = listener.serve_with_shutdown(&cx, async {
                        shutdown_rx.recv(&cx).await.unwrap();
                    });
                    let client = async {
                        let (mut first, _session) = connect(&cx, address, 106).await;
                        if let Some(code) = leave {
                            first.close(&cx, code).await.unwrap();
                        }
                        drop(first);
                        // There is one place, so this peer gets it only after
                        // the listener has seen the first one leave.
                        let (mut second, _session) = connect(&cx, address, 107).await;
                        second.close(&cx, 0x100).await.unwrap();
                        shutdown_tx.send(&cx, ()).unwrap();
                    };
                    let (report, ()) = zip(serving, client).await;
                    let report = report.unwrap();
                    assert_eq!(report.accepted_connections, 2, "{leave:?}");
                    assert_eq!(report.failed_connections, failed, "{leave:?}");
                    assert_eq!(report.idle_connection_timeouts, 0, "{leave:?}");
                    assert!(!report.drain_timed_out, "{leave:?}");
                });
            }
        }

        async fn write_trailers(
            cx: &Cx,
            owner: &mut NativeQuicUdpConnection,
            stream: StreamId,
            fields: &[(String, String)],
            fin: bool,
        ) {
            let field_section =
                asupersync::http::h3_native::qpack_encode_trailer_field_section(fields).unwrap();
            let mut wire = Vec::new();
            H3Frame::Headers(field_section).encode(&mut wire).unwrap();
            owner
                .connection_mut()
                .write_stream(cx, stream, Bytes::from(wire), fin)
                .unwrap();
            owner.flush(cx).await.unwrap();
        }

        fn assert_trailer_fields(
            trailers: &asupersync::http::body::HeaderMap,
            expected: &[(String, String)],
        ) {
            let actual: Vec<_> = trailers
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            let expected: Vec<_> = expected
                .iter()
                .map(|(name, value)| (name.clone(), value.as_bytes().to_vec()))
                .collect();
            assert_eq!(actual, expected);
        }

        #[test]
        fn authenticated_listener_request_trailers_wait_for_fin_with_known_and_unknown_length() {
            for workers in [1, 2] {
                for declared in [None, Some(8)] {
                    trailers_before_fin(workers, b"payload\0", declared);
                }
            }
        }

        #[test]
        fn authenticated_listener_trailers_only_zero_length_waits_for_fin() {
            for workers in [1, 2] {
                trailers_before_fin(workers, b"", Some(0));
            }
        }

        fn trailers_before_fin(workers: usize, payload: &'static [u8], declared: Option<usize>) {
            run(workers, async move {
                const QUEUE_BYTES: usize = 64;
                let cx = Cx::current().unwrap();
                let fields = vec![
                    ("x-checksum".to_owned(), "checked".to_owned()),
                    ("x-part".to_owned(), "one".to_owned()),
                    ("x-part".to_owned(), "two".to_owned()),
                ];
                let handler_fields = fields.clone();
                let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                let router = Router::new().route(
                    "/trailers",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let fields = handler_fields.clone();
                            let mut parked = parked_slot.lock().unwrap().take();
                            async move {
                                let mut received = Vec::new();
                                let mut trailers_seen = false;
                                loop {
                                    let frame = std::future::poll_fn(|task_cx| {
                                        let poll = Pin::new(&mut body).poll_frame(task_cx);
                                        if poll.is_pending() && trailers_seen {
                                            assert!(!body.is_end_stream());
                                            if let Some(signal) = parked.take() {
                                                signal
                                                    .send(&request_cx, request_cx.clone())
                                                    .unwrap();
                                            }
                                        }
                                        poll
                                    })
                                    .await;
                                    match frame {
                                        Some(Ok(Frame::Data(bytes))) => {
                                            assert!(!trailers_seen, "DATA cannot follow trailers");
                                            received.extend_from_slice(bytes.chunk());
                                        }
                                        Some(Ok(Frame::Trailers(trailers))) => {
                                            assert!(!trailers_seen, "exactly one trailer block");
                                            assert_eq!(received, payload);
                                            assert_trailer_fields(&trailers, &fields);
                                            trailers_seen = true;
                                        }
                                        Some(Err(error)) => {
                                            panic!("valid request trailers: {error}")
                                        }
                                        None => break,
                                    }
                                }
                                assert_eq!(received, payload);
                                assert!(trailers_seen);
                                assert!(parked.is_none(), "trailers must not manufacture body EOF");
                                assert!(body.queued_bytes_peak() <= QUEUE_BYTES);
                                Response::new(StatusCode::OK, received)
                            }
                        },
                    )),
                );
                let listener = bind(&cx, router, config(QUEUE_BYTES)).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 71).await;
                    let stream = open_upload(&cx, &mut owner, "/trailers", declared).await;
                    if !payload.is_empty() {
                        write_data(&cx, &mut owner, stream, payload, false).await;
                    }
                    write_trailers(&cx, &mut owner, stream, &fields, false).await;
                    let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                    assert!(!request_cx.is_cancel_requested());
                    owner
                        .connection_mut()
                        .write_stream(&cx, stream, Bytes::new(), true)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        payload,
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 4, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_trailer_backpressure_resumes_without_another_client_packet() {
            run(2, async {
                const QUEUE_BYTES: usize = 32;
                const WINDOW: u64 = 128;
                const PAYLOAD: &[u8] = b"abcdefghijklmnopqrstuvwx";
                let cx = Cx::current().unwrap();
                let fields = vec![("x-proof".to_owned(), "value".to_owned())];
                let handler_fields = fields.clone();
                let (admitted_tx, mut admitted_rx) = asupersync::channel::oneshot::channel();
                let admitted_slot = Arc::new(Mutex::new(Some(admitted_tx)));
                let (resume_tx, resume_rx) = asupersync::channel::oneshot::channel();
                let resume_slot = Arc::new(Mutex::new(Some(resume_rx)));
                let (trailers_tx, mut trailers_rx) = asupersync::channel::oneshot::channel();
                let trailers_slot = Arc::new(Mutex::new(Some(trailers_tx)));
                let router = Router::new().route(
                    "/queued-trailers",
                    post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                        move |request_cx: Cx, mut body: StreamingRawBody| {
                            let admitted = admitted_slot.lock().unwrap().take().unwrap();
                            let mut resume = resume_slot.lock().unwrap().take().unwrap();
                            let mut trailers_signal = trailers_slot.lock().unwrap().take();
                            let fields = handler_fields.clone();
                            async move {
                                admitted.send(&request_cx, ()).unwrap();
                                resume.recv(&request_cx).await.unwrap();
                                // DATA charges 24 bytes. The trailer charges 16;
                                // both cannot occupy this 32-byte queue together.
                                assert_eq!(body.queued_bytes(), PAYLOAD.len());
                                let mut received = Vec::new();
                                let mut trailers_seen = false;
                                loop {
                                    let frame = std::future::poll_fn(|task_cx| {
                                        let poll = Pin::new(&mut body).poll_frame(task_cx);
                                        if poll.is_pending() && trailers_seen {
                                            if let Some(signal) = trailers_signal.take() {
                                                signal.send(&request_cx, ()).unwrap();
                                            }
                                        }
                                        poll
                                    })
                                    .await;
                                    match frame {
                                        Some(Ok(Frame::Data(bytes))) => {
                                            assert!(!trailers_seen);
                                            received.extend_from_slice(bytes.chunk());
                                        }
                                        Some(Ok(Frame::Trailers(trailers))) => {
                                            assert!(!trailers_seen);
                                            assert_eq!(received, PAYLOAD);
                                            assert_trailer_fields(&trailers, &fields);
                                            trailers_seen = true;
                                        }
                                        Some(Err(error)) => {
                                            panic!("queued trailer failed: {error}")
                                        }
                                        None => break,
                                    }
                                }
                                assert!(trailers_seen && trailers_signal.is_none());
                                assert_eq!(received, PAYLOAD);
                                assert!(body.queued_bytes_peak() <= QUEUE_BYTES);
                                Response::new(StatusCode::OK, received)
                            }
                        },
                    )),
                );
                let mut listener_config = config(QUEUE_BYTES);
                listener_config.endpoint.connection_config.recv_window = WINDOW;
                listener_config.receive_window_bytes = WINDOW;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 72).await;
                    let stream =
                        open_upload(&cx, &mut owner, "/queued-trailers", Some(PAYLOAD.len())).await;
                    admitted_rx.recv(&cx).await.unwrap();
                    write_data(&cx, &mut owner, stream, PAYLOAD, false).await;
                    write_trailers(&cx, &mut owner, stream, &fields, false).await;
                    let sent = owner
                        .connection()
                        .inner()
                        .streams()
                        .stream(stream)
                        .unwrap()
                        .send_offset;
                    loop {
                        owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                        let credit = owner
                            .connection()
                            .inner()
                            .streams()
                            .stream(stream)
                            .unwrap()
                            .send_credit
                            .limit();
                        if credit >= sent + WINDOW {
                            break;
                        }
                    }
                    // Credit witnesses that the trailer wire bytes reached
                    // the server parser while the sole consumer was gated.
                    resume_tx.send(&cx, ()).unwrap();
                    // Do not send or receive a client packet here: consuming
                    // queued DATA alone must wake and deliver the parked trailer.
                    trailers_rx.recv(&cx).await.unwrap();
                    owner
                        .connection_mut()
                        .write_stream(&cx, stream, Bytes::new(), true)
                        .unwrap();
                    owner.flush(&cx).await.unwrap();
                    receive_response(
                        &cx,
                        &mut owner,
                        &mut session,
                        stream,
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        PAYLOAD,
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 4, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 0);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }

        #[test]
        fn authenticated_listener_oversized_request_trailers_cancel_only_the_upload() {
            failed_trailers(
                32,
                vec![(
                    "x-proof".to_owned(),
                    "012345678901234567890123456789".to_owned(),
                )],
                IncomingBodyError::TrailersTooLarge,
                asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
            );
        }

        #[test]
        fn authenticated_listener_forbidden_request_trailers_are_message_errors() {
            for (name, value) in [("content-length", "0"), ("host", "localhost")] {
                // Both fields fit the 64-byte metadata budget, so these cases
                // reach field-policy validation rather than the size rejection.
                failed_trailers(
                    64,
                    vec![(name.to_owned(), value.to_owned())],
                    IncomingBodyError::BadHeader,
                    0x10e,
                );
            }
        }

        mod live_sse {
            use super::*;
            use asupersync::channel::mpsc;
            use asupersync::web::sse::{
                SseEvent, StreamingSse, StreamingSseError, StreamingSseSource,
            };
            use asupersync::web::{
                AsyncCxFnHandler2, Http3StreamResponder, NativeH3ListenerReport, get,
            };
            use std::cell::Cell;
            use std::future::poll_fn;

            const HEARTBEAT: &[u8] = b":h3-idle\n\n";
            const DEFAULT_DATA_BYTES: usize = 64 * 1024;

            #[derive(Default)]
            struct SourceProbe {
                request: Mutex<Option<Cx>>,
                polls: AtomicUsize,
                pending: AtomicUsize,
                events: AtomicUsize,
                cancellations: AtomicUsize,
                drops: AtomicUsize,
            }

            impl SourceProbe {
                async fn wait_for(&self, ready: impl Fn(&Self) -> bool) -> Cx {
                    poll_fn(|task| {
                        if ready(self) {
                            Poll::Ready(
                                self.request.lock().unwrap().clone().expect("source created"),
                            )
                        } else {
                            task.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await
                }

                fn assert_retired(&self, polls: Option<usize>, cancellations: usize) {
                    if let Some(polls) = polls {
                        assert_eq!(self.polls.load(Ordering::SeqCst), polls);
                    }
                    assert_eq!(self.cancellations.load(Ordering::SeqCst), cancellations);
                    assert_eq!(self.drops.load(Ordering::SeqCst), 1);
                }
            }

            struct ChannelSource {
                receiver: mpsc::Receiver<SseEvent>,
                request: Cx,
                probe: Arc<SourceProbe>,
                // The native responder must accept a Send, non-Sync source.
                polls: Cell<usize>,
            }

            impl ChannelSource {
                fn new(
                    receiver: mpsc::Receiver<SseEvent>,
                    request: Cx,
                    probe: Arc<SourceProbe>,
                ) -> Self {
                    assert!(probe.request.lock().unwrap().replace(request.clone()).is_none());
                    Self {
                        receiver,
                        request,
                        probe,
                        polls: Cell::new(0),
                    }
                }
            }

            impl StreamingSseSource for ChannelSource {
                fn next_event(&mut self, _cx: &Cx) -> Result<Option<SseEvent>, StreamingSseError> {
                    panic!("HTTP/3 live SSE must use the nonblocking source poll");
                }

                fn poll_next_event(
                    &mut self,
                    cx: &Cx,
                    task: &mut Context<'_>,
                ) -> Poll<Result<Option<SseEvent>, StreamingSseError>> {
                    assert_eq!(cx.task_id(), self.request.task_id());
                    assert_eq!(cx.region_id(), self.request.region_id());
                    self.polls.set(self.polls.get() + 1);
                    self.probe.polls.store(self.polls.get(), Ordering::SeqCst);
                    match self.receiver.poll_recv(cx, task) {
                        Poll::Ready(Ok(event)) => {
                            self.probe.events.fetch_add(1, Ordering::SeqCst);
                            Poll::Ready(Ok(Some(event)))
                        }
                        Poll::Ready(Err(mpsc::RecvError::Disconnected)) => Poll::Ready(Ok(None)),
                        Poll::Ready(Err(mpsc::RecvError::Cancelled)) => {
                            Poll::Ready(Err(StreamingSseError::Cancelled))
                        }
                        Poll::Ready(Err(mpsc::RecvError::Empty)) => {
                            panic!("an idle polled receive must return Pending");
                        }
                        Poll::Pending => {
                            self.probe.pending.fetch_add(1, Ordering::SeqCst);
                            Poll::Pending
                        }
                    }
                }

                fn cancel(&mut self) {
                    self.probe.cancellations.fetch_add(1, Ordering::SeqCst);
                    self.receiver.close();
                }
            }

            impl Drop for ChannelSource {
                fn drop(&mut self) {
                    self.probe.drops.fetch_add(1, Ordering::SeqCst);
                }
            }

            fn event_handler(
                receiver: mpsc::Receiver<SseEvent>,
                probe: Arc<SourceProbe>,
                heartbeat: bool,
                event_limit: Option<usize>,
                total_limit: usize,
            ) -> impl asupersync::web::handler::Handler {
                let receiver = Mutex::new(Some(receiver));
                AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                    move |request: Cx, responder: Http3StreamResponder| {
                        let receiver = receiver.lock().unwrap().take().unwrap();
                        let source = ChannelSource::new(receiver, request, Arc::clone(&probe));
                        async move {
                            let mut stream = StreamingSse::from_source(source)
                                .max_total_bytes(total_limit)
                                .heartbeat_comment("h3-idle")
                                .heartbeat_interval(
                                    heartbeat.then_some(Duration::from_millis(10)),
                                );
                            if let Some(limit) = event_limit {
                                stream = stream.max_event_bytes(limit);
                            }
                            responder.sse(stream, NonZeroUsize::MIN)
                        }
                    },
                )
            }

            async fn open_request(
                cx: &Cx,
                owner: &mut NativeQuicUdpConnection,
                method: &str,
                path: &str,
            ) -> StreamId {
                let head = H3RequestHead::new(
                    H3PseudoHeaders {
                        method: Some(method.to_owned()),
                        scheme: Some("https".to_owned()),
                        authority: Some("localhost".to_owned()),
                        path: Some(path.to_owned()),
                        ..H3PseudoHeaders::default()
                    },
                    Vec::new(),
                )
                .unwrap();
                let stream = owner.connection_mut().open_bidi_stream(cx).unwrap();
                let mut wire = Vec::new();
                H3Frame::Headers(qpack_encode_request_field_section(&head).unwrap())
                    .encode(&mut wire)
                    .unwrap();
                owner
                    .connection_mut()
                    .write_stream(cx, stream, Bytes::from(wire), true)
                    .unwrap();
                owner.flush(cx).await.unwrap();
                stream
            }

            fn assert_sse_head(head: &H3ResponseHead) {
                assert_eq!(head.status, 200);
                for (name, value) in [
                    ("content-type", "text/event-stream"),
                    ("cache-control", "no-cache"),
                ] {
                    assert!(head.headers.iter().any(|(n, v)| n == name && v == value));
                }
                assert!(!head.headers.iter().any(|(name, _)| {
                    matches!(name.as_str(), "connection" | "transfer-encoding" | "content-length")
                }));
            }

            async fn collect_sse(
                cx: &Cx,
                owner: &mut NativeQuicUdpConnection,
                session: &mut NativeH3Session,
                stream: StreamId,
                max_data_bytes: usize,
            ) -> Vec<u8> {
                let mut head_seen = false;
                let mut body = Vec::new();
                loop {
                    owner.drive_io_once(cx, IO_TIMEOUT).await.unwrap();
                    for event in drain_h3_events(cx, session, owner.connection_mut()) {
                        match event {
                            NativeH3Event::ResponseHeaders { stream_id, head } => {
                                assert_eq!(stream_id, stream);
                                assert!(!head_seen);
                                assert_sse_head(&head);
                                head_seen = true;
                            }
                            NativeH3Event::Data { stream_id, bytes } => {
                                assert_eq!(stream_id, stream);
                                assert!(head_seen && max_data_bytes > 0);
                                assert!(bytes.len() <= max_data_bytes);
                                body.extend_from_slice(&bytes);
                            }
                            NativeH3Event::Finished { stream_id } => {
                                assert_eq!(stream_id, stream);
                                assert!(head_seen);
                                return body;
                            }
                            other => panic!("unexpected SSE response event: {other:?}"),
                        }
                    }
                }
            }

            fn assert_report(
                report: NativeH3ListenerReport,
                connections: u64,
                completed: u64,
                cancelled: u64,
            ) {
                assert_eq!(report.accepted_connections, connections);
                assert_eq!(report.completed_requests, completed);
                assert_eq!(report.cancelled_requests, cancelled);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_request_cleanups, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            }

            #[test]
            fn authenticated_router_sse_defaults_stream_heartbeats_and_split_large_events() {
                for workers in [1, 2] {
                    run(workers, async {
                        let cx = Cx::current().unwrap();
                        let (events, receiver) = mpsc::channel(2);
                        let probe = Arc::new(SourceProbe::default());
                        let first = SseEvent::default().data("tiny").id("one");
                        let second = SseEvent::default()
                            .data("x".repeat(DEFAULT_DATA_BYTES + 17))
                            .id("two");
                        let expected = format!("{first}{second}");
                        let router = Router::new()
                            .route(
                                "/events",
                                get(event_handler(
                                    receiver,
                                    Arc::clone(&probe),
                                    true,
                                    None,
                                    expected.len(),
                                )),
                            )
                            .route(
                                "/small-frames",
                                get(AsyncCxFnHandler1::<_, Http3StreamResponder>::new(
                                    |_cx: Cx, responder: Http3StreamResponder| async move {
                                        responder.sse_with_max_frame_bytes(
                                            StreamingSse::new(vec![
                                                SseEvent::default().data("λ雪\ntail"),
                                            ]),
                                            NonZeroUsize::MIN,
                                            NonZeroUsize::new(3).unwrap(),
                                        )
                                    },
                                )),
                            )
                            .route(
                                "/survivor",
                                post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                            );
                        let listener = bind(&cx, router, config(8)).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut owner, mut session) = connect(&cx, address, 91).await;
                            let stream = open_request(&cx, &mut owner, "GET", "/events").await;
                            let request = probe
                                .wait_for(|probe| probe.pending.load(Ordering::SeqCst) > 0)
                                .await;
                            assert_ne!(request.task_id(), cx.task_id());
                            assert_ne!(request.region_id(), cx.region_id());
                            let mut head_seen = false;
                            let mut body = Vec::new();
                            while body.is_empty() {
                                owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                                for event in
                                    drain_h3_events(&cx, &mut session, owner.connection_mut())
                                {
                                    match event {
                                        NativeH3Event::ResponseHeaders { stream_id, head } => {
                                            assert_eq!(stream_id, stream);
                                            assert!(!head_seen);
                                            assert_sse_head(&head);
                                            head_seen = true;
                                        }
                                        NativeH3Event::Data { stream_id, bytes } => {
                                            assert_eq!(stream_id, stream);
                                            assert!(head_seen);
                                            assert_eq!(&bytes[..], HEARTBEAT);
                                            body.extend_from_slice(&bytes);
                                        }
                                        other => panic!("idle SSE must remain open: {other:?}"),
                                    }
                                }
                            }
                            assert_eq!(probe.events.load(Ordering::SeqCst), 0);
                            assert_eq!(probe.drops.load(Ordering::SeqCst), 0);
                            events.try_send(first).unwrap();
                            events.try_send(second).unwrap();
                            drop(events);
                            let mut finished = false;
                            let mut large_data_seen = false;
                            while !finished {
                                owner.drive_io_once(&cx, IO_TIMEOUT).await.unwrap();
                                for event in
                                    drain_h3_events(&cx, &mut session, owner.connection_mut())
                                {
                                    match event {
                                        NativeH3Event::Data { stream_id, bytes } => {
                                            assert_eq!(stream_id, stream);
                                            assert!(bytes.len() <= DEFAULT_DATA_BYTES);
                                            large_data_seen |= bytes.len() > HEARTBEAT.len();
                                            body.extend_from_slice(&bytes);
                                        }
                                        NativeH3Event::Finished { stream_id } => {
                                            assert_eq!(stream_id, stream);
                                            assert!(!finished);
                                            finished = true;
                                        }
                                        other => panic!("unexpected live SSE event: {other:?}"),
                                    }
                                }
                            }
                            assert!(large_data_seen);
                            let body = String::from_utf8(body).unwrap();
                            assert_eq!(body.replace(":h3-idle\n\n", ""), expected);
                            wait_region_closed(&request).await;
                            probe.assert_retired(None, 0);
                            assert_eq!(probe.events.load(Ordering::SeqCst), 2);

                            let custom =
                                open_request(&cx, &mut owner, "GET", "/small-frames").await;
                            let body = collect_sse(&cx, &mut owner, &mut session, custom, 3).await;
                            assert_eq!(
                                body,
                                SseEvent::default().data("λ雪\ntail").to_string().as_bytes()
                            );
                            response(
                                &cx,
                                &mut owner,
                                &mut session,
                                "/survivor",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"survived",
                            )
                            .await;
                            assert!(!cx.is_cancel_requested());
                            shutdown_tx.send(&cx, ()).unwrap();
                            acknowledge_shutdown_goaway(
                                &cx, &mut owner, &mut session, custom.0 + 8, None,
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        assert_report(report.unwrap(), 1, 3, 0);
                    });
                }
            }

            #[test]
            fn authenticated_router_sse_peer_credit_bounds_source_then_reset_releases_it() {
                const WINDOW: u64 = 256;
                for workers in [1, 2] {
                    run(workers, async {
                        let cx = Cx::current().unwrap();
                        let (events, receiver) = mpsc::channel(8);
                        for _ in 0..8 {
                            events
                                .try_send(SseEvent::default().data("x".repeat(1024)))
                                .unwrap();
                        }
                        let probe = Arc::new(SourceProbe::default());
                        let router = Router::new()
                            .route(
                                "/events",
                                get(event_handler(
                                    receiver,
                                    Arc::clone(&probe),
                                    false,
                                    Some(2048),
                                    16384,
                                )),
                            )
                            .route(
                                "/survivor",
                                post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                            );
                        let mut listener_config = config(8);
                        listener_config.endpoint.max_connections = 2;
                        let listener = bind(&cx, router, listener_config).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut blocked, mut blocked_h3) = connect_with_config(
                                &cx,
                                address,
                                92,
                                NativeQuicConnectionConfig {
                                    recv_window: WINDOW,
                                    ..connection_config()
                                },
                            )
                            .await;
                            let stream = open_request(&cx, &mut blocked, "GET", "/events").await;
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
                                    "do not replenish response credit"
                                );
                                assert_eq!(state.recv_credit.limit(), WINDOW);
                                assert!(state.final_size.is_none() && state.recv_reset.is_none());
                                if WINDOW - state.recv_offset < 3 {
                                    break;
                                }
                            }
                            let request = probe
                                .wait_for(|probe| probe.events.load(Ordering::SeqCst) >= 3)
                                .await;
                            let (mut peer, mut peer_h3) = connect(&cx, address, 93).await;
                            response(
                                &cx,
                                &mut peer,
                                &mut peer_h3,
                                "/survivor",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"survived",
                            )
                            .await;
                            assert_eq!(probe.events.load(Ordering::SeqCst), 3);
                            assert_eq!(probe.drops.load(Ordering::SeqCst), 0);
                            assert!(!request.is_cancel_requested());
                            blocked
                                .connection_mut()
                                .stop_stream_receiving(
                                    &cx,
                                    stream,
                                    asupersync::http::h3_quic::H3_REQUEST_CANCELLED,
                                )
                                .unwrap();
                            blocked.flush(&cx).await.unwrap();
                            wait_region_closed(&request).await;
                            probe.assert_retired(None, 1);
                            assert_eq!(probe.events.load(Ordering::SeqCst), 3);
                            assert!(request.is_cancel_requested());
                            assert!(events.try_send(SseEvent::default().data("late")).is_err());
                            response(
                                &cx,
                                &mut peer,
                                &mut peer_h3,
                                "/survivor",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"survived",
                            )
                            .await;
                            assert!(!cx.is_cancel_requested());
                            shutdown_tx.send(&cx, ()).unwrap();
                            zip(
                                acknowledge_shutdown_goaway(
                                    &cx, &mut blocked, &mut blocked_h3, stream.0 + 4, Some(stream),
                                ),
                                acknowledge_shutdown_goaway(&cx, &mut peer, &mut peer_h3, 8, None),
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        assert_report(report.unwrap(), 2, 2, 1);
                    });
                }
            }

            #[test]
            fn authenticated_router_sse_head_and_duplicate_registration_never_poll_sources() {
                for workers in [1, 2] {
                    run(workers, async {
                        let cx = Cx::current().unwrap();
                        let (_head_events, head_receiver) = mpsc::channel(1);
                        let (_first_events, first_receiver) = mpsc::channel(1);
                        let (_second_events, second_receiver) = mpsc::channel(1);
                        let head_probe = Arc::new(SourceProbe::default());
                        let first_probe = Arc::new(SourceProbe::default());
                        let second_probe = Arc::new(SourceProbe::default());
                        let first_for_handler = Arc::clone(&first_probe);
                        let second_for_handler = Arc::clone(&second_probe);
                        let receivers = Mutex::new(Some((first_receiver, second_receiver)));
                        let router = Router::new()
                            .route(
                                "/events",
                                get(event_handler(
                                    head_receiver,
                                    Arc::clone(&head_probe),
                                    true,
                                    None,
                                    1024,
                                )),
                            )
                            .route(
                                "/duplicate",
                                get(AsyncCxFnHandler2::<
                                    _,
                                    Http3StreamResponder,
                                    Http3StreamResponder,
                                >::new(
                                    move |request: Cx,
                                          first: Http3StreamResponder,
                                          second: Http3StreamResponder| {
                                        let (first_receiver, second_receiver) =
                                            receivers.lock().unwrap().take().unwrap();
                                        let first_source = ChannelSource::new(
                                            first_receiver,
                                            request.clone(),
                                            Arc::clone(&first_for_handler),
                                        );
                                        let second_source = ChannelSource::new(
                                            second_receiver,
                                            request.clone(),
                                            Arc::clone(&second_for_handler),
                                        );
                                        async move {
                                            let response = first.sse(
                                                StreamingSse::from_source(first_source),
                                                NonZeroUsize::MIN,
                                            );
                                            let refused = second.sse(
                                                StreamingSse::from_source(second_source),
                                                NonZeroUsize::MIN,
                                            );
                                            assert_eq!(
                                                refused.status,
                                                StatusCode::INTERNAL_SERVER_ERROR
                                            );
                                            assert!(!request.is_cancel_requested());
                                            response
                                        }
                                    },
                                )),
                            )
                            .route(
                                "/survivor",
                                post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                            );
                        let listener = bind(&cx, router, config(8)).await;
                        let address = listener.local_addr();
                        let (shutdown_tx, mut shutdown_rx) =
                            asupersync::channel::oneshot::channel();
                        let serving = listener.serve_with_shutdown(&cx, async {
                            shutdown_rx.recv(&cx).await.unwrap();
                        });
                        let client = async {
                            let (mut owner, mut session) = connect(&cx, address, 94).await;
                            let head = open_request(&cx, &mut owner, "HEAD", "/events").await;
                            assert!(
                                collect_sse(&cx, &mut owner, &mut session, head, 0)
                                    .await
                                    .is_empty()
                            );
                            let request = head_probe
                                .wait_for(|probe| probe.drops.load(Ordering::SeqCst) == 1)
                                .await;
                            wait_region_closed(&request).await;
                            head_probe.assert_retired(Some(0), 1);

                            let duplicate =
                                open_request(&cx, &mut owner, "GET", "/duplicate").await;
                            receive_response(
                                &cx,
                                &mut owner,
                                &mut session,
                                duplicate,
                                &H3ResponseHead::new(
                                    500,
                                    vec![(
                                        "content-type".to_owned(),
                                        "text/plain; charset=utf-8".to_owned(),
                                    )],
                                )
                                .unwrap(),
                                b"HTTP/3 response producer registered twice",
                            )
                            .await;
                            for probe in [&first_probe, &second_probe] {
                                let request = probe
                                    .wait_for(|probe| probe.drops.load(Ordering::SeqCst) == 1)
                                    .await;
                                wait_region_closed(&request).await;
                                probe.assert_retired(Some(0), 1);
                            }
                            response(
                                &cx,
                                &mut owner,
                                &mut session,
                                "/survivor",
                                &H3ResponseHead::new(200, Vec::new()).unwrap(),
                                b"survived",
                            )
                            .await;
                            assert!(!cx.is_cancel_requested());
                            shutdown_tx.send(&cx, ()).unwrap();
                            acknowledge_shutdown_goaway(
                                &cx, &mut owner, &mut session, duplicate.0 + 8, None,
                            )
                            .await;
                        };
                        let (report, ()) = zip(serving, client).await;
                        assert_report(report.unwrap(), 1, 3, 0);
                    });
                }
            }
        }

        fn failed_trailers(
            queue_bytes: usize,
            fields: Vec<(String, String)>,
            expected_error: IncomingBodyError,
            expected_reset_code: u64,
        ) {
            run(2, async move {
                let cx = Cx::current().unwrap();
                let terminal = Arc::new(Mutex::new(None));
                let handler_terminal = Arc::clone(&terminal);
                let retired = Arc::new(AtomicUsize::new(0));
                let handler_retired = Arc::clone(&retired);
                let (parked_tx, mut parked_rx) = asupersync::channel::oneshot::channel();
                let parked_slot = Arc::new(Mutex::new(Some(parked_tx)));
                let router = Router::new()
                    .route(
                        "/invalid-trailers",
                        post(AsyncCxFnHandler1::<_, StreamingRawBody>::new(
                            move |request_cx: Cx, mut body: StreamingRawBody| {
                                let mut parked = parked_slot.lock().unwrap().take();
                                let terminal = Arc::clone(&handler_terminal);
                                let retired = Arc::clone(&handler_retired);
                                async move {
                                    let _retired = ProducerRetired(retired);
                                    let frame = std::future::poll_fn(|task_cx| {
                                        let poll = Pin::new(&mut body).poll_frame(task_cx);
                                        if poll.is_pending() {
                                            if let Some(signal) = parked.take() {
                                                signal
                                                    .send(&request_cx, request_cx.clone())
                                                    .unwrap();
                                            }
                                        }
                                        poll
                                    })
                                    .await;
                                    match frame {
                                        Some(Err(error)) => *terminal.lock().unwrap() = Some(error),
                                        other => {
                                            panic!("invalid trailer must fail the body: {other:?}")
                                        }
                                    }
                                    Response::new(StatusCode::OK, "must not be emitted")
                                }
                            },
                        )),
                    )
                    .route(
                        "/survivor",
                        post(FnHandler::new(|| Response::new(StatusCode::OK, "survived"))),
                    );
                let mut listener_config = config(queue_bytes);
                listener_config.max_concurrent_requests = 1;
                let listener = bind(&cx, router, listener_config).await;
                let address = listener.local_addr();
                let (shutdown_tx, mut shutdown_rx) = asupersync::channel::oneshot::channel();
                let serving = listener.serve_with_shutdown(&cx, async {
                    shutdown_rx.recv(&cx).await.unwrap();
                });
                let client = async {
                    let (mut owner, mut session) = connect(&cx, address, 73).await;
                    let stream = open_upload(&cx, &mut owner, "/invalid-trailers", None).await;
                    let request_cx: Cx = parked_rx.recv(&cx).await.unwrap();
                    assert!(!request_cx.is_cancel_requested());
                    write_trailers(&cx, &mut owner, stream, &fields, false).await;
                    receive_cancelled(&cx, &mut owner, &mut session, stream, expected_reset_code)
                        .await;
                    wait_region_closed(&request_cx).await;
                    assert_eq!(*terminal.lock().unwrap(), Some(expected_error));
                    assert_eq!(retired.load(Ordering::SeqCst), 1);
                    response(
                        &cx,
                        &mut owner,
                        &mut session,
                        "/survivor",
                        &H3ResponseHead::new(200, Vec::new()).unwrap(),
                        b"survived",
                    )
                    .await;
                    shutdown_tx.send(&cx, ()).unwrap();
                    acknowledge_shutdown_goaway(&cx, &mut owner, &mut session, stream.0 + 8, None)
                        .await;
                };
                let (report, ()) = zip(serving, client).await;
                let report = report.unwrap();
                assert_eq!(report.accepted_connections, 1);
                assert_eq!(report.completed_requests, 1);
                assert_eq!(report.cancelled_requests, 1);
                assert_eq!(report.refused_requests, 0);
                assert_eq!(report.failed_connections, 0);
                assert!(!report.drain_timed_out);
            });
        }
    }
}
