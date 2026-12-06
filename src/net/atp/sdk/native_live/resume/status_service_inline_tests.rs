//! Native response ownership after actual TLS authentication and request parsing.
//! The write gate witnesses a real encoded response becoming Pending; it does
//! not claim to reproduce kernel socket backpressure. Beads: bi2462.61/.62.
use super::*;
use super::super::LiveStreamCommitSink;
use crate::io::ReadBuf;
use crate::net::atp::sdk::{
    AtpSdk, NativeClientAuthorization, NativeTlsIdentity, SessionConfig,
};
use crate::net::atp::sdk::native_auth::live::{LiveStreamConfig, LiveStreamSender};
use crate::runtime::{RuntimeBuilder, yield_now};
use crate::tls::TlsConnector;
use futures_lite::future::{or, zip};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::future::Ready;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/atp_native_auth_identities.json"
    )))
    .unwrap()
}

fn certificate(name: &str) -> CertificateDer<'static> {
    let value = fixture();
    let pem = if name == "ca" {
        value["ca"].as_str()
    } else {
        value["identities"][name]["certificate"].as_str()
    }
    .unwrap();
    CertificateDer::pem_reader_iter(&mut io::BufReader::new(pem.as_bytes()))
        .next()
        .unwrap()
        .unwrap()
}

fn identity(name: &str) -> NativeTlsIdentity {
    let value = fixture();
    let pem = value["identities"][name]["key"].as_str().unwrap();
    let key = PrivateKeyDer::pem_reader_iter(&mut io::BufReader::new(pem.as_bytes()))
        .next()
        .unwrap()
        .unwrap();
    NativeTlsIdentity::new(vec![certificate(name)], key).unwrap()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate("ca")).unwrap();
    roots
}

fn authorities() -> (LiveStreamSender, LiveStreamReceiver) {
    let sdk = AtpSdk::new_in_process(SessionConfig {
        max_concurrent_transfers: 2,
        ..SessionConfig::default()
    });
    let config = LiveStreamConfig {
        epoch_bytes: 8,
        max_bytes: 1024,
        operation_timeout: Duration::from_secs(3),
    };
    let client = sdk
        .live_stream_sender(
            config.clone(),
            ServerName::try_from("localhost").unwrap(),
            roots(),
            identity("allowed"),
        )
        .unwrap();
    let policy = NativeClientAuthorization::new(
        roots(),
        [NativeClientCertificateId::from_certificate(&certificate("allowed"))],
    )
    .unwrap();
    let receiver = sdk
        .live_stream_receiver(config, identity("server"), policy)
        .unwrap();
    (client, receiver)
}

fn config() -> ResumeServiceConfig {
    ResumeServiceConfig {
        max_connections: 2,
        max_sessions: 2,
        max_sessions_per_client: 2,
        max_session_keys: 4,
        max_attempts_per_session: 4,
    }
}

struct UnexpectedSink;
impl AsyncWrite for UnexpectedSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        panic!("a status query must not write a sink")
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("a status query must not flush a sink")
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("a status query must not shut down a sink")
    }
}
impl LiveStreamCommitSink for UnexpectedSink {
    fn poll_commit(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &LiveStreamReceipt,
    ) -> Poll<io::Result<()>> {
        panic!("a status query must not commit a sink")
    }
}

fn forbidden_factory(_: Cx, _: ResumeSessionKey) -> Ready<io::Result<UnexpectedSink>> {
    panic!("a status query must not invoke the sink factory")
}

fn run(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .blocking_threads(1, 2)
    .build()
    .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(15), future)
            .await
            .expect("status ownership journey must terminate");
    }));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(started.elapsed() < Duration::from_secs(5), "status task leaked");
        runtime.block_on(yield_now());
    }
    assert!(
        runtime.task_inspector(Default::default()).list_tasks().is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
}

async fn authenticated<P: Policy>(
    cx: &Cx,
    scope: &Scope<'_, P>,
    service: &mut ResumableService<UnexpectedSink>,
    client: &LiveStreamSender,
) -> (
    Wire<TlsStream<TcpStream>>,
    u64,
    SocketAddr,
    AuthenticatedStatus,
) {
    let address = service.local_addr();
    // Stop driving the manager after real TLS, before sending the request.
    // Its owned handshake task remains blocked on the bounded request read.
    let mut peer = or(
        async {
            let mut config = (**client.connector.config()).clone();
            config.alpn_protocols = vec![RESUME_STATUS_ALPN.to_vec()];
            let connector = TlsConnector::new(config);
            let tcp = TcpStream::connect(address).await.unwrap();
            let tls = connector.connect(&client.domain, tcp).await.unwrap();
            assert_eq!(tls.alpn_protocol(), Some(RESUME_STATUS_ALPN));
            Wire::with_max_frame_size(tls, MAX_STATUS_FRAME_BYTES)
        },
        async {
            panic!(
                "no query was sent: {:?}",
                service.next_event(cx, scope, forbidden_factory).await,
            )
        },
    )
    .await;
    assert_eq!(service.in_flight(), 1);
    let mut bytes = b"ATPQRY01".to_vec();
    bytes.extend_from_slice(&[7; 32]);
    bytes.extend_from_slice(&[9; 32]);
    peer.send(FrameType::Handshake, bytes).await.unwrap();
    // Collect the actual completed authentication/request worker without routing
    // it yet. This gives a precise policy-change and response-injection boundary.
    let finished = poll_fn(|ctx| service.poll_finished(ctx)).await;
    let auth = match finished.kind {
        FinishedKind::Handshake(Ok(Ok(AuthenticatedRequest::Status(auth)))) => auth,
        _ => panic!("expected the actual authenticated status request"),
    };
    assert_eq!(
        auth.key.client,
        NativeClientCertificateId::from_certificate(&certificate("allowed")),
    );
    assert_eq!(auth.key.nonce, [9; 32]);
    assert_eq!(service.in_flight(), 0);
    assert_eq!((service.resident_sessions(), service.retained_keys()), (0, 0));
    (peer, finished.connection, finished.address, auth)
}

#[derive(Default)]
struct GateProbe {
    parked: AtomicBool,
    dropped: AtomicBool,
}

struct GateStream {
    tls: TlsStream<TcpStream>,
    probe: Arc<GateProbe>,
}

impl AsyncRead for GateStream {
    fn poll_read(
        self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_read(ctx, buffer)
    }
}

impl AsyncWrite for GateStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        use crate::codec::Decoder;
        use crate::net::atp::protocol::codec::AtpFrameCodec;
        let mut encoded = crate::bytes::BytesMut::from(bytes);
        let frame = AtpFrameCodec::with_max_frame_size(MAX_STATUS_FRAME_BYTES as u64)
            .decode(&mut encoded)
            .unwrap()
            .expect("first response write contains the canonical frame");
        assert!(encoded.is_empty());
        assert_eq!(frame.frame_type(), FrameType::HandshakeAck);
        assert_eq!(&frame.payload()[..8], b"ATPSTS01");
        self.probe.parked.store(true, Ordering::SeqCst);
        // No self-wake and no transport wake. The bounded producer's registered
        // cancellation waker must bring this real task back to its checkpoint.
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("parked response write cannot reach flush")
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("status response does not implicitly shut down a stream")
    }
}

impl Drop for GateStream {
    fn drop(&mut self) {
        self.probe.dropped.store(true, Ordering::SeqCst);
    }
}

#[test]
fn status_response_cancellation_and_revocation_drain_the_started_native_job() {
    for workers in [1, 2] {
        for revoke in [false, true] {
            run(workers, async move {
                let cx = Cx::current().unwrap();
                let scope = cx.scope();
                let (client, receiver) = authorities();
                let mut service = receiver
                    .bind_resumable_service_with_status::<UnexpectedSink>(
                        &cx, "127.0.0.1:0".parse().unwrap(), config(),
                    )
                    .await
                    .unwrap();
                let (mut peer, connection, address, auth) =
                    authenticated(&cx, &scope, &mut service, &client).await;
                let key = auth.key;
                let report = service.status_snapshot(key);
                assert_eq!(report.as_ref().unwrap().state, ResumeStatusState::Unknown);
                let bytes = status::encode_response(&auth.request, report.as_ref().ok());
                assert!(auth.wire.buffer.is_empty());
                let probe = Arc::new(GateProbe::default());
                let wire = Wire::with_max_frame_size(
                    GateStream { tls: auth.wire.stream, probe: Arc::clone(&probe) },
                    MAX_STATUS_FRAME_BYTES,
                );
                service.spawn_status_response(
                    &cx, &scope, connection, address,
                    StatusResponse { key, wire, bytes, report, capacity: auth._capacity },
                ).unwrap();
                crate::time::timeout(cx.now(), Duration::from_secs(3), async {
                    while !probe.parked.load(Ordering::SeqCst) {
                        yield_now().await;
                    }
                }).await.expect("response must actually park before cancellation");
                assert_eq!(service.in_flight(), 1);
                assert_eq!(receiver.active_streams(), config().max_sessions);
                assert!(!probe.dropped.load(Ordering::SeqCst));
                let reason = CancelReason::user("cancel witnessed status response");
                if revoke {
                    let revocation = service.revoke_session(key, reason.clone()).unwrap();
                    assert_eq!(revocation.signalled_connections, 1);
                    assert_eq!(revocation.retained_sessions, 0);
                } else {
                    service.cancel(reason.clone());
                }
                let event = service.drain_next_event().await.unwrap();
                let completion = match event {
                    ResumeServiceEvent::Status(completion) => completion,
                    _ => panic!("expected owned response result"),
                };
                match completion.outcome {
                    Err(ResumeStatusError::Transfer(LiveStreamError::Cancelled(Some(actual)))) => {
                        assert_eq!(actual, reason);
                    }
                    other => panic!("checkpoint must retain the typed cancellation: {other:?}"),
                }
                assert_eq!(completion.session, Some(key));
                assert!(probe.dropped.load(Ordering::SeqCst));
                assert_eq!(service.in_flight(), 0);
                assert!(service.is_drained());
                assert_eq!(receiver.active_streams(), 0);
                assert!(service.drain_next_event().await.is_none());
                assert!(peer.receive().await.is_err(), "no response bytes passed the gate");
            });
        }
    }
}

#[test]
fn status_policy_is_rechecked_after_the_authenticated_request_is_collected() {
    for entire_client in [false, true] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let (client, receiver) = authorities();
            let mut service = receiver
                .bind_resumable_service_with_status::<UnexpectedSink>(
                    &cx, "127.0.0.1:0".parse().unwrap(), config(),
                )
                .await
                .unwrap();
            let (mut peer, connection, address, auth) =
                authenticated(&cx, &scope, &mut service, &client).await;
            if entire_client {
                let revoked = service.revoke_client(
                    auth.key.client, CancelReason::user("policy changed after authentication"),
                ).unwrap();
                assert!(revoked.newly_revoked);
                assert_eq!(revoked.signalled_connections, 0);
                assert_eq!(revoked.retained_sessions, 0);
            } else {
                let revoked = service.revoke_session(
                    auth.key, CancelReason::user("policy changed after authentication"),
                ).unwrap();
                assert!(revoked.newly_revoked);
                assert_eq!(revoked.signalled_connections, 0);
                assert_eq!(revoked.retained_sessions, 0);
            }
            service.route_status(&cx, &scope, connection, address, auth).unwrap();
            let (response, event) = zip(
                peer.receive(),
                service.next_event(&cx, &scope, forbidden_factory),
            ).await;
            let response = response.unwrap();
            assert_eq!(response.frame_type(), FrameType::HandshakeAck);
            assert_eq!(response.payload().len(), 74);
            assert_eq!(&response.payload()[72..], &[4, 0]);
            let completion = match event.unwrap().unwrap() {
                ResumeServiceEvent::Status(completion) => completion,
                _ => panic!("expected status policy refusal"),
            };
            assert!(matches!(completion.outcome, Err(ResumeStatusError::Denied)));
            assert_eq!((service.resident_sessions(), service.retained_keys()), (0, 0));
            assert!(service.drain_next_event().await.is_none());
            assert_eq!(receiver.active_streams(), 0);
        });
    }
}
