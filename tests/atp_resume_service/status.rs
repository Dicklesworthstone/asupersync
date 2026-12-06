//! Real mTLS status exchanges using the shared service's existing native fixture.
//! Beads: asupersync-bi2462.61/.62. No registry model substitutes for routing.
use super::*;
use asupersync::net::TcpListener;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::service::{
    ResumeServiceEvent, ResumeStatusCompletion,
};
use asupersync::net::atp::sdk::native_auth::live::commit::resume::status::{
    RESUME_STATUS_ALPN, ResumeStatusError, ResumeStatusState,
};
use asupersync::tls::TlsAcceptor;

fn status(event: ResumeServiceEvent) -> ResumeStatusCompletion {
    match event {
        ResumeServiceEvent::Status(completion) => completion,
        other => panic!("expected a distinct status result: {other:?}"),
    }
}

async fn status_wire(address: SocketAddr, client: &str) -> Wire {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_client_auth_cert(vec![certificate(client)], key(client))
    .unwrap();
    config.alpn_protocols = vec![RESUME_STATUS_ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    let tcp = TcpStream::connect(address).await.unwrap();
    let tls = TlsConnector::new(config)
        .connect("localhost", tcp)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(RESUME_STATUS_ALPN));
    Wire {
        tls,
        codec: AtpFrameCodec::with_max_frame_size(512),
        buffer: BytesMut::new(),
    }
}

fn request(nonce: [u8; 32]) -> Vec<u8> {
    let mut bytes = b"ATPQRY01".to_vec();
    bytes.extend_from_slice(&[17; 32]);
    bytes.extend_from_slice(&nonce);
    bytes
}

#[test]
fn authenticated_status_is_owner_bound_and_never_repeats_transfer_effects() {
    for workers in [1, 2] {
        run(workers, async {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let receive = receiver(true);
            let mut service = receive
                .bind_resumable_service_with_status::<Sink>(
                    &cx, "127.0.0.1:0".parse().unwrap(), limits(),
                )
                .await
                .unwrap();
            let address = service.local_addr();
            let store = Store::default();
            let first = sender("allowed");
            let second = sender("unlisted");
            let mut a = first
                .resumable_reader(&cx, address, b"first private bytes".as_slice(), 4)
                .unwrap();
            let mut b = second
                .resumable_reader(&cx, address, b"second private bytes".as_slice(), 4)
                .unwrap();
            let nonce_a = a.stream_nonce();
            let nonce_b = b.stream_nonce();
            let ((sent_a, sent_b), completions) =
                zip(zip(a.send(&cx), b.send(&cx)), async {
                    let a = service.next(&cx, &scope, store.factory()).await.unwrap().unwrap();
                    let b = service.next(&cx, &scope, store.factory()).await.unwrap().unwrap();
                    [a, b]
                })
                .await;
            let receipt_a = sent_a.outcome.unwrap();
            let receipt_b = sent_b.outcome.unwrap();
            assert_eq!(receipt_a.prefix.stream_nonce, nonce_a);
            assert_eq!(receipt_b.prefix.stream_nonce, nonce_b);
            for completion in completions {
                assert!(transfer(completion.outcome).outcome.is_ok());
            }
            let key_a = ResumeSessionKey { client: id("allowed"), nonce: nonce_a };
            let key_b = ResumeSessionKey { client: id("unlisted"), nonce: nonce_b };
            for (client, nonce, expected) in [
                (&first, nonce_a, Some(&receipt_a)),
                (&second, nonce_a, None),
                (&second, nonce_b, Some(&receipt_b)),
                (&first, nonce_a, Some(&receipt_a)),
            ] {
                let (reply, event) = zip(
                    client.query_session_status(&cx, address, nonce),
                    service.next_event(&cx, &scope, store.factory()),
                )
                .await;
                let reply = reply.unwrap();
                let observed = status(event.unwrap().unwrap()).outcome.unwrap();
                assert_eq!(reply.state, observed.state);
                assert_eq!(reply.stream_nonce, nonce);
                match expected {
                    Some(receipt) => {
                        assert_eq!(reply.state, ResumeStatusState::Idle);
                        let snapshot = reply.snapshot.unwrap();
                        assert_eq!(snapshot.completed.as_ref(), Some(receipt));
                        assert_eq!(snapshot.attempts, 1);
                        assert_eq!(snapshot.sink_written_bytes, receipt.prefix.bytes);
                        assert!(!snapshot.failed);
                    }
                    None => {
                        assert_eq!(reply.state, ResumeStatusState::Unknown);
                        assert!(reply.snapshot.is_none());
                    }
                }
                assert_eq!((service.resident_sessions(), service.retained_keys()), (2, 2));
                assert_eq!(store.calls.load(Ordering::SeqCst), 2);
                assert_eq!(store.get(&key_a).commits.load(Ordering::SeqCst), 1);
                assert_eq!(store.get(&key_b).commits.load(Ordering::SeqCst), 1);
            }
            assert_eq!(*store.get(&key_a).bytes.lock().unwrap(), b"first private bytes");
            assert_eq!(*store.get(&key_b).bytes.lock().unwrap(), b"second private bytes");
            service.retire(&key_a).unwrap();
            let (reply, event) = zip(
                first.query_session_status(&cx, address, nonce_a),
                service.next_event(&cx, &scope, store.factory()),
            )
            .await;
            let reply = reply.unwrap();
            assert_eq!(reply.state, ResumeStatusState::Retired);
            assert_eq!(reply.snapshot.unwrap().completed.as_ref(), Some(&receipt_a));
            assert!(status(event.unwrap().unwrap()).outcome.is_ok());
            assert_eq!((service.resident_sessions(), service.retained_keys()), (1, 2));
            assert_eq!(store.calls.load(Ordering::SeqCst), 2);
            assert!(service.drain_next_event().await.is_none());
            assert!(service.is_drained());
            assert_eq!(receive.active_streams(), 0);
        });
    }
}

#[test]
fn status_requires_opt_in_and_an_allowed_tls_identity_before_any_factory() {
    for enabled in [false, true] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let receive = receiver(false);
            let address = "127.0.0.1:0".parse().unwrap();
            let mut service = if enabled {
                receive.bind_resumable_service_with_status::<Sink>(&cx, address, limits()).await
            } else {
                receive.bind_resumable_service::<Sink>(&cx, address, limits()).await
            }
            .unwrap();
            let client = sender(if enabled { "unlisted" } else { "allowed" });
            let store = Store::default();
            let (reply, event) = zip(
                client.query_session_status(&cx, service.local_addr(), [23; 32]),
                service.next_event(&cx, &scope, store.factory()),
            )
            .await;
            let event = event.unwrap().unwrap();
            let ResumeServiceEvent::Transfer(completion) = event else {
                panic!("authentication refusal must remain a connection rejection");
            };
            let tls_refused = matches!(
                &reply,
                Err(ResumeStatusError::Transfer(LiveStreamError::Tls(_)))
            ) || matches!(
                &completion.outcome,
                ResumeServiceOutcome::Rejected(ResumeServiceRejection::Connection(
                    ResumeError::Transfer(LiveStreamError::Tls(_))
                ))
            );
            assert!(reply.is_err(), "an unauthenticated query must fail");
            assert!(matches!(
                &completion.outcome,
                ResumeServiceOutcome::Rejected(_)
            ));
            assert!(
                tls_refused,
                "expected a real TLS refusal, not a timeout: {reply:?}, {completion:?}"
            );
            assert_eq!(client.active_streams(), 0);
            assert_eq!((service.resident_sessions(), service.retained_keys()), (0, 0));
            assert_eq!(store.calls.load(Ordering::SeqCst), 0);
            assert!(service.drain_next_event().await.is_none());
            assert_eq!(receive.active_streams(), 0);
        });
    }
}

#[test]
fn status_observes_active_sessions_and_does_not_convert_prefixes_to_completion() {
    run(2, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let receive = receiver(false);
        let mut service = receive
            .bind_resumable_service_with_status::<Sink>(
                &cx, "127.0.0.1:0".parse().unwrap(), limits(),
            )
            .await
            .unwrap();
        let address = service.local_addr();
        let store = Store::default();
        let client = sender("allowed");
        let (reply, events) = zip(
            async {
                let mut wire = Wire::connect(address, "allowed").await;
                let mut model = Model::new(31);
                model.hello(&mut wire, false).await;
                let epoch = model.epoch(b"prefix");
                wire.send(FrameType::ObjectData, epoch).await;
                assert_eq!(wire.read(FrameType::Control).await.unwrap(), model.prefix);
                let reply = client
                    .query_session_status(&cx, address, [31; 32])
                    .await
                    .unwrap();
                drop(wire);
                reply
            },
            async {
                let a = service.next_event(&cx, &scope, store.factory()).await.unwrap().unwrap();
                let b = service.next_event(&cx, &scope, store.factory()).await.unwrap().unwrap();
                [a, b]
            },
        )
        .await;
        assert_eq!(reply.state, ResumeStatusState::Active);
        assert!(reply.snapshot.is_none(), "first active attempt has no collected snapshot");
        let mut queries = 0;
        let mut transfers = 0;
        for event in events {
            match event {
                ResumeServiceEvent::Status(result) => {
                    assert_eq!(result.outcome.unwrap().state, ResumeStatusState::Active);
                    queries += 1;
                }
                ResumeServiceEvent::Transfer(result) => {
                    let report = transfer(result.outcome);
                    assert!(report.outcome.is_err());
                    assert!(report.completed.is_none());
                    assert_eq!(report.prefix.unwrap().bytes, 6);
                    transfers += 1;
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!((queries, transfers), (1, 1));
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.get(&session("allowed", 31)).commits.load(Ordering::SeqCst), 0);
        assert_eq!(service.session_snapshot(&session("allowed", 31)).unwrap().attempts, 1);
        assert!(service.drain_next_event().await.is_none());
    });
}

#[test]
fn status_rechecks_session_and_client_denials_after_tls_authentication() {
    for entire_client in [false, true] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let receive = receiver(true);
            let mut service = receive
                .bind_resumable_service_with_status::<Sink>(
                    &cx, "127.0.0.1:0".parse().unwrap(), limits(),
                )
                .await
                .unwrap();
            let address = service.local_addr();
            let store = Store::default();
            // Complete real mTLS before policy changes. The service owns a
            // pending request worker; its TLS verifier already accepted us.
            let mut wire = or(status_wire(address, "allowed"), async {
                panic!(
                    "no complete request was sent: {:?}",
                    service.next_event(&cx, &scope, store.factory()).await,
                )
            })
            .await;
            assert_eq!(service.in_flight(), 1);
            if entire_client {
                let revoked = service.revoke_client(
                    id("allowed"), CancelReason::user("status client revoked"),
                ).unwrap();
                assert!(revoked.newly_revoked);
                assert_eq!(revoked.signalled_connections, 0);
                assert_eq!(revoked.retained_sessions, 0);
            } else {
                let revoked = service.revoke_session(
                    session("allowed", 41), CancelReason::user("status nonce revoked"),
                ).unwrap();
                assert!(revoked.newly_revoked);
                assert_eq!(revoked.signalled_connections, 0);
                assert_eq!(revoked.retained_sessions, 0);
            }
            let (response, event) = zip(
                async {
                    wire.send(FrameType::Handshake, request([41; 32])).await;
                    wire.read(FrameType::HandshakeAck).await.unwrap()
                },
                service.next_event(&cx, &scope, store.factory()),
            )
            .await;
            assert_eq!(&response[..8], b"ATPSTS01");
            assert_eq!(&response[8..40], &[17; 32]);
            assert_eq!(&response[40..72], &[41; 32]);
            assert_eq!(&response[72..], &[4, 0], "denial contains no registry metadata");
            assert!(matches!(
                status(event.unwrap().unwrap()).outcome,
                Err(ResumeStatusError::Denied),
            ));
            let other = sender("unlisted");
            let (reply, event) = zip(
                other.query_session_status(&cx, address, [41; 32]),
                service.next_event(&cx, &scope, store.factory()),
            )
            .await;
            assert_eq!(reply.unwrap().state, ResumeStatusState::Unknown);
            assert!(status(event.unwrap().unwrap()).outcome.is_ok());
            assert_eq!(store.calls.load(Ordering::SeqCst), 0);
            assert_eq!((service.resident_sessions(), service.retained_keys()), (0, 0));
            assert!(service.drain_next_event().await.is_none());
            assert_eq!(receive.active_streams(), 0);
        });
    }
}

#[test]
fn malformed_and_oversized_status_requests_do_not_admit_session_keys() {
    run(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let receive = receiver(false);
        let mut service = receive
            .bind_resumable_service_with_status::<Sink>(
                &cx, "127.0.0.1:0".parse().unwrap(), limits(),
            )
            .await
            .unwrap();
        let address = service.local_addr();
        let store = Store::default();
        for malformed in [vec![0; 71], vec![0; 513], request([51; 32])] {
            let wrong_kind = malformed.len() == 72;
            let (_, event) = zip(
                async {
                    let mut wire = status_wire(address, "allowed").await;
                    wire.send(
                        if wrong_kind { FrameType::ObjectData } else { FrameType::Handshake },
                        malformed,
                    )
                    .await;
                    assert!(wire.read(FrameType::HandshakeAck).await.is_err());
                },
                service.next_event(&cx, &scope, store.factory()),
            )
            .await;
            assert!(status(event.unwrap().unwrap()).outcome.is_err());
            assert_eq!((service.resident_sessions(), service.retained_keys()), (0, 0));
        }
        assert_eq!(store.calls.load(Ordering::SeqCst), 0);
        assert!(service.drain_next_event().await.is_none());
    });
}

#[test]
fn public_status_client_rejects_wrong_response_correlation_over_real_mtls() {
    for offset in [8, 40] {
        run(1, async move {
            let cx = Cx::current().unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots()), Arc::clone(&provider),
            )
            .build()
            .unwrap();
            let mut config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![certificate("server")], key("server"))
                .unwrap();
            config.alpn_protocols = vec![RESUME_STATUS_ALPN.to_vec()];
            config.send_tls13_tickets = 0;
            let acceptor = TlsAcceptor::new(config);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = sender("allowed");
            let (reply, ()) = zip(
                client.query_session_status(&cx, address, [61; 32]),
                async {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(tcp).await.unwrap();
                    assert!(tls.peer_leaf_certificate_der().is_some());
                    let mut wire = Wire {
                        tls,
                        codec: AtpFrameCodec::with_max_frame_size(512),
                        buffer: BytesMut::new(),
                    };
                    let request = wire.read(FrameType::Handshake).await.unwrap();
                    assert_eq!(request.len(), 72);
                    let mut response = b"ATPSTS01".to_vec();
                    response.extend_from_slice(&request[8..]);
                    response.extend_from_slice(&[0, 0]);
                    response[offset] ^= 1;
                    wire.send(FrameType::HandshakeAck, response).await;
                },
            )
            .await;
            assert!(matches!(
                reply,
                Err(ResumeStatusError::Protocol("response correlation mismatch")),
            ));
            assert_eq!(client.active_streams(), 0);
        });
    }
}
