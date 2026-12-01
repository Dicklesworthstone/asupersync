//! Inbound quotas through the actual V3 mTLS service, independent of outbound gates.
#![cfg(all(
    feature = "tls",
    feature = "test-internals",
    not(target_arch = "wasm32")
))]

use asupersync::cx::ChildRegionSpec;
use asupersync::distributed::remote_owned::{
    RemoteAdmissionLimits, RemoteAdmissionUsage, RemotePeerLimits, RemoteServiceAdmission,
};
use asupersync::distributed::{HasSchema, SchemaDescriptor};
use asupersync::remote::{
    ComputationName, IdempotencyKey, NodeId, RemoteComputationClient,
    RemoteComputationClientConfig, RemoteComputationRegistry, RemoteComputationService,
    RemoteComputationServiceConfig, RemoteComputationServiceHandle, RemoteComputationSessionStart,
    RemoteInput, RemoteOutcome, RemotePeerAdmissionPolicy, RemotePeerHello, RemoteProtocolVersion,
    RemoteServiceSessionEvent, RemoteServiceWireOutcome, RemoteServiceWireRequest,
    RemoteServiceWireResponse, RemoteTaskId, SpawnRequest,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::sync::Notify;
use asupersync::tls::{
    Certificate, CertificateChain, CertificatePin, CertificatePinSet, ClientAuth, PrivateKey,
    RootCertStore, TlsAcceptorBuilder, TlsConnectorBuilder,
};
use asupersync::{Cx, types::CancelReason};
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

const NAMES: [&str; 2] = ["echo", "wait"];
struct Bytes;
impl HasSchema for Bytes {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("inbound-native.bytes.v1")
    }
}
#[derive(Default)]
struct Witness {
    parked: AtomicBool,
    cancelled: AtomicBool,
    release: AtomicBool,
    dropped: AtomicBool,
    factories: AtomicUsize,
    changed: Notify,
}
impl Witness {
    fn release(&self) {
        self.release.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}
struct Retire(Arc<Witness>);
impl Drop for Retire {
    fn drop(&mut self) {
        self.0.dropped.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}
struct Stop {
    service: RemoteComputationServiceHandle,
    witness: Arc<Witness>,
}
impl Drop for Stop {
    fn drop(&mut self) {
        self.witness.release();
        let _ = self.service.begin_drain();
    }
}

fn wire(
    cx: &Cx,
    hello: &RemotePeerHello,
    name: &str,
    bytes: &[u8],
    key: u128,
) -> RemoteServiceWireRequest {
    RemoteServiceWireRequest::from_spawn_request(
        hello.clone(),
        &SpawnRequest {
            remote_task_id: RemoteTaskId::next(),
            computation: ComputationName::new(name),
            input: RemoteInput::new(bytes.to_vec()),
            lease: Duration::from_secs(20),
            idempotency_key: IdempotencyKey::from_raw(key),
            budget: None,
            origin_node: hello.peer_node().clone(),
            origin_region: cx.region_id(),
            origin_task: cx.task_id(),
        },
    )
    .unwrap()
}
async fn call(
    cx: &Cx,
    client: &RemoteComputationClient,
    hello: &RemotePeerHello,
    bytes: &[u8],
    key: u128,
) -> RemoteServiceWireResponse {
    client
        .call(cx, &wire(cx, hello, "echo", bytes, key))
        .await
        .unwrap()
}
fn success(response: RemoteServiceWireResponse, expected: &[u8]) {
    assert!(matches!(response,
        RemoteServiceWireResponse::Outcome { outcome: RemoteServiceWireOutcome::Success(bytes), .. }
        if bytes == expected));
}
fn refused(response: RemoteServiceWireResponse, diagnostic: &str) {
    assert!(matches!(response,
        RemoteServiceWireResponse::Outcome { outcome: RemoteServiceWireOutcome::Failed(message), .. }
        if message == diagnostic));
}

#[derive(Clone, Copy)]
enum Case {
    Cancel,
    Disconnect,
    Limits,
    Cached,
}

fn exercise(workers: usize, case: Case) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .unwrap()
    };
    let witness = Arc::new(Witness::default());
    let admission = RemoteServiceAdmission::new(
        RemoteAdmissionLimits {
            max_peers: 2,
            max_in_flight: 2,
            max_input_bytes: 64,
        },
        ["a", "b"].map(|peer| {
            (
                NodeId::new(peer),
                RemotePeerLimits {
                    max_in_flight: 1,
                    max_input_bytes: 32,
                    max_request_bytes: 32,
                },
            )
        }),
    )
    .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let mut registry = RemoteComputationRegistry::new();
        let seen = Arc::clone(&witness);
        admission.register::<Bytes, Bytes, _, _>(&mut registry, "echo", ChildRegionSpec::inherit(), move |_, invocation| {
            seen.factories.fetch_add(1, Ordering::SeqCst);
            async move { Ok(RemoteOutcome::Success(invocation.into_request().input.into_data())) }
        }).unwrap();
        let seen = Arc::clone(&witness);
        admission.register::<Bytes, Bytes, _, _>(&mut registry, "wait", ChildRegionSpec::inherit(), move |body, _| {
            let seen = Arc::clone(&seen);
            seen.factories.fetch_add(1, Ordering::SeqCst);
            async move {
                let _retire = Retire(Arc::clone(&seen));
                let mut cancel = std::pin::pin!(body.cancelled());
                poll_fn(|task| {
                    let state = cancel.as_mut().poll(task);
                    if state.is_pending() && !seen.parked.swap(true, Ordering::AcqRel) { seen.changed.notify_waiters(); }
                    state
                }).await;
                assert!(body.checkpoint().is_err());
                seen.cancelled.store(true, Ordering::Release); seen.changed.notify_waiters();
                seen.changed.wait_until(|| seen.release.load(Ordering::Acquire)).await;
                // A late value is deliberately returned. The adapter must not
                // mistake this for uncancelled execution success.
                Ok(RemoteOutcome::Success(b"too late".to_vec()))
            }
        }).unwrap();

        let cert = Certificate::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap().remove(0);
        let chain = CertificateChain::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap();
        let key = PrivateKey::from_pem(include_bytes!("fixtures/tls/server.key")).unwrap();
        let mut roots = RootCertStore::empty(); roots.add(&cert).unwrap();
        let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone()).client_auth(ClientAuth::Required(roots)).build().unwrap();
        let mut pins = CertificatePinSet::new(); pins.add(CertificatePin::compute_spki_sha256(&cert).unwrap());
        let connector = TlsConnectorBuilder::new().add_root_certificate(&cert).identity(chain, key)
            .with_certificate_pins(pins.clone()).build().unwrap();
        let mut policy = RemotePeerAdmissionPolicy::new(RemoteProtocolVersion::V3, registry.schema_registry().clone());
        // Logical identities deliberately share the fixture certificate. This
        // tests separately provisioned quotas, not independent production PKI.
        for peer in ["a", "b", "unbudgeted"] { policy.grant_tls_peer(NodeId::new(peer), pins.clone(), NAMES).unwrap(); }
        let mut legacy = RemoteComputationRegistry::new();
        for name in NAMES {
            legacy.register::<Bytes, Bytes, _, _>(name, |_, _| async { Ok(RemoteOutcome::Success(Vec::new())) }).unwrap();
        }
        let legacy_policy = RemotePeerAdmissionPolicy::new(RemoteProtocolVersion::V3, legacy.schema_registry().clone());
        let a = legacy_policy.hello_for(NodeId::new("a"));
        let b = legacy_policy.hello_for(NodeId::new("b"));
        assert_eq!(registry.schema_registry().fingerprint(), legacy.schema_registry().fingerprint());
        let service = RemoteComputationService::bind("127.0.0.1:0", acceptor, policy, registry,
            RemoteComputationServiceConfig::new().with_max_connections(Some(8))
                .with_drain_timeout(Duration::from_secs(3))).await.unwrap();
        let address = service.local_addr().unwrap(); let operator = service.handle();
        let _stop = Stop { service: operator.clone(), witness: Arc::clone(&witness) };
        let mut serving = cx.spawn(move |server| async move { service.run(&server).await }).unwrap();
        let client = RemoteComputationClient::new(address, "localhost", connector,
            RemoteComputationClientConfig::new().with_max_attempts(1)
                .with_connect_timeout(Duration::from_secs(2)).with_attempt_timeout(Duration::from_secs(8))).unwrap();

        match case {
            Case::Limits => {
                refused(call(&cx, &client, &a, &[7; 33], 1).await,
                    "remote service admission refused: remote request payload exceeds its admission limit");
                let unknown = legacy_policy.hello_for(NodeId::new("unbudgeted"));
                refused(call(&cx, &client, &unknown, b"x", 2).await,
                    "remote service admission refused: remote admission peer is not configured");
                assert_eq!(witness.factories.load(Ordering::SeqCst), 0, "authenticated refusals precede user factory");
                success(call(&cx, &client, &a, &[8; 32], 3).await, &[8; 32]);
                assert_eq!(witness.factories.load(Ordering::SeqCst), 1);
            }
            Case::Cached => {
                let first = wire(&cx, &a, "echo", b"saved", 17);
                success(client.call(&cx, &first).await.unwrap(), b"saved");
                assert_eq!(witness.factories.load(Ordering::SeqCst), 1);
                assert!(admission.close_admission());
                // A retained V3 terminal is not a new execution. Closing new
                // admission must neither run the factory nor erase that reply.
                let retry = wire(&cx, &a, "echo", b"saved", 17);
                success(client.call(&cx, &retry).await.unwrap(), b"saved");
                assert_eq!(witness.factories.load(Ordering::SeqCst), 1);
                refused(call(&cx, &client, &a, b"new", 18).await,
                    "remote service admission refused: remote executor admission is closed");
            }
            Case::Cancel | Case::Disconnect => {
                let request = wire(&cx, &a, "wait", &[1; 8], 21);
                let mut session = match client.start_session(&cx, &request).await.unwrap() {
                    RemoteComputationSessionStart::Running(session) => session,
                    RemoteComputationSessionStart::Terminal(response) => panic!("expected running V3 session: {response:?}"),
                    _ => panic!("unexpected session start variant"),
                };
                asupersync::time::timeout(cx.now(), Duration::from_secs(3),
                    witness.changed.wait_until(|| witness.parked.load(Ordering::Acquire))).await.expect("actual parked handler");
                assert_eq!(admission.usage(), RemoteAdmissionUsage { in_flight: 1, input_bytes: 8 });
                assert!(matches!(session.renew_lease(&cx, Duration::from_secs(20)).await.unwrap(),
                    RemoteServiceSessionEvent::LeaseRenewed { .. }), "renewal needs no execution slot");
                refused(call(&cx, &client, &a, b"x", 22).await,
                    "remote service admission refused: remote peer invocation limit reached");
                success(call(&cx, &client, &b, b"peer b", 23).await, b"peer b");
                assert_eq!(witness.factories.load(Ordering::SeqCst), 2);
                if matches!(case, Case::Cancel) {
                    let mut cancelling = Box::pin(session.cancel(&cx, CancelReason::user("inbound native cancellation")));
                    let mut observed = Box::pin(witness.changed.wait_until(|| witness.cancelled.load(Ordering::Acquire)));
                    asupersync::time::timeout(cx.now(), Duration::from_secs(3), poll_fn(|task| {
                        assert!(cancelling.as_mut().poll(task).is_pending(), "terminal reply preceded deliberately withheld cleanup");
                        observed.as_mut().poll(task)
                    })).await.expect("V3 Cancel progresses at peer capacity");
                    drop(observed);
                    assert_eq!(admission.usage(), RemoteAdmissionUsage { in_flight: 1, input_bytes: 8 });
                    refused(call(&cx, &client, &a, b"x", 24).await,
                        "remote service admission refused: remote peer invocation limit reached");
                    witness.release();
                    let response = cancelling.await.unwrap();
                    assert!(matches!(response, RemoteServiceWireResponse::Outcome {
                        outcome: RemoteServiceWireOutcome::Cancelled(_), ..
                    }), "late handler Success must not escape cancellation");
                } else {
                    drop(session); // Close actual TCP/TLS ownership, not a mock signal.
                    asupersync::time::timeout(cx.now(), Duration::from_secs(3),
                        witness.changed.wait_until(|| witness.cancelled.load(Ordering::Acquire))).await.expect("disconnect reaches handler cancellation");
                    assert_eq!(admission.usage(), RemoteAdmissionUsage { in_flight: 1, input_bytes: 8 });
                    refused(call(&cx, &client, &a, b"x", 24).await,
                        "remote service admission refused: remote peer invocation limit reached");
                    success(call(&cx, &client, &b, b"alive", 25).await, b"alive");
                    witness.release();
                }
                asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
                    while admission.usage().in_flight != 0 {
                        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                    }
                }).await.expect("server owned cleanup returns admission");
                assert!(witness.dropped.load(Ordering::Acquire));
                success(call(&cx, &client, &a, b"again", 26).await, b"again");
            }
        }
        assert_eq!(admission.usage(), RemoteAdmissionUsage::default());
        assert!(!cx.is_cancel_requested());
        let _ = operator.begin_drain();
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), serving.join(&cx)).await
            .expect("service drain timeout").expect("service task").expect("service result");
        assert_eq!(operator.active_connections(), 0);
    });
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}

#[test]
fn mtls_cancel_and_renewal_progress_at_capacity_until_handler_cleanup_finishes() {
    for workers in [1, 2] {
        exercise(workers, Case::Cancel);
    }
}
#[test]
fn mtls_disconnect_does_not_recycle_a_peer_slot_during_owned_cleanup() {
    for workers in [1, 2] {
        exercise(workers, Case::Disconnect);
    }
}
#[test]
fn mtls_byte_and_peer_limits_refuse_before_invoking_handlers() {
    for workers in [1, 2] {
        exercise(workers, Case::Limits);
    }
}
#[test]
fn v3_retained_terminal_replay_is_not_charged_as_a_new_execution() {
    for workers in [1, 2] {
        exercise(workers, Case::Cached);
    }
}

mod tls_key_limits {
    use super::*;
    use asupersync::io::{AsyncReadExt, AsyncWriteExt};
    use asupersync::net::TcpStream;
    use asupersync::remote::{RemoteComputationListenerError, RemoteComputationServiceReport};
    use asupersync::runtime::TaskHandle;
    use asupersync::tls::{TlsConnector, TlsStream};
    use std::net::SocketAddr;

    struct Fixture {
        address: SocketAddr,
        connector: TlsConnector,
        a: RemoteComputationClient,
        b: RemoteComputationClient,
        hello_a: RemotePeerHello,
        alias_a: RemotePeerHello,
        hello_b: RemotePeerHello,
        key_a: [u8; 32],
        key_b: [u8; 32],
        operator: RemoteComputationServiceHandle,
        serving: TaskHandle<Result<RemoteComputationServiceReport, RemoteComputationListenerError>>,
        witness: Arc<Witness>,
        _stop: Stop,
    }

    impl Fixture {
        async fn start(
            cx: &Cx,
            version: RemoteProtocolVersion,
            limit: Option<usize>,
            grant_b: bool,
        ) -> Self {
            let witness = Arc::new(Witness::default());
            let mut registry = RemoteComputationRegistry::new();
            let seen = Arc::clone(&witness);
            registry.register::<Bytes, Bytes, _, _>("echo", move |_, invocation| {
                seen.factories.fetch_add(1, Ordering::SeqCst);
                async move { Ok(RemoteOutcome::Success(invocation.into_request().input.into_data())) }
            }).unwrap();
            let seen = Arc::clone(&witness);
            registry.register::<Bytes, Bytes, _, _>("panic", move |_, _| {
                seen.factories.fetch_add(1, Ordering::SeqCst);
                async move { panic!("intentional admitted handler panic") }
            }).unwrap();
            let seen = Arc::clone(&witness);
            registry.register::<Bytes, Bytes, _, _>("wait", move |body, _| {
                let seen = Arc::clone(&seen);
                seen.factories.fetch_add(1, Ordering::SeqCst);
                async move {
                    let descendant = Arc::clone(&seen);
                    let _owned = body.spawn(move |child| async move {
                        let _retire = Retire(Arc::clone(&descendant));
                        let mut cancelled = std::pin::pin!(child.cancelled());
                        poll_fn(|task| {
                            let polled = cancelled.as_mut().poll(task);
                            if polled.is_pending() && !descendant.parked.swap(true, Ordering::AcqRel) {
                                descendant.changed.notify_waiters();
                            }
                            polled
                        }).await;
                        assert!(child.checkpoint().is_err());
                        descendant.cancelled.store(true, Ordering::Release);
                        descendant.changed.notify_waiters();
                        descendant.changed.wait_until(|| descendant.release.load(Ordering::Acquire)).await;
                    }).unwrap();
                    body.cancelled().await;
                    let _ = body.checkpoint();
                    Ok(RemoteOutcome::Success(b"late body".to_vec()))
                }
            }).unwrap();

            let certificate_a = Certificate::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap().remove(0);
            let chain_a = CertificateChain::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap();
            let private_a = PrivateKey::from_pem(include_bytes!("fixtures/tls/server.key")).unwrap();
            let certificate_b = Certificate::from_pem(include_bytes!("fixtures/tls/admission_peer.crt")).unwrap().remove(0);
            let chain_b = CertificateChain::from_pem(include_bytes!("fixtures/tls/admission_peer.crt")).unwrap();
            let private_b = PrivateKey::from_pem(include_bytes!("fixtures/tls/admission_peer.key")).unwrap();
            let pin_a = CertificatePin::compute_spki_sha256(&certificate_a).unwrap();
            let pin_b = CertificatePin::compute_spki_sha256(&certificate_b).unwrap();
            let key_a = pin_a.hash_bytes().try_into().unwrap();
            let key_b = pin_b.hash_bytes().try_into().unwrap();
            assert_ne!(key_a, key_b, "independently authenticated key fixture");
            let pins_a = CertificatePinSet::new().with_pin(pin_a);
            let pins_b = CertificatePinSet::new().with_pin(pin_b);
            let mut roots = RootCertStore::empty();
            roots.add(&certificate_a).unwrap();
            roots.add(&certificate_b).unwrap();
            let acceptor = TlsAcceptorBuilder::new(chain_a.clone(), private_a.clone())
                .client_auth(ClientAuth::Required(roots)).build().unwrap();
            let connector = TlsConnectorBuilder::new().add_root_certificate(&certificate_a)
                .identity(chain_a, private_a).with_certificate_pins(pins_a.clone()).build().unwrap();
            let connector_b = TlsConnectorBuilder::new().add_root_certificate(&certificate_a)
                .identity(chain_b, private_b).with_certificate_pins(pins_a.clone()).build().unwrap();
            let mut policy = RemotePeerAdmissionPolicy::new(version, registry.schema_registry().clone());
            for peer in ["a", "a-alias"] {
                policy.grant_tls_peer(NodeId::new(peer), pins_a.clone(), ["echo", "wait", "panic"]).unwrap();
            }
            if grant_b {
                policy.grant_tls_peer(NodeId::new("b"), pins_b, ["echo", "wait", "panic"]).unwrap();
            }
            let hello_a = policy.hello_for(NodeId::new("a"));
            let alias_a = policy.hello_for(NodeId::new("a-alias"));
            let hello_b = policy.hello_for(NodeId::new("b"));
            let config = RemoteComputationServiceConfig::new()
                .with_max_connections(Some(8)).with_max_exchanges_per_peer(Some(1))
                .with_max_sessions_per_tls_key(limit)
                .with_initial_frame_timeout(Duration::from_secs(10))
                .with_drain_timeout(Duration::from_secs(3));
            assert_eq!(RemoteComputationServiceConfig::new().max_sessions_per_tls_key(), None);
            assert_eq!(config.max_sessions_per_tls_key(), limit);
            let service = RemoteComputationService::bind("127.0.0.1:0", acceptor, policy, registry, config).await.unwrap();
            let address = service.local_addr().unwrap();
            let operator = service.handle();
            let stop = Stop { service: operator.clone(), witness: Arc::clone(&witness) };
            let serving = cx.spawn(move |server| async move { service.run(&server).await }).unwrap();
            let client_config = RemoteComputationClientConfig::new().with_max_attempts(1)
                .with_connect_timeout(Duration::from_secs(2)).with_attempt_timeout(Duration::from_secs(3));
            let a = RemoteComputationClient::new(address, "localhost", connector.clone(), client_config).unwrap();
            let b = RemoteComputationClient::new(address, "localhost", connector_b, client_config).unwrap();
            Self { address, connector, a, b, hello_a, alias_a, hello_b, key_a, key_b,
                operator, serving, witness, _stop: stop }
        }

        async fn tls(&self) -> TlsStream<TcpStream> {
            self.connector.connect("localhost", TcpStream::connect_socket_addr(self.address).await.unwrap()).await.unwrap()
        }

        async fn usage(&self, cx: &Cx, key: &[u8; 32], expected: usize) {
            asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
                while self.operator.active_sessions_for_tls_key(key) != Some(expected) {
                    asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                }
            }).await.expect("TLS-key accounting reached its witnessed state");
        }

        async fn close(&mut self, cx: &Cx) {
            self.witness.release();
            let _ = self.operator.begin_drain();
            let report = asupersync::time::timeout(cx.now(), Duration::from_secs(3), self.serving.join(cx))
                .await.expect("listener drain timeout").expect("listener task").expect("listener result");
            assert_eq!(report.panicked_connections(), 0);
            assert_eq!(self.operator.active_connections(), 0);
            for key in [&self.key_a, &self.key_b] {
                assert!(matches!(self.operator.active_sessions_for_tls_key(key), None | Some(0)));
            }
            assert!(!cx.is_cancel_requested());
        }
    }

    async fn closed_without_application_frame(cx: &Cx, stream: &mut TlsStream<TcpStream>) {
        let mut byte = [0; 1];
        let result = asupersync::time::timeout(cx.now(), Duration::from_secs(3), stream.read(&mut byte))
            .await.expect("predecode refusal must not wait for a first frame");
        match result {
            Ok(0) => {}
            Err(error) if matches!(error.kind(), std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe) => {}
            other => panic!("expected transport retirement without application bytes, got {other:?}"),
        }
    }

    fn runtime(workers: usize) -> asupersync::runtime::Runtime {
        if workers == 1 { RuntimeBuilder::current_thread().build().unwrap() }
        else { RuntimeBuilder::multi_thread().worker_threads(workers).build().unwrap() }
    }

    #[test]
    fn tls_key_admission_precedes_first_frame_and_logical_alias_selection() {
        for workers in [1, 2] {
            for version in [RemoteProtocolVersion::V1, RemoteProtocolVersion::V2,
                RemoteProtocolVersion::V3, RemoteProtocolVersion::V4] {
                let runtime = runtime(workers);
                runtime.block_on(async {
                    let cx = Cx::current().unwrap();
                    let mut fixture = Fixture::start(&cx, version, Some(1), true).await;
                    let mut partial = fixture.tls().await;
                    fixture.usage(&cx, &fixture.key_a, 1).await;
                    partial.write_all(&4096_u32.to_be_bytes()).await.unwrap();
                    partial.write_all(b"{").await.unwrap();
                    partial.flush().await.unwrap();
                    assert_eq!(fixture.operator.active_exchanges_for_peer(fixture.hello_a.peer_node()), Some(0));
                    assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 0);
                    let mut excess = fixture.tls().await;
                    closed_without_application_frame(&cx, &mut excess).await;
                    let alias = wire(&cx, &fixture.alias_a, "echo", b"alias", 201);
                    assert!(fixture.a.call(&cx, &alias).await.is_err(), "alias cannot bypass an occupied TLS key");
                    assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 0);
                    assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(1));
                    success(call(&cx, &fixture.b, &fixture.hello_b, b"independent key", 202).await, b"independent key");
                    assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 1);
                    drop(partial);
                    fixture.usage(&cx, &fixture.key_a, 0).await;
                    success(call(&cx, &fixture.a, &fixture.alias_a, b"key returned", 203).await, b"key returned");
                    fixture.close(&cx).await;
                });
                assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
                assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            }
        }
    }

    #[test]
    fn tls_key_admission_preserves_disabled_default_and_zero_refuses_before_decode() {
        for workers in [1, 2] {
            for limit in [None, Some(0)] {
                let runtime = runtime(workers);
                runtime.block_on(async {
                    let cx = Cx::current().unwrap();
                    let mut fixture = Fixture::start(&cx, RemoteProtocolVersion::V3, limit, true).await;
                    let mut first = fixture.tls().await;
                    if limit.is_some() {
                        closed_without_application_frame(&cx, &mut first).await;
                        assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 0);
                        assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(0));
                    } else {
                        assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), None);
                        success(call(&cx, &fixture.a, &fixture.alias_a, b"legacy", 211).await, b"legacy");
                    }
                    drop(first);
                    fixture.close(&cx).await;
                });
                assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
                assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            }
        }
    }

    #[test]
    fn tls_key_credit_releases_after_malformed_frame_and_handler_panic() {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let mut fixture = Fixture::start(&cx, RemoteProtocolVersion::V3, Some(1), true).await;
                let mut malformed = fixture.tls().await;
                fixture.usage(&cx, &fixture.key_a, 1).await;
                malformed.write_all(&8_u32.to_be_bytes()).await.unwrap();
                malformed.write_all(b"not-json").await.unwrap();
                malformed.flush().await.unwrap();
                closed_without_application_frame(&cx, &mut malformed).await;
                fixture.usage(&cx, &fixture.key_a, 0).await;
                assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 0);
                let panic = wire(&cx, &fixture.hello_a, "panic", b"", 221);
                assert!(matches!(fixture.a.call(&cx, &panic).await.unwrap(),
                    RemoteServiceWireResponse::Outcome { outcome: RemoteServiceWireOutcome::Panicked(_), .. }));
                fixture.usage(&cx, &fixture.key_a, 0).await;
                success(call(&cx, &fixture.a, &fixture.hello_a, b"recovered", 222).await, b"recovered");
                assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 2);
                fixture.close(&cx).await;
            });
            assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }

    #[test]
    fn tls_key_admission_refuses_trusted_but_ungranted_certificates_before_decode() {
        for workers in [1, 2] {
            let runtime = runtime(workers);
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let mut fixture = Fixture::start(&cx, RemoteProtocolVersion::V3, Some(1), false).await;
                let request = wire(&cx, &fixture.hello_b, "echo", b"no grant", 231);
                assert!(fixture.b.call(&cx, &request).await.is_err());
                assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_b), Some(0));
                assert_eq!(fixture.witness.factories.load(Ordering::SeqCst), 0);
                success(call(&cx, &fixture.a, &fixture.hello_a, b"authorized", 232).await, b"authorized");
                fixture.close(&cx).await;
            });
            assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }

    #[test]
    fn tls_key_credit_preserves_controls_and_owned_cleanup_after_disconnect() {
        for workers in [1, 2] {
            for finish in [0, 1, 2] {
                let runtime = runtime(workers);
                runtime.block_on(async {
                    let cx = Cx::current().unwrap();
                    let mut fixture = Fixture::start(&cx, RemoteProtocolVersion::V3, Some(1), true).await;
                    let request = wire(&cx, &fixture.hello_a, "wait", b"owned", 241);
                    let mut session = match fixture.a.start_session(&cx, &request).await.unwrap() {
                        RemoteComputationSessionStart::Running(session) => session,
                        RemoteComputationSessionStart::Terminal(response) => {
                            panic!("expected admitted session: {response:?}")
                        }
                        _ => panic!("unexpected session start variant"),
                    };
                    asupersync::time::timeout(cx.now(), Duration::from_secs(3), fixture.witness.changed
                        .wait_until(|| fixture.witness.parked.load(Ordering::Acquire))).await.expect("descendant parked");
                    assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(1));
                    assert!(matches!(session.renew_lease(&cx, Duration::from_secs(20)).await.unwrap(),
                        RemoteServiceSessionEvent::LeaseRenewed { .. }));
                    if finish == 0 {
                        let mut cancelling = Box::pin(session.cancel(&cx, CancelReason::user("TLS key cleanup")));
                        let mut observed = Box::pin(fixture.witness.changed
                            .wait_until(|| fixture.witness.cancelled.load(Ordering::Acquire)));
                        asupersync::time::timeout(cx.now(), Duration::from_secs(3), poll_fn(|task| {
                            assert!(cancelling.as_mut().poll(task).is_pending(), "terminal cannot precede owned cleanup");
                            observed.as_mut().poll(task)
                        })).await.expect("cancel reaches descendant with full key quota");
                        drop(observed);
                        assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(1));
                        let alias = wire(&cx, &fixture.alias_a, "echo", b"during cleanup", 242);
                        assert!(fixture.a.call(&cx, &alias).await.is_err());
                        success(call(&cx, &fixture.b, &fixture.hello_b, b"other key", 243).await, b"other key");
                        fixture.witness.release();
                        assert!(matches!(cancelling.await.unwrap(), RemoteServiceWireResponse::Outcome {
                            outcome: RemoteServiceWireOutcome::Cancelled(_), .. }));
                        drop(session);
                    } else {
                        if finish == 2 { fixture.operator.force_close(); }
                        drop(session);
                        asupersync::time::timeout(cx.now(), Duration::from_secs(3), fixture.witness.changed
                            .wait_until(|| fixture.witness.cancelled.load(Ordering::Acquire))).await.expect("disconnect cancels descendant");
                        assert!(!fixture.witness.dropped.load(Ordering::Acquire));
                        assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(1));
                        if finish == 2 {
                            asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
                                while fixture.operator.active_connections() != 0 {
                                    asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                                }
                            }).await.expect("connection guard retires independently of child cleanup");
                            assert_eq!(fixture.operator.active_sessions_for_tls_key(&fixture.key_a), Some(1));
                        } else {
                            let alias = wire(&cx, &fixture.alias_a, "echo", b"still retained", 244);
                            assert!(fixture.a.call(&cx, &alias).await.is_err());
                            success(call(&cx, &fixture.b, &fixture.hello_b, b"healthy", 245).await, b"healthy");
                        }
                        fixture.witness.release();
                    }
                    fixture.usage(&cx, &fixture.key_a, 0).await;
                    assert!(fixture.witness.dropped.load(Ordering::Acquire));
                    if finish != 2 {
                        success(call(&cx, &fixture.a, &fixture.alias_a, b"after cleanup", 246).await, b"after cleanup");
                    }
                    fixture.close(&cx).await;
                });
                assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
                assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            }
        }
    }
}

mod peer_exchange_limits {
    use super::*;
    use asupersync::remote::RemoteServiceRejectionCode;

    #[derive(Clone, Copy)]
    enum Finish {
        Complete,
        Cancel,
        Disconnect,
        ForceClose,
    }

    fn refused_exchange(response: RemoteServiceWireResponse) {
        assert!(matches!(response, RemoteServiceWireResponse::Rejected {
            code: RemoteServiceRejectionCode::AdmissionDenied, diagnostic, ..
        } if diagnostic == "authenticated peer active-exchange limit reached"));
    }

    async fn usage(
        cx: &Cx,
        operator: &RemoteComputationServiceHandle,
        peer: &NodeId,
        expected: usize,
    ) {
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
            while operator.active_exchanges_for_peer(peer) != Some(expected) {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("peer exchange accounting reached the expected state");
    }

    async fn parked(cx: &Cx, witness: &Witness) {
        asupersync::time::timeout(
            cx.now(),
            Duration::from_secs(3),
            witness
                .changed
                .wait_until(|| witness.parked.load(Ordering::Acquire)),
        )
        .await
        .expect("real descendant reached its parked cancellation boundary");
    }

    fn exercise_exchange_limit(
        workers: usize,
        version: RemoteProtocolVersion,
        limit: Option<usize>,
        finish: Finish,
    ) {
        let runtime = if workers == 1 {
            RuntimeBuilder::current_thread().build().unwrap()
        } else {
            RuntimeBuilder::multi_thread()
                .worker_threads(workers)
                .build()
                .unwrap()
        };
        let witness = Arc::new(Witness::default());
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let mut registry = RemoteComputationRegistry::new();
            let seen = Arc::clone(&witness);
            // Deliberately register without RemoteServiceAdmission. These tests
            // exercise the listener gate, not the execution adapter's quotas.
            registry
                .register::<Bytes, Bytes, _, _>("echo", move |_, invocation| {
                    seen.factories.fetch_add(1, Ordering::SeqCst);
                    async move {
                        Ok(RemoteOutcome::Success(
                            invocation.into_request().input.into_data(),
                        ))
                    }
                })
                .unwrap();
            let seen = Arc::clone(&witness);
            registry
                .register::<Bytes, Bytes, _, _>("wait", move |body, _| {
                    let seen = Arc::clone(&seen);
                    seen.factories.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let descendant = Arc::clone(&seen);
                        let _child = body
                            .spawn(move |child| async move {
                                let _retire = Retire(Arc::clone(&descendant));
                                let mut cancelled = std::pin::pin!(child.cancelled());
                                poll_fn(|task| {
                                    let state = cancelled.as_mut().poll(task);
                                    if state.is_pending()
                                        && !descendant.parked.swap(true, Ordering::AcqRel)
                                    {
                                        descendant.changed.notify_waiters();
                                    }
                                    state
                                })
                                .await;
                                assert!(child.checkpoint().is_err());
                                descendant.cancelled.store(true, Ordering::Release);
                                descendant.changed.notify_waiters();
                                // The handler body can already be gone. Only real
                                // region ownership keeps this cleanup and its credit.
                                descendant
                                    .changed
                                    .wait_until(|| descendant.release.load(Ordering::Acquire))
                                    .await;
                            })
                            .unwrap();
                        let mut cancelled = std::pin::pin!(body.cancelled());
                        let mut released = std::pin::pin!(
                            seen.changed
                                .wait_until(|| seen.release.load(Ordering::Acquire))
                        );
                        poll_fn(|task| {
                            if cancelled.as_mut().poll(task).is_ready() {
                                return std::task::Poll::Ready(());
                            }
                            released.as_mut().poll(task)
                        })
                        .await;
                        let _ = body.checkpoint();
                        Ok(RemoteOutcome::Success(b"wait completed".to_vec()))
                    }
                })
                .unwrap();

            let cert = Certificate::from_pem(include_bytes!("fixtures/tls/server.crt"))
                .unwrap()
                .remove(0);
            let chain =
                CertificateChain::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap();
            let key = PrivateKey::from_pem(include_bytes!("fixtures/tls/server.key")).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(&cert).unwrap();
            let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone())
                .client_auth(ClientAuth::Required(roots))
                .build()
                .unwrap();
            let mut pins = CertificatePinSet::new();
            pins.add(CertificatePin::compute_spki_sha256(&cert).unwrap());
            let connector = TlsConnectorBuilder::new()
                .add_root_certificate(&cert)
                .identity(chain, key)
                .with_certificate_pins(pins.clone())
                .build()
                .unwrap();
            let mut policy =
                RemotePeerAdmissionPolicy::new(version, registry.schema_registry().clone());
            // Explicitly granted logical aliases share a fixture certificate;
            // they remain distinct quotas on the same source IP.
            for peer in ["a", "b"] {
                policy
                    .grant_tls_peer(NodeId::new(peer), pins.clone(), NAMES)
                    .unwrap();
            }
            let a = policy.hello_for(NodeId::new("a"));
            let b = policy.hello_for(NodeId::new("b"));
            assert_eq!(
                RemoteComputationServiceConfig::new().max_exchanges_per_peer(),
                None
            );
            let config = RemoteComputationServiceConfig::new()
                .with_max_connections(Some(8))
                .with_max_exchanges_per_peer(limit)
                .with_drain_timeout(Duration::from_secs(3));
            assert_eq!(config.max_exchanges_per_peer(), limit);
            let service =
                RemoteComputationService::bind("127.0.0.1:0", acceptor, policy, registry, config)
                    .await
                    .unwrap();
            let address = service.local_addr().unwrap();
            let operator = service.handle();
            assert_eq!(
                operator.active_exchanges_for_peer(a.peer_node()),
                limit.map(|_| 0)
            );
            assert_eq!(
                operator.active_exchanges_for_peer(&NodeId::new("not-granted")),
                None
            );
            let _stop = Stop {
                service: operator.clone(),
                witness: Arc::clone(&witness),
            };
            let mut serving = cx
                .spawn(move |server| async move { service.run(&server).await })
                .unwrap();
            let client = RemoteComputationClient::new(
                address,
                "localhost",
                connector,
                RemoteComputationClientConfig::new()
                    .with_max_attempts(1)
                    .with_connect_timeout(Duration::from_secs(2))
                    .with_attempt_timeout(Duration::from_secs(8)),
            )
            .unwrap();

            if limit == Some(0) {
                refused_exchange(call(&cx, &client, &a, b"denied", 101).await);
                refused_exchange(call(&cx, &client, &b, b"also denied", 102).await);
                assert_eq!(witness.factories.load(Ordering::SeqCst), 0);
            } else if version == RemoteProtocolVersion::V3 {
                let request = wire(&cx, &a, "wait", b"owned", 111);
                let mut session = match client.start_session(&cx, &request).await.unwrap() {
                    RemoteComputationSessionStart::Running(session) => session,
                    RemoteComputationSessionStart::Terminal(response) => {
                        panic!("expected running V3 session: {response:?}")
                    }
                    _ => panic!("unexpected session start variant"),
                };
                parked(&cx, &witness).await;
                assert_eq!(
                    operator.active_exchanges_for_peer(a.peer_node()),
                    limit.map(|_| 1)
                );
                assert!(
                    matches!(
                        session
                            .renew_lease(&cx, Duration::from_secs(20))
                            .await
                            .unwrap(),
                        RemoteServiceSessionEvent::LeaseRenewed { .. }
                    ),
                    "controls reuse the admitted exchange"
                );
                let excess = call(&cx, &client, &a, b"same peer", 112).await;
                if limit.is_some() {
                    refused_exchange(excess);
                } else {
                    success(excess, b"same peer");
                }
                success(
                    call(&cx, &client, &b, b"other peer", 113).await,
                    b"other peer",
                );
                assert_eq!(
                    witness.factories.load(Ordering::SeqCst),
                    if limit.is_some() { 2 } else { 3 }
                );

                if matches!(finish, Finish::Cancel) {
                    let mut cancelling =
                        Box::pin(session.cancel(&cx, CancelReason::user("peer exchange test")));
                    let mut observed = Box::pin(
                        witness
                            .changed
                            .wait_until(|| witness.cancelled.load(Ordering::Acquire)),
                    );
                    asupersync::time::timeout(
                        cx.now(),
                        Duration::from_secs(3),
                        poll_fn(|task| {
                            assert!(
                                cancelling.as_mut().poll(task).is_pending(),
                                "terminal waits for descendant cleanup"
                            );
                            observed.as_mut().poll(task)
                        }),
                    )
                    .await
                    .expect("cancel reaches the parked descendant at capacity");
                    drop(observed);
                    assert_eq!(
                        operator.active_exchanges_for_peer(a.peer_node()),
                        limit.map(|_| 1)
                    );
                    if limit.is_some() {
                        refused_exchange(call(&cx, &client, &a, b"during cleanup", 114).await);
                    }
                    witness.release();
                    assert!(matches!(
                        cancelling.await.unwrap(),
                        RemoteServiceWireResponse::Outcome {
                            outcome: RemoteServiceWireOutcome::Cancelled(_),
                            ..
                        }
                    ));
                } else {
                    if matches!(finish, Finish::ForceClose) {
                        operator.force_close();
                    }
                    drop(session);
                    asupersync::time::timeout(
                        cx.now(),
                        Duration::from_secs(3),
                        witness
                            .changed
                            .wait_until(|| witness.cancelled.load(Ordering::Acquire)),
                    )
                    .await
                    .expect("transport shutdown reaches the parked descendant");
                    assert_eq!(operator.active_exchanges_for_peer(a.peer_node()), Some(1));
                    assert!(!witness.dropped.load(Ordering::Acquire));
                    if matches!(finish, Finish::ForceClose) {
                        asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
                            while operator.active_connections() != 0 {
                                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                            }
                        })
                        .await
                        .expect("force-close drops connection ownership");
                        assert_eq!(
                            operator.active_exchanges_for_peer(a.peer_node()),
                            Some(1),
                            "region finalization retains credit after the transport guard is gone"
                        );
                    } else {
                        refused_exchange(call(&cx, &client, &a, b"during cleanup", 114).await);
                        success(
                            call(&cx, &client, &b, b"still healthy", 115).await,
                            b"still healthy",
                        );
                    }
                    witness.release();
                }
                if limit.is_some() {
                    usage(&cx, &operator, a.peer_node(), 0).await;
                }
                assert!(witness.dropped.load(Ordering::Acquire));
                if !matches!(finish, Finish::ForceClose) {
                    success(
                        call(&cx, &client, &a, b"credit returned", 116).await,
                        b"credit returned",
                    );
                }
            } else {
                // V1/V2 have no Accepted event: drive the real request until
                // the server's descendant proves the computation was admitted.
                let request = wire(&cx, &a, "wait", b"owned", 121);
                let mut running = Box::pin(client.call(&cx, &request));
                let mut observed = Box::pin(parked(&cx, &witness));
                poll_fn(|task| {
                    assert!(running.as_mut().poll(task).is_pending());
                    observed.as_mut().poll(task)
                })
                .await;
                drop(observed);
                assert_eq!(operator.active_exchanges_for_peer(a.peer_node()), Some(1));
                refused_exchange(call(&cx, &client, &a, b"same peer", 122).await);
                success(
                    call(&cx, &client, &b, b"other peer", 123).await,
                    b"other peer",
                );
                assert_eq!(witness.factories.load(Ordering::SeqCst), 2);
                witness.release();
                success(running.await.unwrap(), b"wait completed");
                usage(&cx, &operator, a.peer_node(), 0).await;
                assert!(witness.dropped.load(Ordering::Acquire));
                success(
                    call(&cx, &client, &a, b"credit returned", 124).await,
                    b"credit returned",
                );
            }

            if limit.is_some() {
                usage(&cx, &operator, a.peer_node(), 0).await;
                usage(&cx, &operator, b.peer_node(), 0).await;
            }
            assert!(!cx.is_cancel_requested());
            let _ = operator.begin_drain();
            asupersync::time::timeout(cx.now(), Duration::from_secs(3), serving.join(&cx))
                .await
                .expect("service drain deadline")
                .expect("service task")
                .expect("service result");
            assert_eq!(operator.active_connections(), 0);
        });
        assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }

    #[test]
    fn mtls_peer_exchange_limits_preserve_cancel_renew_and_peer_isolation() {
        for workers in [1, 2] {
            exercise_exchange_limit(workers, RemoteProtocolVersion::V3, Some(1), Finish::Cancel);
        }
    }

    #[test]
    fn mtls_peer_exchange_credit_survives_disconnect_and_force_close_until_descendants_finish() {
        for workers in [1, 2] {
            for finish in [Finish::Disconnect, Finish::ForceClose] {
                exercise_exchange_limit(workers, RemoteProtocolVersion::V3, Some(1), finish);
            }
        }
    }

    #[test]
    fn mtls_peer_exchange_limits_cover_v1_and_v2_without_handler_adapters() {
        for workers in [1, 2] {
            for version in [RemoteProtocolVersion::V1, RemoteProtocolVersion::V2] {
                exercise_exchange_limit(workers, version, Some(1), Finish::Complete);
            }
        }
    }

    #[test]
    fn mtls_peer_exchange_limits_preserve_disabled_default_and_refuse_zero() {
        for workers in [1, 2] {
            for limit in [None, Some(0)] {
                exercise_exchange_limit(workers, RemoteProtocolVersion::V3, limit, Finish::Cancel);
            }
        }
    }
}

// Linux routes the complete 127/8 range locally, so distinct source addresses
// exercise the IP boundary without host network configuration or external peers.
#[cfg(target_os = "linux")]
mod source_ip_limits {
    use super::*;
    use asupersync::io::AsyncReadExt;
    use asupersync::net::{TcpSocket, TcpStream};
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};

    async fn connect_from(cx: &Cx, address: SocketAddr, last_octet: u8) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket
            .bind((Ipv4Addr::new(127, 0, 0, last_octet), 0).into())
            .unwrap();
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), socket.connect(address))
            .await
            .expect("source-bound TCP connect deadline")
            .unwrap()
    }

    async fn active(cx: &Cx, operator: &RemoteComputationServiceHandle, expected: usize) {
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
            while operator.active_connections() != expected {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("connection registration/retirement deadline");
    }

    async fn refused_before_tls(cx: &Cx, mut stream: TcpStream) {
        let mut byte = [0; 1];
        let result =
            asupersync::time::timeout(cx.now(), Duration::from_secs(2), stream.read(&mut byte))
                .await
                .expect("capacity refusal must precede the 30-second handshake deadline");
        assert!(
            matches!(result, Ok(0))
                || matches!(result,
            Err(ref error) if matches!(error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)),
            "excess unauthenticated socket must be closed: {result:?}"
        );
    }

    struct ForceClose(RemoteComputationServiceHandle);
    impl Drop for ForceClose {
        fn drop(&mut self) {
            self.0.force_close();
        }
    }

    fn exercise_limit(workers: usize, per_ip_limit: Option<u32>) {
        let runtime = if workers == 1 {
            RuntimeBuilder::current_thread().build().unwrap()
        } else {
            RuntimeBuilder::multi_thread()
                .worker_threads(workers)
                .build()
                .unwrap()
        };
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let factories = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&factories);
            let mut registry = RemoteComputationRegistry::new();
            registry
                .register::<Bytes, Bytes, _, _>("echo", move |_, invocation| {
                    seen.fetch_add(1, Ordering::SeqCst);
                    async move {
                        Ok(RemoteOutcome::Success(
                            invocation.into_request().input.into_data(),
                        ))
                    }
                })
                .unwrap();

            let cert = Certificate::from_pem(include_bytes!("fixtures/tls/server.crt"))
                .unwrap()
                .remove(0);
            let chain =
                CertificateChain::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap();
            let key = PrivateKey::from_pem(include_bytes!("fixtures/tls/server.key")).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(&cert).unwrap();
            let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone())
                .client_auth(ClientAuth::Required(roots))
                .build()
                .unwrap();
            let mut pins = CertificatePinSet::new();
            pins.add(CertificatePin::compute_spki_sha256(&cert).unwrap());
            let connector = TlsConnectorBuilder::new()
                .add_root_certificate(&cert)
                .identity(chain, key)
                .with_certificate_pins(pins.clone())
                .build()
                .unwrap();
            let mut policy = RemotePeerAdmissionPolicy::new(
                RemoteProtocolVersion::V3,
                registry.schema_registry().clone(),
            );
            policy
                .grant_tls_peer(NodeId::new("source-ip-origin"), pins, ["echo"])
                .unwrap();
            let hello = policy.hello_for(NodeId::new("source-ip-origin"));
            let defaults = RemoteComputationServiceConfig::new();
            assert_eq!(defaults.max_connections_per_ip(), None);
            let config = defaults
                .with_max_connections(Some(3))
                .with_max_connections_per_ip(per_ip_limit)
                .with_initial_frame_timeout(Duration::from_secs(30))
                .with_drain_timeout(Duration::from_secs(3));
            assert_eq!(config.max_connections_per_ip(), per_ip_limit);
            let service =
                RemoteComputationService::bind("127.0.0.1:0", acceptor, policy, registry, config)
                    .await
                    .unwrap();
            let address = service.local_addr().unwrap();
            let operator = service.handle();
            let _stop = ForceClose(operator.clone());
            let mut serving = cx
                .spawn(move |server| async move { service.run(&server).await })
                .unwrap();

            let (accepted, rejected, completed) = match per_ip_limit {
                Some(0) => {
                    refused_before_tls(&cx, connect_from(&cx, address, 1).await).await;
                    active(&cx, &operator, 0).await;
                    (1, 1, 0)
                }
                None => {
                    // Existing behavior is preserved: both connections from
                    // one IP can remain in TLS while the global cap has room.
                    let first = connect_from(&cx, address, 1).await;
                    active(&cx, &operator, 1).await;
                    let second = connect_from(&cx, address, 1).await;
                    active(&cx, &operator, 2).await;
                    drop(first);
                    drop(second);
                    active(&cx, &operator, 0).await;
                    (2, 0, 0)
                }
                Some(1) => {
                    let first = connect_from(&cx, address, 1).await;
                    active(&cx, &operator, 1).await;
                    refused_before_tls(&cx, connect_from(&cx, address, 1).await).await;
                    assert_eq!(operator.active_connections(), 1);

                    // A different IP retains access to the listener's other
                    // slots while the first peer never sends a ClientHello.
                    let other_ip = connect_from(&cx, address, 2).await;
                    active(&cx, &operator, 2).await;
                    refused_before_tls(&cx, connect_from(&cx, address, 1).await).await;
                    assert_eq!(operator.active_connections(), 2);
                    assert_eq!(factories.load(Ordering::SeqCst), 0);

                    drop(first);
                    active(&cx, &operator, 1).await;
                    // The retired address can immediately do authenticated
                    // work while the other address still holds its own slot.
                    let client = RemoteComputationClient::new(
                        address,
                        "localhost",
                        connector,
                        RemoteComputationClientConfig::new()
                            .with_max_attempts(1)
                            .with_connect_timeout(Duration::from_secs(2))
                            .with_attempt_timeout(Duration::from_secs(5)),
                    )
                    .unwrap();
                    success(
                        call(&cx, &client, &hello, b"recovered-source-ip", 901).await,
                        b"recovered-source-ip",
                    );
                    active(&cx, &operator, 1).await;
                    drop(other_ip);
                    active(&cx, &operator, 0).await;
                    (5, 2, 1)
                }
                _ => unreachable!("test cases use None, zero, or one"),
            };
            assert_eq!(factories.load(Ordering::SeqCst), completed as usize);
            assert!(operator.begin_drain());
            let report = asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(3),
                poll_fn(|task| serving.poll_join(task)),
            )
            .await
            .expect("source-IP listener drains")
            .expect("service task")
            .expect("service result");
            assert_eq!(report.accepted_connections(), accepted);
            assert_eq!(report.capacity_rejections(), rejected);
            assert_eq!(report.completed_connections(), completed);
            assert_eq!(report.panicked_connections(), 0);
            assert_eq!(operator.active_connections(), 0);
            assert!(!cx.is_cancel_requested());
        });
        assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }

    #[test]
    fn pre_tls_source_ip_limit_preserves_other_peers_and_recycles_closed_slots() {
        for workers in [1, 2] {
            exercise_limit(workers, Some(1));
        }
    }

    #[test]
    fn source_ip_limit_is_opt_in_and_zero_refuses_without_running_a_handler() {
        for workers in [1, 2] {
            exercise_limit(workers, None);
            exercise_limit(workers, Some(0));
        }
    }
}
