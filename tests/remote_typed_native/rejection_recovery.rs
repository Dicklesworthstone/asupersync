//! Live listener recovery of a restart-durable typed operation.
//! The original effect is never dispatched while its journal fence is pending.

use super::*;
use asupersync::remote::durable::{
    DurableRemoteAdmission, DurableRemoteComputation, DurableRemoteError,
    DurableRemoteJournal, DurableRemoteLimits,
};
use asupersync::remote::{
    RemoteServiceRejectionCode, RemoteServiceWireOutcome, TypedDurableRemoteError,
};
use asupersync::security::AuthKey;
use std::path::PathBuf;

const KEY: u128 = 0x5245_434F_5645_5259;
const VERSION: [u8; 32] = [37; 32];

struct Recover;
impl TypedRemoteComputation for Recover {
    const NAME: &'static str = "typed.recover.listener";
    type Input = u64;
    type Output = u64;
}

struct WrongSchema;
impl TypedRemoteComputation for WrongSchema {
    const NAME: &'static str = Recover::NAME;
    type Input = u64;
    type Output = String;
}

fn journal_limits() -> DurableRemoteLimits {
    DurableRemoteLimits {
        max_entries: 4,
        max_peer_entries: 4,
        max_input_bytes: FRAME_LIMIT,
        max_outcome_bytes: 16 * 1024,
        max_retained_bytes: 64 * 1024,
        max_journal_bytes: 1024 * 1024,
        retention_ms: 10_000,
    }
}

struct JournalFile {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl JournalFile {
    fn pending(input: &[u8]) -> (Self, DurableRemoteJournal) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let mut journal = DurableRemoteJournal::create_typed_json::<Recover>(
            file,
            VERSION,
            AuthKey::from_seed(37),
            journal_limits(),
        )
        .unwrap();
        let reservation = journal
            .admit(
                &NodeId::new("origin"),
                IdempotencyKey::from_raw(KEY),
                input,
                1000,
            )
            .unwrap();
        assert!(matches!(&reservation, DurableRemoteAdmission::Execute(_)));
        drop(reservation);
        drop(journal);
        let file = Self {
            _directory: directory,
            path,
        };
        let reopened = file.reopen();
        assert_eq!(reopened.records(), 1);
        (file, reopened)
    }

    fn reopen(&self) -> DurableRemoteJournal {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap();
        DurableRemoteJournal::open_typed_json::<Recover>(
            file,
            VERSION,
            AuthKey::from_seed(37),
            journal_limits(),
        )
        .unwrap()
    }
}

struct Listener {
    route: NativeRemoteRoute,
    control: RemoteComputationServiceHandle,
    serving: TaskHandle<Result<RemoteComputationServiceReport, RemoteComputationListenerError>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.control.begin_drain();
    }
}

impl Listener {
    async fn new(
        cx: &Cx,
        protocol: RemoteProtocolVersion,
        owner: &Arc<DurableRemoteComputation>,
        effects: &Arc<AtomicUsize>,
    ) -> Self {
        let certificate = Certificate::from_pem(include_bytes!("../fixtures/tls/server.crt"))
            .unwrap()
            .remove(0);
        let chain =
            CertificateChain::from_pem(include_bytes!("../fixtures/tls/server.crt")).unwrap();
        let key = PrivateKey::from_pem(include_bytes!("../fixtures/tls/server.key")).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(&certificate).unwrap();
        let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone())
            .client_auth(ClientAuth::Required(roots))
            .build()
            .unwrap();
        let pins = CertificatePinSet::new()
            .with_pin(CertificatePin::compute_spki_sha256(&certificate).unwrap());
        let connector = TlsConnectorBuilder::new()
            .add_root_certificate(&certificate)
            .identity(chain, key)
            .with_certificate_pins(pins.clone())
            .build()
            .unwrap();
        let mut registry = RemoteComputationRegistry::new();
        let observed = Arc::clone(effects);
        owner
            .register_typed_json::<Recover, _, _>(
                &mut registry,
                limits(),
                move |_, input| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    async move { TypedRemoteOutcome::Success(input + 1) }
                },
            )
            .unwrap();
        let mut policy =
            RemotePeerAdmissionPolicy::new(protocol, registry.schema_registry().clone());
        policy
            .grant_tls_peer(NodeId::new("origin"), pins, [Recover::NAME])
            .unwrap();
        let hello = policy.hello_for(NodeId::new("origin"));
        let service = RemoteComputationService::bind(
            "127.0.0.1:0",
            acceptor,
            policy,
            registry,
            RemoteComputationServiceConfig::new()
                .with_max_connections(Some(4))
                .with_wire_limits(RemoteServiceWireLimits::new(FRAME_LIMIT))
                .with_drain_timeout(WAIT),
        )
        .await
        .unwrap();
        let endpoint = service.local_addr().unwrap();
        let control = service.handle();
        let serving = cx
            .spawn(move |cx| async move { service.run(&cx).await })
            .unwrap();
        let client = RemoteComputationClient::new(
            endpoint,
            "localhost",
            connector,
            RemoteComputationClientConfig::new()
                .with_max_attempts(1)
                .with_wire_limits(RemoteServiceWireLimits::new(FRAME_LIMIT))
                .with_connect_timeout(WAIT)
                .with_attempt_timeout(WAIT),
        )
        .unwrap();
        Self {
            route: NativeRemoteRoute::new(NodeId::new("worker"), hello, client),
            control,
            serving,
        }
    }

    async fn call(&self, cx: &Cx, request: &SpawnRequest) -> RemoteServiceWireResponse {
        let wire =
            RemoteServiceWireRequest::from_spawn_request(self.route.hello().clone(), request)
                .unwrap();
        self.route.client().call(cx, &wire).await.unwrap()
    }

    async fn finish(&mut self, cx: &Cx) {
        let _ = self.control.begin_drain();
        let report = self.serving.join(cx).await.unwrap().unwrap();
        assert_eq!(report.shutdown().force_closed, 0);
        assert_eq!(self.control.active_connections(), 0);
        assert_eq!(report.failed_connections(), 0);
        assert_eq!(report.panicked_connections(), 0);
    }
}

fn assert_refusal(response: &RemoteServiceWireResponse, task_id: RemoteTaskId) {
    assert!(matches!(
        response,
        RemoteServiceWireResponse::Rejected {
            remote_task_id,
            code: RemoteServiceRejectionCode::ExecutionFailed,
            diagnostic,
        } if *remote_task_id == task_id.raw() && diagnostic.contains("in doubt")
    ), "{response:?}");
}

async fn recovery_journey(
    cx: Cx,
    protocol: RemoteProtocolVersion,
    owner: Arc<DurableRemoteComputation>,
    effects: Arc<AtomicUsize>,
) -> RemoteOutcome {
    let input = PreparedTypedRemoteCall::<Recover>::encode(&41, limits()).unwrap();
    let peer = NodeId::new("origin");
    let mut listener = Listener::new(&cx, protocol, &owner, &effects).await;
    let mut request = SpawnRequest {
        remote_task_id: RemoteTaskId::from_raw(701),
        computation: ComputationName::new(Recover::NAME),
        input: RemoteInput::new(input.encoded_input().to_vec()),
        lease: LEASE,
        idempotency_key: IdempotencyKey::from_raw(KEY),
        budget: None,
        origin_node: peer.clone(),
        origin_region: cx.region_id(),
        origin_task: cx.task_id(),
    };
    let first = listener.call(&cx, &request).await;
    assert_refusal(&first, request.remote_task_id);
    assert_eq!(listener.call(&cx, &request).await, first);
    assert_eq!(effects.load(Ordering::SeqCst), 0);

    let mut conflicting = request.clone();
    conflicting.input = RemoteInput::new(
        PreparedTypedRemoteCall::<Recover>::encode(&42, limits())
            .unwrap()
            .encoded_input()
            .to_vec(),
    );
    assert!(listener.control.prepare_rejection_recovery(&peer, &conflicting).is_none());
    conflicting = request.clone();
    conflicting.computation = ComputationName::new("different.computation");
    assert!(listener.control.prepare_rejection_recovery(&peer, &conflicting).is_none());
    assert!(listener
        .control
        .prepare_rejection_recovery(&NodeId::new("another-peer"), &request)
        .is_none());

    let ticket = listener.control.prepare_rejection_recovery(&peer, &request).unwrap();
    assert_eq!(ticket.invocation().peer_node(), &peer);
    assert_eq!(ticket.invocation().request().input.data(), input.encoded_input());
    let unresolved = owner
        .reconcile_typed_json::<Recover, _, _>(
            &cx,
            ticket.invocation().clone(),
            limits(),
            |_, request| async move {
                assert_eq!(*request.input(), 41);
                assert_eq!(request.idempotency_key(), IdempotencyKey::from_raw(KEY));
                None
            },
        )
        .await;
    assert!(matches!(
        unresolved,
        Err(TypedDurableRemoteError::Durable(DurableRemoteError::InDoubt))
    ));
    drop(ticket);
    assert_eq!(owner.pending_page(None, 4).unwrap().entries.len(), 1);
    assert_eq!(listener.call(&cx, &request).await, first);

    let ticket = listener.control.prepare_rejection_recovery(&peer, &request).unwrap();
    let wrong_schema = owner
        .reconcile_typed_json::<WrongSchema, _, _>(
            &cx,
            ticket.invocation().clone(),
            limits(),
            |_, _| async { panic!("mismatched marker must not reach the resolver") },
        )
        .await;
    assert!(matches!(
        wrong_schema,
        Err(TypedDurableRemoteError::Durable(DurableRemoteError::Configuration))
    ));
    drop(ticket);
    assert_eq!(owner.pending_page(None, 4).unwrap().entries.len(), 1);

    // A bad publication is not permission to clear the refusal or execute.
    let oversized = listener.control.prepare_rejection_recovery(&peer, &request).unwrap();
    assert!(matches!(
        oversized.complete(RemoteOutcome::Success(vec![255; FRAME_LIMIT])),
        Err(asupersync::remote::RemoteComputationServiceError::FrameTooLarge { .. })
    ));
    assert_eq!(listener.call(&cx, &request).await, first);

    let stale = listener.control.prepare_rejection_recovery(&peer, &request).unwrap();
    let ready = listener.control.prepare_rejection_recovery(&peer, &request).unwrap();
    let terminal = owner
        .reconcile_typed_json::<Recover, _, _>(
            &cx,
            ready.invocation().clone(),
            limits(),
            |_, request| async move {
                assert_eq!(request.peer_node(), &NodeId::new("origin"));
                Some(TypedRemoteOutcome::Success(*request.input() + 1))
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        input.decode_outcome(terminal.clone()).unwrap(),
        TypedRemoteOutcome::Success(42)
    ));
    assert!(owner.pending_page(None, 4).unwrap().entries.is_empty());

    // A known durable terminal bypasses the direct typed resolver too.
    let saved = owner
        .reconcile_typed_json::<Recover, _, _>(
            &cx,
            stale.invocation().clone(),
            limits(),
            |_, _| async { panic!("durable replay must not resolve or execute again") },
        )
        .await
        .unwrap();
    assert!(matches!(
        input.decode_outcome(saved).unwrap(),
        TypedRemoteOutcome::Success(42)
    ));

    // Durable success alone does not mutate the listener's independent cache.
    assert_eq!(listener.call(&cx, &request).await, first);
    assert!(ready.complete(terminal.clone()).unwrap());
    assert!(!stale.complete(RemoteOutcome::Failed("stale operator".to_owned())).unwrap());
    assert!(listener.control.prepare_rejection_recovery(&peer, &request).is_none());

    request.remote_task_id = RemoteTaskId::from_raw(u64::MAX);
    let replay = listener.call(&cx, &request).await;
    match &replay {
        RemoteServiceWireResponse::Outcome {
            remote_task_id,
            outcome: RemoteServiceWireOutcome::Success(bytes),
        } => {
            assert_eq!(*remote_task_id, u64::MAX);
            assert!(matches!(
                input.decode_outcome(RemoteOutcome::Success(bytes.clone())).unwrap(),
                TypedRemoteOutcome::Success(42)
            ));
        }
        other => panic!("recovery must publish the typed terminal on the same listener: {other:?}"),
    }
    assert_eq!(listener.call(&cx, &request).await, replay);
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    assert!(!owner.in_flight());
    listener.finish(&cx).await;
    terminal
}

#[test]
fn typed_recovery_replaces_live_v2_v3_v4_refusals_and_survives_journal_reopen() {
    let (sent, received) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("typed-listener-recovery".to_owned())
        .stack_size(FIXTURE_STACK)
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                for workers in [1, 2] {
                    for sharded in [false, true] {
                        for protocol in [
                            RemoteProtocolVersion::V2,
                            RemoteProtocolVersion::V3,
                            RemoteProtocolVersion::V4,
                        ] {
                            let input =
                                PreparedTypedRemoteCall::<Recover>::encode(&41, limits()).unwrap();
                            let (file, journal) = JournalFile::pending(input.encoded_input());
                            let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
                            let effects = Arc::new(AtomicUsize::new(0));
                            let builder = if workers == 1 {
                                RuntimeBuilder::current_thread()
                            } else {
                                RuntimeBuilder::new().worker_threads(workers)
                            };
                            let runtime = builder
                                .thread_stack_size(FIXTURE_STACK)
                                .with_sharded_state(sharded)
                                .blocking_threads(1, 1)
                                .build()
                                .unwrap();
                            let terminal = runtime.block_on(async {
                                let root = Cx::current().unwrap();
                                let invocation_owner = Arc::clone(&owner);
                                let effects = Arc::clone(&effects);
                                let mut task = root
                                    .spawn(move |cx| {
                                        recovery_journey(cx, protocol, invocation_owner, effects)
                                    })
                                    .unwrap();
                                task.join(&root).await.unwrap()
                            });
                            assert_eq!(effects.load(Ordering::SeqCst), 0);
                            drop(owner);
                            let report = runtime.shutdown_drained(WAIT);
                            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                            assert_eq!(report.live_tasks, 0);
                            assert_eq!(report.pending_spawns, 0);
                            assert_eq!(report.pending_obligations, 0);
                            drop(runtime);

                            let mut reopened = file.reopen();
                            assert_eq!(reopened.records(), 2);
                            let replay = reopened
                                .admit(
                                    &NodeId::new("origin"),
                                    IdempotencyKey::from_raw(KEY),
                                    input.encoded_input(),
                                    1002,
                                )
                                .unwrap();
                            let DurableRemoteAdmission::Replay(replay) = replay else {
                                panic!("recovery must remain terminal after reopening the file");
                            };
                            match (&terminal, &replay) {
                                (
                                    RemoteOutcome::Success(expected),
                                    RemoteOutcome::Success(actual),
                                ) => {
                                    assert_eq!(actual, expected);
                                }
                                other => {
                                    panic!("exact terminal bytes must survive reopen: {other:?}");
                                }
                            }
                        }
                    }
                }
            }));
            let _ = sent.send(result);
        })
        .unwrap();
    let result = received
        .recv_timeout(Duration::from_secs(120))
        .expect("typed listener recovery matrix must finish and drain");
    worker.join().unwrap();
    if let Err(payload) = result {
        resume_unwind(payload);
    }
}

#[test]
fn listener_recovery_refuses_a_handler_parked_in_cancellation_cleanup() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let input = PreparedTypedRemoteCall::<Wait>::encode(&(), limits()).unwrap();
        let request = SpawnRequest {
            remote_task_id: RemoteTaskId::from_raw(703),
            computation: ComputationName::new(Wait::NAME),
            input: RemoteInput::new(input.encoded_input().to_vec()),
            lease: LEASE,
            idempotency_key: IdempotencyKey::from_raw(KEY + 1),
            budget: None,
            origin_node: NodeId::new("origin"),
            origin_region: cx.region_id(),
            origin_task: cx.task_id(),
        };
        let wire =
            RemoteServiceWireRequest::from_spawn_request(fixture.route.hello().clone(), &request)
                .unwrap();
        let route = fixture.route.clone();
        let mut calling = cx
            .spawn(move |cx| async move { route.client().call(&cx, &wire).await })
            .unwrap();
        fixture.gate.wait(&fixture.gate.parked).await;
        assert!(fixture
            .service
            .prepare_rejection_recovery(&NodeId::new("origin"), &request)
            .is_none());
        calling.abort();
        fixture.gate.wait(&fixture.gate.cancelled).await;
        assert!(!fixture.gate.retired.load(Ordering::Acquire));
        assert!(fixture
            .service
            .prepare_rejection_recovery(&NodeId::new("origin"), &request)
            .is_none());
        fixture.gate.release();
        let _ = calling.join(&cx).await;
        fixture.gate.wait(&fixture.gate.retired).await;
        fixture.finish(&cx).await;
    });
}
