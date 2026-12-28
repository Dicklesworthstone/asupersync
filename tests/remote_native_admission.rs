//! Native mTLS admission: authenticated alias isolation, parked cancellation,
//! protected control, unread terminal ownership, and independent legacy traffic.
#![cfg(all(
    feature = "tls",
    feature = "test-internals",
    not(target_arch = "wasm32")
))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use asupersync::distributed::remote_owned::{
    RemotePriority, RemotePriorityPolicy, RemoteReserveError,
};
use asupersync::distributed::{HasSchema, SchemaDescriptor};
use asupersync::remote::{
    AdmittedNativeRemoteRuntime, ComputationName, NativeRemoteAdmissionError,
    NativeRemoteAdmissionLimits, NativeRemoteAdmissionUsage, NativeRemotePeerAdmissionLimits,
    NativeRemoteReservation, NativeRemoteRoute,
    NativeRemoteRuntime, NativeRemoteRuntimeConfig, NodeId, RemoteCap, RemoteComputationClient,
    RemoteComputationClientConfig, RemoteComputationListenerError, RemoteComputationRegistry,
    RemoteComputationService, RemoteComputationServiceConfig, RemoteComputationServiceHandle,
    RemoteComputationServiceReport, RemoteInput, RemoteOutcome, RemotePeerAdmissionPolicy,
    RemoteProtocolVersion, RemoteServiceWireLimits, RemoteTaskState, spawn_remote,
};
use asupersync::runtime::{RuntimeBuilder, TaskHandle};
use asupersync::sync::Notify;
use asupersync::tls::{
    Certificate, CertificateChain, CertificatePin, CertificatePinSet, ClientAuth, PrivateKey,
    RootCertStore, TlsAcceptorBuilder, TlsConnectorBuilder,
};
use asupersync::types::CancelReason;
use asupersync::{Cx, Outcome};
use parking_lot::Mutex;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

struct Request;
struct Response;
impl HasSchema for Request {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("native-admission-request")
    }
}
impl HasSchema for Response {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("native-admission-response")
    }
}

#[derive(Default)]
struct Witness {
    parked: AtomicBool,
    cancelled: AtomicBool,
    released: AtomicBool,
    retired: AtomicBool,
    changed: Notify,
}
impl Witness {
    fn reset(&self) {
        self.parked.store(false, Ordering::Release);
        self.cancelled.store(false, Ordering::Release);
        self.released.store(false, Ordering::Release);
        self.retired.store(false, Ordering::Release);
    }
    fn release(&self) {
        self.released.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}
struct Retire(Arc<Witness>);
impl Drop for Retire {
    fn drop(&mut self) {
        self.0.retired.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}
struct Serving {
    route: NativeRemoteRoute,
    operator: RemoteComputationServiceHandle,
    task: TaskHandle<Result<RemoteComputationServiceReport, RemoteComputationListenerError>>,
}
struct Cleanup {
    services: Vec<RemoteComputationServiceHandle>,
    admitted: AdmittedNativeRemoteRuntime,
    legacy: Arc<NativeRemoteRuntime>,
    witness: Arc<Witness>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        self.witness.release();
        self.admitted.begin_drain();
        let _ = self.legacy.begin_drain();
        for service in &self.services {
            let _ = service.begin_drain();
        }
    }
}

async fn start_service(
    cx: &Cx,
    node: &str,
    certificate: &[u8],
    private_key: &[u8],
    witness: Arc<Witness>,
) -> Serving {
    let origin_cert = Certificate::from_pem(include_bytes!("fixtures/tls/server.crt"))
        .unwrap()
        .remove(0);
    let origin_chain =
        CertificateChain::from_pem(include_bytes!("fixtures/tls/server.crt")).unwrap();
    let origin_key = PrivateKey::from_pem(include_bytes!("fixtures/tls/server.key")).unwrap();
    let server_cert = Certificate::from_pem(certificate).unwrap().remove(0);
    let mut client_roots = RootCertStore::empty();
    client_roots.add(&origin_cert).unwrap();
    let acceptor = TlsAcceptorBuilder::new(
        CertificateChain::from_pem(certificate).unwrap(),
        PrivateKey::from_pem(private_key).unwrap(),
    )
    .client_auth(ClientAuth::Required(client_roots))
    .build()
    .unwrap();
    let server_pins = CertificatePinSet::new()
        .with_pin(CertificatePin::compute_spki_sha256(&server_cert).unwrap());
    let connector = TlsConnectorBuilder::new()
        .add_root_certificate(&server_cert)
        .identity(origin_chain, origin_key)
        .with_certificate_pins(server_pins)
        .build()
        .unwrap();
    let mut registry = RemoteComputationRegistry::new();
    registry
        .register::<Request, Response, _, _>("echo", |_, invocation| async move {
            Ok(RemoteOutcome::Success(
                invocation.request().input.data().to_vec(),
            ))
        })
        .unwrap();
    let completion = Arc::clone(&witness);
    registry
        .register::<Request, Response, _, _>("release", move |cx, invocation| {
            let witness = Arc::clone(&completion);
            async move {
                let _retire = Retire(Arc::clone(&witness));
                let mut cancel = std::pin::pin!(cx.cancelled());
                let mut release = std::pin::pin!(
                    witness
                        .changed
                        .wait_until(|| { witness.released.load(Ordering::Acquire) })
                );
                let cancelled = poll_fn(|task| {
                    if cancel.as_mut().poll(task).is_ready() {
                        witness.cancelled.store(true, Ordering::Release);
                        witness.changed.notify_waiters();
                        return Poll::Ready(true);
                    }
                    if release.as_mut().poll(task).is_ready() {
                        return Poll::Ready(false);
                    }
                    if !witness.parked.swap(true, Ordering::AcqRel) {
                        witness.changed.notify_waiters();
                    }
                    Poll::Pending
                })
                .await;
                if cancelled {
                    let _ = cx.checkpoint();
                    Ok(RemoteOutcome::Cancelled(cx.cancel_reason().unwrap()))
                } else {
                    Ok(RemoteOutcome::Success(
                        invocation.request().input.data().to_vec(),
                    ))
                }
            }
        })
        .unwrap();
    registry
        .register::<Request, Response, _, _>("wait", move |cx, _| {
            let witness = Arc::clone(&witness);
            async move {
                let _retire = Retire(Arc::clone(&witness));
                let mut cancel = std::pin::pin!(cx.cancelled());
                poll_fn(|task| {
                    let next = cancel.as_mut().poll(task);
                    if next.is_pending() && !witness.parked.swap(true, Ordering::AcqRel) {
                        witness.changed.notify_waiters();
                    }
                    next
                })
                .await;
                assert!(cx.checkpoint().is_err());
                witness.cancelled.store(true, Ordering::Release);
                witness.changed.notify_waiters();
                witness
                    .changed
                    .wait_until(|| witness.released.load(Ordering::Acquire))
                    .await;
                Ok(RemoteOutcome::Cancelled(cx.cancel_reason().unwrap()))
            }
        })
        .unwrap();
    let mut policy = RemotePeerAdmissionPolicy::new(
        RemoteProtocolVersion::V3,
        registry.schema_registry().clone(),
    );
    policy
        .grant_tls_peer(
            NodeId::new("origin"),
            CertificatePinSet::new()
                .with_pin(CertificatePin::compute_spki_sha256(&origin_cert).unwrap()),
            ["echo", "wait", "release"],
        )
        .unwrap();
    let hello = policy.hello_for(NodeId::new("origin"));
    let service = RemoteComputationService::bind(
        "127.0.0.1:0",
        acceptor,
        policy,
        registry,
        RemoteComputationServiceConfig::new()
            .with_max_connections(Some(8))
            .with_drain_timeout(Duration::from_secs(3)),
    )
    .await
    .unwrap();
    let endpoint = service.local_addr().unwrap();
    let operator = service.handle();
    let task = cx
        .spawn(move |cx| async move { service.run(&cx).await })
        .unwrap();
    let client = RemoteComputationClient::new(
        endpoint,
        "localhost",
        connector,
        RemoteComputationClientConfig::new()
            .with_max_attempts(1)
            .with_wire_limits(RemoteServiceWireLimits::new(4096))
            .with_connect_timeout(Duration::from_secs(2))
            .with_attempt_timeout(Duration::from_secs(3)),
    )
    .unwrap();
    Serving {
        route: NativeRemoteRoute::new(NodeId::new(node), hello, client),
        operator,
        task,
    }
}

async fn eventually(cx: &Cx, predicate: impl Fn() -> bool) {
    asupersync::time::timeout(cx.now(), Duration::from_secs(5), async {
        while !predicate() {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("observable native state deadline");
}

fn exercise(workers: usize) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .unwrap()
    };
    let runtime_handle = runtime.handle();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let witness = Arc::new(Witness::default());
        let mut a = start_service(&cx, "a", include_bytes!("fixtures/tls/server.crt"),
            include_bytes!("fixtures/tls/server.key"), Arc::clone(&witness)).await;
        let mut b = start_service(&cx, "b", include_bytes!("fixtures/tls/admission_peer.crt"),
            include_bytes!("fixtures/tls/admission_peer.key"), Arc::new(Witness::default())).await;
        let alias = NativeRemoteRoute::new(NodeId::new("a-alias"), a.route.hello().clone(), a.route.client().clone());
        let legacy = Arc::new(NativeRemoteRuntime::with_config(runtime_handle.clone(), NodeId::new("origin"),
            [a.route.clone(), b.route.clone()], NativeRemoteRuntimeConfig::new().with_max_in_flight(2)
                .with_drain_timeout(Duration::from_secs(3))).unwrap());
        let charge = 16 * (4096 + 4) + 256 * 1024;
        let peer = NativeRemotePeerAdmissionLimits { max_in_flight: 1, max_buffer_bytes: charge, max_input_bytes: 1024 };
        let admitted = AdmittedNativeRemoteRuntime::new(runtime_handle, NodeId::new("origin"),
            [(a.route.clone(), peer), (alias, peer), (b.route.clone(), peer)],
            NativeRemoteAdmissionLimits { max_routes: 3, max_in_flight: 2, max_buffer_bytes: 2 * charge,
                max_waiters: 2, max_waiters_per_peer: 1 },
            NativeRemoteRuntimeConfig::new().with_max_in_flight(2).with_drain_timeout(Duration::from_secs(3))).unwrap();
        let _cleanup = Cleanup { services: vec![a.operator.clone(), b.operator.clone()], admitted: admitted.clone(),
            legacy: Arc::clone(&legacy), witness: Arc::clone(&witness) };
        let wait = Duration::from_secs(5);
        let lease = Duration::from_millis(600);
        let node_a = NodeId::new("a"); let node_b = NodeId::new("b"); let node_alias = NodeId::new("a-alias");
        assert_eq!(admitted.reservation_bytes(&node_a), Some(charge));
        assert!(matches!(admitted.reserve(&cx, &node_a, 1025, wait).await,
            Err(NativeRemoteAdmissionError::RequestTooLarge)));
        let unused = admitted.reserve(&cx, &node_a, 1, wait).await.unwrap();
        assert_eq!(admitted.usage().in_flight, 1); drop(unused); assert_eq!(admitted.usage().in_flight, 0);
        let mismatch = admitted.reserve(&cx, &node_a, 2, wait).await.unwrap();
        assert!(matches!(mismatch.commit(&cx, &ComputationName::new("echo"), &[1], lease),
            Err(NativeRemoteAdmissionError::InputLength)));
        assert_eq!(admitted.usage().in_flight, 0);
        let expanded = admitted.reserve(&cx, &node_a, 1024, wait).await.unwrap();
        assert!(matches!(expanded.commit(&cx, &ComputationName::new("echo"), &[255; 1024], lease),
            Err(NativeRemoteAdmissionError::RequestTooLarge)), "JSON expansion must refuse before native publication");
        assert_eq!(admitted.usage().buffer_bytes, 0);

        // A reservation carries a route, not permission to restore an effect
        // removed from the context that commits it. This caller has ordinary
        // local I/O authority, so transport restrictions cannot mask the remote
        // capability check. The following live calls also prove that refusal
        // returns the single peer credit and leaves the domain usable.
        let restricted = {
            type LocalCaps = asupersync::cx::cap::CapSet<true, true, true, true, false>;
            let _guard = cx.restrict::<LocalCaps>().set_current_restricted();
            Cx::current().unwrap()
        };
        assert!(restricted.capabilities().io);
        assert!(!restricted.capabilities().remote);
        let denied = admitted.reserve(&cx, &node_a, 1, wait).await.unwrap();
        assert_eq!(admitted.usage().buffer_bytes, charge);
        assert!(matches!(
            denied.commit(&restricted, &ComputationName::new("wait"), &[7], lease),
            Err(NativeRemoteAdmissionError::Remote(
                asupersync::remote::RemoteError::NoCapability
            ))
        ));
        assert_eq!(admitted.usage().in_flight, 0);
        assert_eq!(admitted.usage().buffer_bytes, 0);
        assert_eq!(admitted.peer_usage(&node_a).unwrap().in_flight, 0);
        assert!(!witness.parked.load(Ordering::Acquire));

        let mut parked = admitted.reserve(&cx, &node_a, 1, wait).await.unwrap()
            .commit(&cx, &ComputationName::new("wait"), &[7], lease).unwrap();
        eventually(&cx, || witness.parked.load(Ordering::Acquire) && parked.state() == RemoteTaskState::Running).await;
        let mut healthy = admitted.reserve(&cx, &node_b, 3, wait).await.unwrap()
            .commit(&cx, &ComputationName::new("echo"), &[3, 2, 1], lease).unwrap();
        eventually(&cx, || healthy.state() == RemoteTaskState::Completed).await;
        assert_eq!(admitted.usage().in_flight, 2, "unread terminal results retain buffer credit");
        assert_eq!(admitted.usage().buffer_bytes, 2 * charge);
        assert_eq!(admitted.peer_usage(&node_a), admitted.peer_usage(&node_alias));

        // Legacy work uses a genuinely distinct adapter/driver domain. Its real
        // traffic cannot consume or bypass the admitted domain's full counters.
        let legacy_cx = cx.clone().with_remote_cap(RemoteCap::new().with_local_node(NodeId::new("origin")).with_runtime(legacy.clone()));
        let mut old = spawn_remote(&legacy_cx, node_b.clone(), ComputationName::new("echo"), RemoteInput::new(vec![9])).unwrap();
        assert!(matches!(old.join(&legacy_cx).await, Outcome::Ok(RemoteOutcome::Success(value)) if value == [9]));
        assert_eq!(admitted.usage().buffer_bytes, 2 * charge);

        let queued_cx = Arc::new(Mutex::new(None));
        let queued_seen = Arc::clone(&queued_cx); let queued_domain = admitted.clone();
        let mut queued = cx.spawn(move |task_cx| async move {
            *queued_seen.lock() = Some(task_cx.clone());
            queued_domain.reserve(&task_cx, &NodeId::new("a-alias"), 1, wait).await
        }).unwrap();
        eventually(&cx, || admitted.usage().waiters == 1).await;
        assert_eq!(admitted.peer_usage(&node_a).unwrap().waiters, 1);
        assert!(matches!(admitted.reserve(&cx, &node_alias, 1, wait).await,
            Err(NativeRemoteAdmissionError::Queue(asupersync::distributed::remote_owned::RemoteReserveError::QueueLimit(_)))));
        queued_cx.lock().as_ref().unwrap().set_cancel_reason(CancelReason::user("cancel actual parked admission"));
        assert!(matches!(queued.join(&cx).await.unwrap(), Err(NativeRemoteAdmissionError::Queue(
            asupersync::distributed::remote_owned::RemoteReserveError::Cancelled))));
        assert_eq!(admitted.usage().waiters, 0);
        assert_eq!(admitted.usage().in_flight, 2);

        // Cancellation must use its protected control slot under full data quota,
        // and withheld service cleanup must continue holding the active charge.
        let reason = CancelReason::user("admission full-data cancellation");
        let mut closing = Box::pin(parked.close(&cx, &reason));
        poll_fn(|task| { assert!(closing.as_mut().poll(task).is_pending()); Poll::Ready(()) }).await;
        eventually(&cx, || witness.cancelled.load(Ordering::Acquire)).await;
        assert_eq!(admitted.usage().buffer_bytes, 2 * charge);
        assert!(!witness.retired.load(Ordering::Acquire));
        witness.release();
        let result = closing.await.unwrap();
        assert!(matches!(result, Outcome::Ok(RemoteOutcome::Cancelled(value)) if value == reason));
        eventually(&cx, || admitted.usage().in_flight == 1).await;
        assert!(matches!(healthy.try_join().unwrap(), Some(RemoteOutcome::Success(value)) if value == [3, 2, 1]));
        eventually(&cx, || admitted.usage().in_flight == 0).await;

        // Drop of a live handle cannot return credit while its native driver
        // still owns the request and waits for the server's cancellation drain.
        witness.reset();
        let dropped = admitted.reserve(&cx, &node_a, 0, wait).await.unwrap()
            .commit(&cx, &ComputationName::new("wait"), &[], lease).unwrap();
        eventually(&cx, || witness.parked.load(Ordering::Acquire)).await;
        drop(dropped);
        eventually(&cx, || witness.cancelled.load(Ordering::Acquire)).await;
        assert_eq!(admitted.usage().in_flight, 1);
        witness.release(); eventually(&cx, || admitted.usage().in_flight == 0).await;

        // Native-domain close uses one protected, removable registration. A
        // second close cannot append unbounded legacy drain-waiter metadata.
        witness.reset();
        let mut final_handle = admitted.reserve(&cx, &node_a, 0, wait).await.unwrap()
            .commit(&cx, &ComputationName::new("wait"), &[], lease).unwrap();
        eventually(&cx, || witness.parked.load(Ordering::Acquire)).await;
        let issued = admitted.reserve(&cx, &node_b, 0, wait).await.unwrap();
        let mut first_close = Box::pin(admitted.close(&cx));
        poll_fn(|task| { assert!(first_close.as_mut().poll(task).is_pending()); Poll::Ready(()) }).await;
        assert!(matches!(admitted.close(&cx).await, Err(NativeRemoteAdmissionError::CloseInProgress)));
        assert!(matches!(issued.commit(&cx, &ComputationName::new("echo"), &[], lease), Err(NativeRemoteAdmissionError::Closed)));
        drop(first_close);
        eventually(&cx, || witness.cancelled.load(Ordering::Acquire)).await;
        witness.release();
        assert!(admitted.close(&cx).await.unwrap());
        assert_eq!(admitted.usage().in_flight, 1, "terminal handle remains charged after driver close");
        assert!(matches!(final_handle.try_join().unwrap(), Some(RemoteOutcome::Cancelled(_))));
        assert_eq!(admitted.usage().buffer_bytes, 0, "closed drivers have already released their credit");
        assert_eq!(admitted.usage().waiters, 0);
        assert!(legacy.close(&cx).await);
        let _ = a.operator.begin_drain(); let _ = b.operator.begin_drain();
        assert!(a.task.join(&cx).await.unwrap().is_ok()); assert!(b.task.join(&cx).await.unwrap().is_ok());
        eprintln!("{}", serde_json::json!({"bead":"asupersync-bi2462.77", "workers":workers,
            "authenticated_peers":2, "aliases":1, "high_water_bytes":2*charge,
            "parked_waiter_cancelled":true, "control_under_full_data":"terminal_cancelled",
            "legacy_domain":"independent", "remaining_bytes":admitted.usage().buffer_bytes,
            "remaining_waiters":admitted.usage().waiters}));
    });
}

#[test]
fn native_admission_pins_peers_and_retains_every_buffer_owner() {
    for workers in [1, 2] {
        let (done, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            exercise(workers);
            done.send(()).unwrap();
        });
        result
            .recv_timeout(Duration::from_secs(45))
            .expect("native admission scenario must finish without a wall-clock hang");
        thread.join().unwrap();
    }
}

async fn assert_admission_pending<F: Future>(mut future: std::pin::Pin<&mut F>) {
    poll_fn(|task| {
        assert!(future.as_mut().poll(task).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn take_selected_admission<F>(mut future: std::pin::Pin<&mut F>) -> NativeRemoteReservation
where
    F: Future<Output = Result<NativeRemoteReservation, NativeRemoteAdmissionError>>,
{
    match poll_fn(|task| Poll::Ready(future.as_mut().poll(task))).await {
        Poll::Ready(result) => result.unwrap(),
        Poll::Pending => panic!("the expected native admission must be selected now"),
    }
}

async fn priority_echo(
    cx: &Cx,
    admitted: &AdmittedNativeRemoteRuntime,
    reservation: NativeRemoteReservation,
    byte: u8,
) {
    let mut handle = reservation
        .commit(
            cx,
            &ComputationName::new("echo"),
            &[byte],
            Duration::from_secs(3),
        )
        .unwrap();
    eventually(cx, || handle.state() == RemoteTaskState::Completed).await;
    assert_eq!(
        admitted.usage().in_flight,
        1,
        "an unread prioritized terminal must retain its admission"
    );
    assert!(matches!(
        handle.join(cx).await,
        Outcome::Ok(RemoteOutcome::Success(value)) if value == [byte]
    ));
    eventually(cx, || admitted.usage().in_flight == 0).await;
    assert_eq!(admitted.usage().buffer_bytes, 0);
}

struct PriorityCleanup {
    service: RemoteComputationServiceHandle,
    domains: Vec<AdmittedNativeRemoteRuntime>,
    witness: Arc<Witness>,
}

impl Drop for PriorityCleanup {
    fn drop(&mut self) {
        self.witness.release();
        for domain in &self.domains {
            domain.begin_drain();
        }
        let _ = self.service.begin_drain();
    }
}

fn exercise_priority(workers: usize) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .unwrap()
    };
    let runtime_handle = runtime.handle();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let witness = Arc::new(Witness::default());
        let mut service = start_service(
            &cx,
            "a",
            include_bytes!("fixtures/tls/server.crt"),
            include_bytes!("fixtures/tls/server.key"),
            Arc::clone(&witness),
        )
        .await;
        let alias = NativeRemoteRoute::new(
            NodeId::new("a-alias"),
            service.route.hello().clone(),
            service.route.client().clone(),
        );
        let charge = 16 * (4096 + 4) + 256 * 1024;
        let peer = NativeRemotePeerAdmissionLimits {
            max_in_flight: 1,
            max_buffer_bytes: charge,
            max_input_bytes: 1,
        };
        let limits = NativeRemoteAdmissionLimits {
            max_routes: 2,
            max_in_flight: 1,
            max_buffer_bytes: charge,
            max_waiters: 5,
            max_waiters_per_peer: 5,
        };
        let config = || {
            NativeRemoteRuntimeConfig::new()
                .with_max_in_flight(1)
                .with_drain_timeout(Duration::from_secs(3))
        };
        let ordinary = AdmittedNativeRemoteRuntime::new(
            runtime_handle.clone(),
            NodeId::new("origin"),
            [(service.route.clone(), peer), (alias.clone(), peer)],
            limits,
            config(),
        )
        .unwrap();
        let admitted = AdmittedNativeRemoteRuntime::new_prioritized(
            runtime_handle,
            NodeId::new("origin"),
            [(service.route.clone(), peer), (alias, peer)],
            limits,
            config(),
            RemotePriorityPolicy { max_bypass: 2 },
        )
        .unwrap();
        let _cleanup = PriorityCleanup {
            service: service.operator.clone(),
            domains: vec![ordinary.clone(), admitted.clone()],
            witness: Arc::clone(&witness),
        };
        let node = NodeId::new("a");
        let alias = NodeId::new("a-alias");
        let wait = Duration::from_secs(30);

        // The existing constructor must keep FIFO and refuse non-normal
        // classes even before any capacity is used or a connection is opened.
        for priority in [RemotePriority::Background, RemotePriority::Urgent] {
            assert!(matches!(
                ordinary
                    .reserve_with_priority(&cx, &node, 1, wait, priority)
                    .await,
                Err(NativeRemoteAdmissionError::Queue(
                    RemoteReserveError::PriorityDisabled
                ))
            ));
            assert_eq!(ordinary.usage(), NativeRemoteAdmissionUsage::default());
        }
        let held = ordinary.reserve(&cx, &node, 1, wait).await.unwrap();
        let mut first = std::pin::pin!(ordinary.reserve(&cx, &alias, 1, wait));
        let mut second = std::pin::pin!(ordinary.reserve(&cx, &node, 1, wait));
        assert_admission_pending(first.as_mut()).await;
        assert_admission_pending(second.as_mut()).await;
        assert_eq!(ordinary.usage().waiters, 2);
        drop(held);
        assert_admission_pending(second.as_mut()).await;
        drop(take_selected_admission(first.as_mut()).await);
        drop(take_selected_admission(second.as_mut()).await);
        assert_eq!(ordinary.usage(), NativeRemoteAdmissionUsage::default());
        assert!(ordinary.close(&cx).await.unwrap());

        let mut parked = admitted
            .reserve(&cx, &node, 1, wait)
            .await
            .unwrap()
            .commit(
                &cx,
                &ComputationName::new("wait"),
                &[9],
                Duration::from_secs(30),
            )
            .unwrap();
        eventually(&cx, || {
            witness.parked.load(Ordering::Acquire)
                && parked.state() == RemoteTaskState::Running
        })
        .await;

        // Enrollment is witnessed explicitly, in order, across two aliases of
        // the same pinned identity. All classes share the one charged slot.
        let mut background = std::pin::pin!(admitted.reserve_with_priority(
            &cx,
            &alias,
            1,
            wait,
            RemotePriority::Background,
        ));
        let mut normal = std::pin::pin!(admitted.reserve(&cx, &node, 1, wait));
        let mut urgent1 = std::pin::pin!(admitted.reserve_with_priority(
            &cx,
            &node,
            1,
            wait,
            RemotePriority::Urgent,
        ));
        let mut urgent2 = std::pin::pin!(admitted.reserve_with_priority(
            &cx,
            &alias,
            1,
            wait,
            RemotePriority::Urgent,
        ));
        let mut urgent3 = std::pin::pin!(admitted.reserve_with_priority(
            &cx,
            &node,
            1,
            wait,
            RemotePriority::Urgent,
        ));
        assert_admission_pending(background.as_mut()).await;
        assert_admission_pending(normal.as_mut()).await;
        assert_admission_pending(urgent1.as_mut()).await;
        assert_admission_pending(urgent2.as_mut()).await;
        assert_admission_pending(urgent3.as_mut()).await;
        assert_eq!(admitted.usage().waiters, 5);
        assert_eq!(admitted.usage().buffer_bytes, charge);
        assert_eq!(admitted.peer_usage(&node), admitted.peer_usage(&alias));
        assert!(matches!(
            admitted
                .reserve_with_priority(&cx, &alias, 1, wait, RemotePriority::Urgent)
                .await,
            Err(NativeRemoteAdmissionError::Queue(
                RemoteReserveError::QueueLimit(_)
            ))
        ));

        // Full data and waiter quotas cannot block lifecycle cancellation.
        // The active charge stays owned until the remote handler retires.
        let reason = CancelReason::user("native priority saturation");
        let mut closing = Box::pin(parked.close(&cx, &reason));
        assert_admission_pending(closing.as_mut()).await;
        eventually(&cx, || witness.cancelled.load(Ordering::Acquire)).await;
        assert_eq!(admitted.usage().buffer_bytes, charge);
        assert_eq!(admitted.usage().waiters, 5);
        assert!(!witness.retired.load(Ordering::Acquire));
        witness.release();
        assert!(matches!(
            closing.await.unwrap(),
            Outcome::Ok(RemoteOutcome::Cancelled(value)) if value == reason
        ));
        eventually(&cx, || admitted.usage().in_flight == 0).await;

        assert_admission_pending(normal.as_mut()).await;
        assert_admission_pending(background.as_mut()).await;
        assert_admission_pending(urgent2.as_mut()).await;
        let first = take_selected_admission(urgent1.as_mut()).await;
        assert_eq!(admitted.usage().buffer_bytes, charge);
        assert_admission_pending(urgent2.as_mut()).await;
        priority_echo(&cx, &admitted, first, 1).await;

        assert_admission_pending(background.as_mut()).await;
        assert_admission_pending(urgent3.as_mut()).await;
        let second = take_selected_admission(urgent2.as_mut()).await;
        priority_echo(&cx, &admitted, second, 2).await;

        // Two queued grants promote the older background/normal heads. A
        // younger urgent request cannot steal the next free reservation.
        assert_admission_pending(urgent3.as_mut()).await;
        assert_admission_pending(normal.as_mut()).await;
        let promoted = take_selected_admission(background.as_mut()).await;
        priority_echo(&cx, &admitted, promoted, 3).await;
        assert_admission_pending(urgent3.as_mut()).await;
        let promoted = take_selected_admission(normal.as_mut()).await;
        priority_echo(&cx, &admitted, promoted, 4).await;
        let last = take_selected_admission(urgent3.as_mut()).await;
        priority_echo(&cx, &admitted, last, 5).await;
        assert_eq!(admitted.usage(), NativeRemoteAdmissionUsage::default());

        // Cancellation belongs to a separate caller. Cloning the root Cx
        // would share cancellation with the service and invalidate this proof.
        let held = admitted.reserve(&cx, &node, 1, wait).await.unwrap();
        let mut dropped = Box::pin(admitted.reserve_with_priority(
            &cx,
            &node,
            1,
            wait,
            RemotePriority::Background,
        ));
        assert_admission_pending(dropped.as_mut()).await;
        let queued_cx = Arc::new(Mutex::new(None));
        let queued_seen = Arc::clone(&queued_cx);
        let queued_domain = admitted.clone();
        let mut queued = cx
            .spawn(move |task_cx| async move {
                *queued_seen.lock() = Some(task_cx.clone());
                queued_domain
                    .reserve_with_priority(
                        &task_cx,
                        &NodeId::new("a-alias"),
                        1,
                        wait,
                        RemotePriority::Urgent,
                    )
                    .await
            })
            .unwrap();
        eventually(&cx, || admitted.usage().waiters == 2).await;
        queued_cx
            .lock()
            .as_ref()
            .unwrap()
            .set_cancel_reason(CancelReason::user("cancel parked prioritized reservation"));
        assert!(matches!(
            queued.join(&cx).await.unwrap(),
            Err(NativeRemoteAdmissionError::Queue(RemoteReserveError::Cancelled))
        ));
        assert_eq!(admitted.usage().waiters, 1);
        assert_eq!(admitted.usage().buffer_bytes, charge);
        drop(dropped);
        drop(held);
        assert_eq!(admitted.usage(), NativeRemoteAdmissionUsage::default());
        let recovered = admitted
            .reserve_with_priority(&cx, &alias, 1, wait, RemotePriority::Urgent)
            .await
            .unwrap();
        priority_echo(&cx, &admitted, recovered, 6).await;
        assert!(admitted.close(&cx).await.unwrap());
        let _ = service.operator.begin_drain();
        assert!(service.task.join(&cx).await.unwrap().is_ok());
        assert_eq!(admitted.usage(), NativeRemoteAdmissionUsage::default());
        eprintln!(
            "{}",
            serde_json::json!({
                "bead": "asupersync-bi2462.77",
                "workers": workers,
                "scenario": "native_prioritized_admission",
                "grant_order": ["urgent1", "urgent2", "background", "normal", "urgent3"],
                "max_bypass": 2,
                "high_water_waiters": 5,
                "high_water_bytes": charge,
                "control_under_full_data": "terminal_cancelled",
                "cancelled_waiter_removed": true,
                "remaining_bytes": admitted.usage().buffer_bytes,
                "remaining_waiters": admitted.usage().waiters
            })
        );
    });
}

#[test]
fn native_priority_admission_preserves_fifo_promotes_waiters_and_drains_control() {
    for workers in [1, 2] {
        let (done, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            exercise_priority(workers);
            done.send(()).unwrap();
        });
        result
            .recv_timeout(Duration::from_secs(60))
            .expect("native prioritized admission must finish within its watchdog");
        thread.join().unwrap();
    }
}

#[derive(Clone, Default)]
struct ReentrantMetrics {
    close: Arc<Mutex<Option<AdmittedNativeRemoteRuntime>>>,
    observed: Arc<AtomicBool>,
}

impl asupersync::observability::metrics::MetricsProvider for ReentrantMetrics {
    fn task_spawned(&self, _: asupersync::types::RegionId, _: asupersync::types::TaskId) {
        let target = self.close.lock().take();
        if let Some(target) = target {
            target.begin_drain();
            self.observed.store(true, Ordering::Release);
        }
    }
    fn task_completed(
        &self,
        _: asupersync::types::TaskId,
        _: asupersync::observability::OutcomeKind,
        _: Duration,
    ) {
    }
    fn region_created(
        &self,
        _: asupersync::types::RegionId,
        _: Option<asupersync::types::RegionId>,
    ) {
    }
    fn region_closed(&self, _: asupersync::types::RegionId, _: Duration) {}
    fn cancellation_requested(
        &self,
        _: asupersync::types::RegionId,
        _: asupersync::types::CancelKind,
    ) {
    }
    fn drain_completed(&self, _: asupersync::types::RegionId, _: Duration) {}
    fn deadline_set(&self, _: asupersync::types::RegionId, _: Duration) {}
    fn deadline_exceeded(&self, _: asupersync::types::RegionId) {}
    fn deadline_warning(&self, _: &str, _: &'static str, _: Duration) {}
    fn deadline_violation(&self, _: &str, _: Duration) {}
    fn deadline_remaining(&self, _: &str, _: Duration) {}
    fn checkpoint_interval(&self, _: &str, _: Duration) {}
    fn task_stuck_detected(&self, _: &str) {}
    fn obligation_created(&self, _: asupersync::types::RegionId) {}
    fn obligation_discharged(&self, _: asupersync::types::RegionId) {}
    fn obligation_leaked(&self, _: asupersync::types::RegionId) {}
    fn scheduler_tick(&self, _: usize, _: Duration) {}
}

#[test]
fn native_admission_close_can_reenter_synchronous_spawn_metrics() {
    let (done, result) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let metrics = ReentrantMetrics::default();
        let runtime = RuntimeBuilder::current_thread()
            .metrics(metrics.clone())
            .build()
            .unwrap();
        let handle = runtime.handle();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let witness = Arc::new(Witness::default());
            let mut serving = start_service(&cx, "peer", include_bytes!("fixtures/tls/server.crt"),
                include_bytes!("fixtures/tls/server.key"), Arc::clone(&witness)).await;
            let charge = 16 * (4096 + 4) + 256 * 1024;
            let admitted = AdmittedNativeRemoteRuntime::new(handle, NodeId::new("origin"),
                [(serving.route.clone(), NativeRemotePeerAdmissionLimits { max_in_flight: 1,
                    max_buffer_bytes: charge, max_input_bytes: 1 })],
                NativeRemoteAdmissionLimits { max_routes: 1, max_in_flight: 1, max_buffer_bytes: charge,
                    max_waiters: 0, max_waiters_per_peer: 0 }, NativeRemoteRuntimeConfig::new()).unwrap();
            let permit = admitted.reserve(&cx, &NodeId::new("peer"), 0, Duration::from_secs(1)).await.unwrap();
            *metrics.close.lock() = Some(admitted.clone());
            let mut invocation = permit.commit(&cx, &ComputationName::new("wait"), &[], Duration::from_secs(1)).unwrap();
            assert!(metrics.observed.load(Ordering::Acquire), "close ran inside synchronous spawn effects");
            assert!(matches!(invocation.join(&cx).await, Outcome::Err(asupersync::remote::RemoteError::Cancelled(reason))
                if reason.is_shutdown()));
            assert!(!witness.parked.load(Ordering::Acquire), "closed admission never dispatches application work");
            assert!(admitted.close(&cx).await.unwrap());
            assert_eq!(admitted.usage().buffer_bytes, 0);
            let _ = serving.operator.begin_drain();
            assert!(serving.task.join(&cx).await.unwrap().is_ok());
            eprintln!("{}", serde_json::json!({"bead":"asupersync-bi2462.77", "case":"reentrant_spawn_metrics_close",
                "callback_observed":true, "dispatched":false, "remaining_bytes":admitted.usage().buffer_bytes}));
        });
        done.send(()).unwrap();
    });
    result
        .recv_timeout(Duration::from_secs(15))
        .expect("reentrant close must not deadlock commit");
    thread.join().unwrap();
}

fn exercise_admitted_domain_lifetime(workers: usize) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .unwrap()
    };
    let runtime_handle = runtime.handle();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let witness = Arc::new(Witness::default());
        let mut serving = start_service(
            &cx,
            "peer",
            include_bytes!("fixtures/tls/server.crt"),
            include_bytes!("fixtures/tls/server.key"),
            Arc::clone(&witness),
        )
        .await;
        struct ServiceCleanup {
            operator: RemoteComputationServiceHandle,
            witness: Arc<Witness>,
        }
        impl Drop for ServiceCleanup {
            fn drop(&mut self) {
                self.witness.release();
                let _ = self.operator.begin_drain();
            }
        }
        // No adapter clone is retained by cleanup: the first reservation really
        // is the domain's last owner when commit consumes it.
        let _cleanup = ServiceCleanup {
            operator: serving.operator.clone(),
            witness: Arc::clone(&witness),
        };
        let charge = 16 * (4096 + 4) + 256 * 1024;
        let make_domain = || {
            AdmittedNativeRemoteRuntime::new(
                runtime_handle.clone(),
                NodeId::new("origin"),
                [(
                    serving.route.clone(),
                    NativeRemotePeerAdmissionLimits {
                        max_in_flight: 1,
                        max_buffer_bytes: charge,
                        max_input_bytes: 16,
                    },
                )],
                NativeRemoteAdmissionLimits {
                    max_routes: 1,
                    max_in_flight: 1,
                    max_buffer_bytes: charge,
                    max_waiters: 0,
                    max_waiters_per_peer: 0,
                },
                NativeRemoteRuntimeConfig::new()
                    .with_max_in_flight(1)
                    .with_drain_timeout(Duration::from_secs(3)),
            )
            .unwrap()
        };
        let node = NodeId::new("peer");
        let wait = Duration::from_secs(5);
        let lease = Duration::from_secs(30);
        let admitted = make_domain();
        let reservation = admitted.reserve(&cx, &node, 3, wait).await.unwrap();
        drop(admitted);
        let mut invocation = reservation
            .commit(&cx, &ComputationName::new("release"), &[4, 2, 1], lease)
            .unwrap();
        eventually(&cx, || {
            witness.parked.load(Ordering::Acquire) && invocation.state() == RemoteTaskState::Running
        })
        .await;
        assert!(
            !witness.cancelled.load(Ordering::Acquire),
            "committing the last domain owner must not shut down its invocation"
        );
        witness.release();
        let outcome = asupersync::time::timeout(cx.now(), wait, invocation.join(&cx))
            .await
            .expect("released remote computation must complete");
        assert!(
            matches!(outcome, Outcome::Ok(RemoteOutcome::Success(bytes)) if bytes == [4, 2, 1])
        );
        assert!(witness.retired.load(Ordering::Acquire));
        drop(invocation);

        // With the result handle gone, only the actual driver's captures own
        // admission. Domain close must wait for that final credit retirement.
        witness.reset();
        let admitted = make_domain();
        let invocation = admitted
            .reserve(&cx, &node, 0, wait)
            .await
            .unwrap()
            .commit(&cx, &ComputationName::new("wait"), &[], lease)
            .unwrap();
        eventually(&cx, || witness.parked.load(Ordering::Acquire)).await;
        drop(invocation);
        eventually(&cx, || witness.cancelled.load(Ordering::Acquire)).await;
        assert_eq!(admitted.usage().in_flight, 1);
        let mut closing = Box::pin(admitted.close(&cx));
        poll_fn(|task| {
            assert!(closing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!witness.retired.load(Ordering::Acquire));
        witness.release();
        assert!(closing.await.unwrap());
        assert_eq!(
            admitted.usage().in_flight,
            0,
            "driver close must already include final admission release"
        );
        assert_eq!(admitted.usage().buffer_bytes, 0);
        assert_eq!(admitted.usage().waiters, 0);
        assert!(witness.retired.load(Ordering::Acquire));
        let _ = serving.operator.begin_drain();
        assert!(serving.task.join(&cx).await.unwrap().is_ok());
        eprintln!(
            "{}",
            serde_json::json!({"bead":"asupersync-96btkn", "workers":workers,
            "last_domain_commit":"success", "remote_retired":true,
            "close_observed_bytes":admitted.usage().buffer_bytes,
            "close_observed_operations":admitted.usage().in_flight})
        );
    });
}

#[test]
fn native_admitted_handles_retain_their_domain_and_close_waits_for_final_credit() {
    for workers in [1, 2] {
        let (done, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            exercise_admitted_domain_lifetime(workers);
            done.send(()).unwrap();
        });
        result
            .recv_timeout(Duration::from_secs(30))
            .expect("admitted ownership and retirement must finish without a wall-clock hang");
        thread.join().unwrap();
    }
}

/// Fills the old transport and the admitted one in turn, with calls to the same server and to
/// another one. While no place is free, a call outlives the lease that it started with.
fn exercise_full_domains(workers: usize) {
    const LEASE: Duration = Duration::from_secs(2);
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread().build().unwrap()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .build()
            .unwrap()
    };
    let runtime_handle = runtime.handle();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let on_a = Arc::new(Witness::default());
        let on_b = Arc::new(Witness::default());
        let mut a = start_service(
            &cx,
            "a",
            include_bytes!("fixtures/tls/server.crt"),
            include_bytes!("fixtures/tls/server.key"),
            Arc::clone(&on_a),
        )
        .await;
        let mut b = start_service(
            &cx,
            "b",
            include_bytes!("fixtures/tls/admission_peer.crt"),
            include_bytes!("fixtures/tls/admission_peer.key"),
            Arc::clone(&on_b),
        )
        .await;
        let origin = NodeId::new("origin");
        let node_a = NodeId::new("a");
        let node_b = NodeId::new("b");
        let config = NativeRemoteRuntimeConfig::new()
            .with_max_in_flight(2)
            .with_drain_timeout(Duration::from_secs(3));
        let charge = 16 * (4096 + 4) + 256 * 1024;
        let domain = |config| {
            let peer = NativeRemotePeerAdmissionLimits {
                max_in_flight: 1,
                max_buffer_bytes: charge,
                max_input_bytes: 16,
            };
            AdmittedNativeRemoteRuntime::new(
                runtime_handle.clone(),
                origin.clone(),
                [(a.route.clone(), peer), (b.route.clone(), peer)],
                NativeRemoteAdmissionLimits {
                    max_routes: 2,
                    max_in_flight: 2,
                    max_buffer_bytes: 2 * charge,
                    max_waiters: 1,
                    max_waiters_per_peer: 1,
                },
                config,
            )
            .unwrap()
        };
        let admitted = domain(config);
        let without_renewal = domain(config.with_automatic_lease_renewal(false));
        let old = Arc::new(
            NativeRemoteRuntime::with_config(
                runtime_handle.clone(),
                origin.clone(),
                [a.route.clone(), b.route.clone()],
                config,
            )
            .unwrap(),
        );
        let _cleanup_a = PriorityCleanup {
            service: a.operator.clone(),
            domains: vec![without_renewal.clone()],
            witness: Arc::clone(&on_a),
        };
        let _cleanup_b = Cleanup {
            services: vec![b.operator.clone()],
            admitted: admitted.clone(),
            legacy: Arc::clone(&old),
            witness: Arc::clone(&on_b),
        };
        let wait = Duration::from_secs(20);
        let echo = ComputationName::new("echo");
        let release = ComputationName::new("release");
        let old_cx = cx.clone().with_remote_cap(
            RemoteCap::new()
                .with_local_node(origin.clone())
                .with_runtime(old.clone()),
        );
        let old_call = |node: &NodeId, name: &ComputationName, byte: u8| {
            spawn_remote(
                &old_cx,
                node.clone(),
                name.clone(),
                RemoteInput::new(vec![byte]),
            )
        };

        // Without renewal the server stops a call when its lease ends.
        let started = std::time::Instant::now();
        let mut expiring = without_renewal
            .try_reserve(&cx, &node_a, 1)
            .unwrap()
            .commit(&cx, &release, &[10], LEASE)
            .unwrap();
        eventually(&cx, || on_a.parked.load(Ordering::Acquire)).await;
        eventually(&cx, || on_a.cancelled.load(Ordering::Acquire)).await;
        let life_without_renewal = started.elapsed();
        assert!(!matches!(
            expiring.join(&cx).await,
            Outcome::Ok(RemoteOutcome::Success(_))
        ));
        eventually(&cx, || on_a.retired.load(Ordering::Acquire)).await;
        on_a.reset();

        // The old transport is full, and says so. The admitted one still reaches both servers.
        let mut held_old = [1, 2].map(|byte| old_call(&node_b, &release, byte).unwrap());
        eventually(&cx, || {
            on_b.parked.load(Ordering::Acquire)
                && held_old
                    .iter()
                    .all(|call| call.state() == RemoteTaskState::Running)
        })
        .await;
        assert!(matches!(
            old_call(&node_a, &echo, 3),
            Err(asupersync::remote::RemoteError::SpawnRejected(
                asupersync::remote::SpawnRejectReason::CapacityExceeded
            ))
        ));
        for (node, byte) in [(&node_b, 4), (&node_a, 5)] {
            let place = admitted.try_reserve(&cx, node, 1).unwrap();
            priority_echo(&cx, &admitted, place, byte).await;
        }
        assert!(
            held_old
                .iter()
                .all(|call| call.state() == RemoteTaskState::Running)
        );
        on_b.release();
        for (call, byte) in held_old.iter_mut().zip([1_u8, 2]) {
            assert!(matches!(
                call.join(&old_cx).await,
                Outcome::Ok(RemoteOutcome::Success(value)) if value == [byte]
            ));
        }

        // Now the admitted transport is full: both places, all bytes and the only waiting line.
        let mut held = admitted
            .try_reserve(&cx, &node_a, 1)
            .unwrap()
            .commit(&cx, &release, &[6], LEASE)
            .unwrap();
        eventually(&cx, || {
            on_a.parked.load(Ordering::Acquire) && held.state() == RemoteTaskState::Running
        })
        .await;
        let place_on_b = admitted.try_reserve(&cx, &node_b, 1).unwrap();
        let mut waiting = std::pin::pin!(admitted.reserve(&cx, &node_a, 1, wait));
        assert_admission_pending(waiting.as_mut()).await;
        let full = NativeRemoteAdmissionUsage {
            in_flight: 2,
            buffer_bytes: 2 * charge,
            waiters: 1,
        };
        assert_eq!(admitted.usage(), full);
        for (node, byte) in [(&node_a, 7), (&node_b, 8)] {
            eventually(&cx, || old.active_operations() == 0).await;
            let mut call = old_call(node, &echo, byte).unwrap();
            assert!(matches!(
                call.join(&old_cx).await,
                Outcome::Ok(RemoteOutcome::Success(value)) if value == [byte]
            ));
        }

        // Renewing a lease needs no place: the call lives longer than the one without renewal.
        asupersync::time::sleep(cx.now(), life_without_renewal + LEASE / 2).await;
        assert_eq!(held.state(), RemoteTaskState::Running);
        assert!(!on_a.cancelled.load(Ordering::Acquire));
        assert_eq!(admitted.usage(), full);
        on_a.release();
        assert!(matches!(
            held.join(&cx).await,
            Outcome::Ok(RemoteOutcome::Success(value)) if value == [6]
        ));
        drop(place_on_b);
        let place = waiting.await.unwrap();
        priority_echo(&cx, &admitted, place, 9).await;

        for domain in [&admitted, &without_renewal] {
            assert!(domain.close(&cx).await.unwrap());
            assert_eq!(domain.usage(), NativeRemoteAdmissionUsage::default());
        }
        assert!(old.close(&cx).await);
        for serving in [&mut a, &mut b] {
            let _ = serving.operator.begin_drain();
            assert!(serving.task.join(&cx).await.unwrap().is_ok());
        }
    });
}

#[test]
fn full_transports_do_not_block_each_other_or_a_lease_renewal() {
    for workers in [1, 2] {
        let (done, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            exercise_full_domains(workers);
            done.send(()).unwrap();
        });
        result
            .recv_timeout(Duration::from_secs(45))
            .expect("full transports must finish without a wall-clock hang");
        thread.join().unwrap();
    }
}

#[path = "remote_native_admission/owned.rs"]
mod owned;

#[path = "remote_native_admission/membership.rs"]
mod membership;
